import AppKit
import Foundation

@MainActor
private func promptForPassword(creating: Bool, retry: Bool, touchFallback: Bool,
                               enroll: inout Bool) -> Data? {
    NSApp.activate(ignoringOtherApps: true)
    let canEnroll = TouchUnlock.available
    while true {
        let alert = NSAlert()
        alert.messageText = creating ? "Создать зашифрованный образ?" : "Открыть хранилище?"
        alert.informativeText = creating
            ? "APFS · AES-256 · до 5 ГиБ. Образ растёт по мере записи.\n\n~/Library/Application Support/VaultLatch/Notes.sparsebundle\n\nЗадайте отдельный пароль для образа. Сбросить его через VaultLatch нельзя."
            : "Введите пароль образа Notes.sparsebundle."
        if retry {
            alert.messageText = "Неверный пароль"
            alert.informativeText = "Введите пароль ещё раз. Проверьте раскладку клавиатуры и Caps Lock."
        }
        if touchFallback && !retry {
            alert.informativeText = "Вход через Touch ID не выполнен. Введите пароль хранилища."
        }
        alert.showsSuppressionButton = true
        let enableTitle = TouchUnlock.configured ? "Настроить Touch ID заново" : "Включить Touch ID на этом Mac"
        alert.suppressionButton?.title = canEnroll ? enableTitle : "Touch ID сейчас недоступен"
        alert.suppressionButton?.state = canEnroll && enroll ? .on : .off
        alert.suppressionButton?.isEnabled = canEnroll
        alert.suppressionButton?.toolTip = "На Mac сохранится зашифрованная копия пароля. Подойдёт любой из текущих отпечатков вашей учётной записи."
        let form = NSView(frame: NSRect(x: 0, y: 0, width: 320, height: creating ? 64 : 28))
        let first = NSSecureTextField(frame: NSRect(x: 0, y: creating ? 36 : 0, width: 320, height: 26))
        let second = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 26))
        first.placeholderString = creating ? "Новый пароль образа" : "Пароль образа"
        form.addSubview(first)
        if creating {
            second.placeholderString = "Повторите пароль"
            form.addSubview(second)
            first.nextKeyView = second
        }
        alert.accessoryView = form
        let openTitle = retry ? "Повторить" : "Открыть"
        alert.addButton(withTitle: creating ? "Создать и открыть" : openTitle)
        alert.addButton(withTitle: "Отмена").keyEquivalent = "\u{1b}"
        alert.window.initialFirstResponder = first
        defer {
            first.stringValue = ""
            second.stringValue = ""
        }
        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        enroll = canEnroll && alert.suppressionButton?.state == .on
        var input = Data(first.stringValue.utf8)
        guard !input.isEmpty, input.count <= 1024, !input.contains(0) else {
            input.resetBytes(in: 0..<input.count)
            dialog("Проверьте пароль", "Введите от 1 до 1024 байт UTF-8 без нулевого байта.")
            continue
        }
        if creating && !input.elementsEqual(second.stringValue.utf8) {
            input.resetBytes(in: 0..<input.count)
            dialog("Пароли не совпадают", "Введите пароль образа дважды.")
            continue
        }
        input.append(0)
        return input
    }
}

func verifyImage(at url: URL) throws {
    let bundle = try url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
    guard bundle.isDirectory == true, bundle.isSymbolicLink != true else {
        throw Failure("Ожидался пакет sparsebundle без символической ссылки.")
    }
    let info = try hdi(["isencrypted", url.path])
    let lines = String(decoding: info, as: UTF8.self).split(separator: "\n")
    guard lines.contains(where: { $0.split(whereSeparator: { $0.isWhitespace }) == ["encrypted:", "YES"] }) else {
        throw Failure("Не удалось подтвердить шифрование образа. Существующие данные не заменены.")
    }
}

@MainActor
func unlockImage(cancelled: () -> Bool, willAttach: () throws -> Void, didAttach: () throws -> Void) async throws -> Bool {
    let parent = imageURL.deletingLastPathComponent()
    let creating = !fm.fileExists(atPath: imageURL.path)
    if creating {
        try fm.createDirectory(at: parent, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
    }
    let folder = try parent.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
    guard folder.isDirectory == true, folder.isSymbolicLink != true,
          (try? fm.destinationOfSymbolicLink(atPath: imageURL.path)) == nil else {
        throw Failure("Проверьте каталог VaultLatch и путь к образу. Символические ссылки не поддерживаются.")
    }
    if !creating { try verifyImage(at: imageURL) }
    var retry = false
    var useTouch = !creating && TouchUnlock.configured
    var touchFallback = false
    var enroll = false
    while !cancelled() {
        let needsCreation = creating && !retry
        let biometricAttempt = useTouch
        var secret: Data
        if biometricAttempt {
            // At most one biometric attempt per launch. Cancellation, hardware
            // errors and invalidated keys all lead to manual entry.
            useTouch = false
            NSApp.activate(ignoringOtherApps: true)
            do { secret = try await TouchUnlock.readPassword() }
            catch { touchFallback = true; continue }
        } else {
            guard let entered = promptForPassword(creating: needsCreation, retry: retry,
                    touchFallback: touchFallback, enroll: &enroll) else { return false }
            secret = entered
        }
        defer { secret.resetBytes(in: 0..<secret.count) }
        if cancelled() { return false }
        if needsCreation {
            // Only publish a new image after confirming encryption. Never replace an existing bundle.
            let staged = parent.appendingPathComponent("Creating-" + UUID().uuidString + ".sparsebundle")
            try hdi(["create", "-size", "5g", "-type", "SPARSEBUNDLE", "-fs", "APFS",
                     "-volname", "VaultLatch", "-encryption", "AES-256", "-stdinpass", staged.path],
                    password: secret)
            try verifyImage(at: staged)
            try fm.moveItem(at: staged, to: imageURL)
        }
        do {
            if cancelled() { return false }
            try willAttach()
            try hdi(["attach", "-stdinpass", "-mountpoint", mountURL.path, "-noautoopen", "-plist", imageURL.path],
                    password: secret)
            guard let entry = try attached(), mountedHere(entry) else {
                throw Failure("Не удалось подтвердить точку подключения образа.")
            }
            try didAttach()
            if cancelled() { return true }
            if enroll && !biometricAttempt {
                do { try await TouchUnlock.enroll(secret) }
                catch {
                    if cancelled() { return true }
                    let detail = error as NSError
                    dialog("Настройка Touch ID не завершена",
                        "Том открыт по паролю. Прежние настройки сохранены.\n\n" +
                        error.localizedDescription + " (" + detail.domain + " · " + String(detail.code) + ")")
                }
            }
            return true
        } catch AttachError.passwordRejected {
            // A retry only attaches the existing image, even on the first launch.
            if biometricAttempt {
                touchFallback = true
            } else {
                retry = true
            }
        }
    }
    return false
}
