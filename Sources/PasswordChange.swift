import AppKit
import Darwin

// Only the detached, encrypted candidate is modified. Publishing it is one
// filesystem operation. There is deliberately no two-step rename fallback.
struct PasswordChange {
    let source: URL
    private var work: URL { source.deletingLastPathComponent().appendingPathComponent(".VaultLatch-change", isDirectory: true) }
    private var candidate: URL { work.appendingPathComponent("Candidate.sparsebundle", isDirectory: true) }
    private var volume: URL { work.appendingPathComponent("Mount", isDirectory: true) }

    struct ResultInfo {
        let warning: String?
    }

    private func checkLocation() throws {
        for dir in [source.deletingLastPathComponent(), work] {
            let attributes = try fm.attributesOfItem(atPath: dir.path)
            guard attributes[.type] as? FileAttributeType == .typeDirectory,
                  dir.resolvingSymlinksInPath().path == dir.path else {
                throw Failure("Проверьте каталог смены пароля.")
            }
        }
    }

    private func disconnect() throws {
        try checkLocation()
        if let entry = try attached(candidate) {
            guard mountedHere(entry, at: volume) else {
                throw Failure("Временная копия подключена в другом месте. Извлеките её в Дисковой утилите.")
            }
            try hdi(["detach", volume.path])
        }
        guard try attached(candidate) == nil else { throw Failure("Временный том остался подключён.") }
        if fm.fileExists(atPath: volume.path) {
            guard Darwin.rmdir(volume.path) == 0 else {
                throw Failure("Проверьте временную точку подключения.")
            }
        }
    }

    // Only call for the directory just created by this invocation.
    private func cleanup() throws {
        try disconnect()
        if fm.fileExists(atPath: candidate.path) {
            let attrs = try fm.attributesOfItem(atPath: candidate.path)
            guard attrs[.type] as? FileAttributeType == .typeDirectory,
                  candidate.resolvingSymlinksInPath().path == candidate.path else {
                throw Failure("Недопустимый путь к копии.")
            }
            try fm.removeItem(at: candidate)
        }
        guard Darwin.rmdir(work.path) == 0 else { throw Failure("Временный каталог не пуст.") }
    }

    @MainActor
    func checkInterrupted() throws {
        guard fm.fileExists(atPath: work.path) else { return }
        try disconnect()
        guard fm.fileExists(atPath: source.path) else {
            throw Failure("Основной образ не найден. Не удаляйте \(work.path).")
        }
        let answer = dialog("Осталась временная копия", "Смена пароля прервалась. Проверьте вход в основной образ с новым или прежним паролем. Временная копия может открываться старым паролем. После проверки перенесите её в безопасное место и уберите папку \(work.path).", ["Продолжить", "Показать в Finder"])
        if answer == 1 { NSWorkspace.shared.activateFileViewerSelecting([work]) }
    }

    private func checkPassword(_ password: Data) throws {
        guard try attached(candidate) == nil, !fm.fileExists(atPath: volume.path) else {
            throw Failure("Точка подключения временной копии занята.")
        }
        let arguments = ["attach", "-stdinpass", "-mountpoint", volume.path, "-noautoopen", "-nobrowse", "-plist", "-readonly", candidate.path]
        try hdi(arguments, password: password)
        guard let entry = try attached(candidate), mountedHere(entry, at: volume) else {
            throw Failure("Не удалось подтвердить подключение копии.")
        }
        try disconnect()
    }

    // Detect external changes to the disconnected bundle before committing.
    private struct Stamp: Equatable {
        let inode: UInt64
        let size: UInt64
        let modified: Date
    }

    private func snapshot() throws -> [String: Stamp] {
        var result = [String: Stamp]()
        var failure: Error?
        guard let tree = fm.enumerator(at: source, includingPropertiesForKeys: nil, options: [],
            errorHandler: { _, error in failure = error; return false }) else {
            throw Failure("Не удалось прочитать пакет образа.")
        }
        func add(_ url: URL) throws {
            let attrs = try fm.attributesOfItem(atPath: url.path)
            guard let kind = attrs[.type] as? FileAttributeType,
                  kind == .typeDirectory || kind == .typeRegular,
                  let id = (attrs[.systemFileNumber] as? NSNumber)?.uint64Value,
                  let size = (attrs[.size] as? NSNumber)?.uint64Value,
                  let modified = attrs[.modificationDate] as? Date else {
                throw Failure("Недопустимый объект в пакете образа.")
            }
            result[url.path] = Stamp(inode: id, size: size, modified: modified)
        }
        try add(source)
        for case let file as URL in tree { try add(file) }
        if let error = failure { throw error }
        return result
    }

    func run(old: Data, new: Data) throws -> ResultInfo {
        guard old != new, [old,new].allSatisfy({ (2...1025).contains($0.count) && $0.last == 0 && !$0.dropLast().contains(0) }) else {
            throw Failure("Проверьте старый и новый пароли.")
        }
        guard try attached(source) == nil, !fm.fileExists(atPath: mountURL.path) else {
            throw Failure("Сначала отключите хранилище.")
        }
        try verifyImage(at: source)
        let before = try snapshot()
        guard Darwin.mkdir(work.path, 0o700) == 0 else {
            throw Failure("Не удалось создать временную папку. Проверьте \(work.path).")
        }
        do {
            try checkLocation()
            var directory = work
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
            try fm.copyItem(at: source, to: candidate)
            try verifyImage(at: candidate)
            // Confirm the current password independently of any saved Touch ID.
            try checkPassword(old)
            do {
                var pair = old + new
                defer { pair.resetBytes(in: 0..<pair.count) }
                try hdi(["chpass", "-oldstdinpass", "-newstdinpass", candidate.path], password: pair)
            } catch AttachError.passwordRejected {
                throw Failure("macOS не приняла смену пароля копии.")
            }
            try verifyImage(at: candidate)
            // A successful chpass exit is not evidence that the password changed.
            do {
                try checkPassword(old)
                throw Failure("Копия всё ещё открывается старым паролем.")
            } catch AttachError.passwordRejected {
                // Expected. Clear any empty mount point left by hdiutil.
                try disconnect()
            }
            do {
                try checkPassword(new)
            } catch AttachError.passwordRejected {
                throw Failure("Новый пароль не прошёл проверку на копии.")
            }
            try checkLocation()
            guard try attached(source) == nil, try attached(candidate) == nil,
                  !fm.fileExists(atPath: mountURL.path), try snapshot() == before else {
                throw Failure("Исходный образ изменился или снова подключён.")
            }
            let status = vl_swap_images(source.path, candidate.path)
            guard status == 0 else {
                throw Failure("Не удалось атомарно заменить пакет образа (код \(status)).")
            }
        } catch {
            let problem = error
            do { try cleanup() }
            catch {
                throw Failure("Операция прервана. Проверьте подключение временной копии в Дисковой утилите и папку \(work.path).\n\(error.localizedDescription)")
            }
            throw problem
        }
        // Past this point the new password is active, even if cleanup fails.
        do { try cleanup() }
        catch {
            return ResultInfo(warning: "Не удалось удалить временный пакет. Он может открываться старым паролем. Проверьте \(work.path).")
        }
        return ResultInfo(warning: nil)
    }
}

@MainActor
enum PasswordChangeUI {
    private struct Input {
        var old: Data
        var new: Data
        let touch: Bool
        mutating func clear() {
            old.resetBytes(in: 0..<old.count)
            new.resetBytes(in: 0..<new.count)
        }
    }

    private static func prompt(_ hint: String?) -> Input? {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Сменить пароль хранилища"
        let instructions = "Введите текущий пароль образа и новый пароль дважды. Изменится пароль образа. Файлы внутри останутся без изменений. Старые резервные копии сохранят прежний пароль."
        let form = NSView(frame: NSRect(x: 0, y: 0, width: 330, height: 100))
        let fields = ["Текущий пароль", "Новый пароль", "Повторите новый пароль"].enumerated().map { index, title in
            let field = NSSecureTextField(frame: NSRect(x: 0, y: CGFloat(72 - index * 36), width: 330, height: 26))
            field.placeholderString = title
            form.addSubview(field)
            return field
        }
        defer { for field in fields { field.stringValue = "" } }
        fields[0].nextKeyView = fields[1]
        fields[1].nextKeyView = fields[2]
        alert.accessoryView = form
        alert.addButton(withTitle: "Сменить пароль")
        alert.addButton(withTitle: "Отмена").keyEquivalent = "\u{1b}"
        if TouchUnlock.configured && TouchUnlock.available {
            alert.showsSuppressionButton = true
            alert.suppressionButton?.title = "Снова включить Touch ID"
            alert.suppressionButton?.state = .on
        }
        alert.window.initialFirstResponder = fields[0]
        alert.informativeText = hint ?? instructions
        while alert.runModal() == .alertFirstButtonReturn {
            let current = fields[0].stringValue.utf8
            let next = fields[1].stringValue.utf8
            guard (1...1024).contains(current.count), (1...1024).contains(next.count),
                  !current.contains(0), !next.contains(0) else {
                alert.informativeText = "Каждый пароль должен содержать от 1 до 1024 байт UTF-8 без нулевых байтов."
                continue
            }
            guard next.elementsEqual(fields[2].stringValue.utf8) else {
                fields[2].stringValue = ""
                alert.informativeText = "Новые пароли не совпадают."
                continue
            }
            guard !current.elementsEqual(next) else {
                alert.informativeText = "Новый пароль совпадает с текущим."
                continue
            }
            return Input(old: Data(current) + Data([0]), new: Data(next) + Data([0]),
                         touch: alert.showsSuppressionButton && alert.suppressionButton?.state == .on)
        }
        return nil
    }

    private static func progress() -> NSPanel {
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 390, height: 94),
                            styleMask: [.titled], backing: .buffered, defer: false)
        panel.title = "Смена пароля"
        panel.isReleasedWhenClosed = false
        let label = NSTextField(labelWithString: "Проверка копии образа…")
        label.frame = NSRect(x: 20, y: 49, width: 350, height: 24)
        let bar = NSProgressIndicator(frame: NSRect(x: 20, y: 19, width: 350, height: 20))
        bar.isIndeterminate = true
        panel.contentView?.addSubview(label)
        panel.contentView?.addSubview(bar)
        panel.center()
        panel.makeKeyAndOrderFront(nil)
        bar.startAnimation(nil)
        return panel
    }

    static func run(cancelled: () -> Bool) async {
        var hint: String?
        while !cancelled(), var input = prompt(hint) {
            if cancelled() { input.clear(); return }
            guard NSRunningApplication.runningApplications(withBundleIdentifier: obsidianID).isEmpty else {
                input.clear()
                dialog("Пароль не изменён", "Сначала завершите Obsidian.")
                return
            }
            defer { input.clear() }
            let panel = progress()
            let result: PasswordChange.ResultInfo
            do {
                result = try await Task.detached(priority: .userInitiated) { [old = input.old, new = input.new] in
                    try PasswordChange(source: imageURL).run(old: old, new: new)
                }.value
            } catch AttachError.passwordRejected {
                panel.close()
                hint = "Неверный текущий пароль. Исходный образ не изменён. Повторите ввод."
                continue
            } catch {
                panel.close()
                input.clear()
                dialog("Пароль не изменён", error.localizedDescription + "\nИсходный образ сохранён.")
                return
            }
            panel.close()
            var message = "При следующем запуске используйте новый пароль."
            if let warning = result.warning { message += "\n\n" + warning }
            if TouchUnlock.configured {
                do { try TouchUnlock.disable() }
                catch { message += "\nНе удалось удалить старую привязку Touch ID." }
                if input.touch && !cancelled() {
                    do {
                        try await TouchUnlock.enroll(input.new)
                        message += "\nTouch ID настроен."
                    } catch { message += "\nНастройка Touch ID не завершена. Войдите по новому паролю." }
                } else { message += "\nTouch ID потребуется настроить заново." }
            }
            input.clear()
            dialog("Пароль изменён", message)
            return
        }
    }
}
