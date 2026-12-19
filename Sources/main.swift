import AppKit
import ApplicationServices

@MainActor
@discardableResult
func dialog(_ title: String, _ detail: String, _ options: [String] = ["OK"]) -> Int {
    NSApp.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = detail
    for option in options { alert.addButton(withTitle: option) }
    return alert.runModal().rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
}

@MainActor
final class Session: NSObject, NSApplicationDelegate {
    private let workspace = NSWorkspace.shared
    private var status: NSStatusItem?
    private var stateLabel: NSMenuItem?
    private var client: NSRunningApplication?
    private var ownsMount = false
    private var closing = false
    private var changingPassword = false
    private var readyToExit = false
    private let watch = WindowWatch()
    private let monitor = SessionGuard()
    private var volumeID: UInt64?
    private var quitPending = false
    private var quitAttempt = 0
    private var guardFailed = false
    private var safetyClose = false
    private var safetyEnabled: Bool {
        (UserDefaults.standard.object(forKey: "lockOnSleepV7") as? Bool) ?? true
    }

    @objc func toggleSafety(_ item: NSMenuItem) {
        let enabled = !safetyEnabled
        UserDefaults.standard.set(enabled, forKey: "lockOnSleepV7")
        item.state = enabled ? .on : .off
    }

    @objc func protectSession(_ note: Notification) {
        guard safetyEnabled, !readyToExit else { return }
        safetyClose = true
        changingPassword = false
        status?.button?.title = " !"
        if NSApp.modalWindow != nil { NSApp.abortModal() }
        if !closing && client != nil { lock() }
    }

    @objc func checkAfterWake(_ note: Notification) {
        if safetyClose && !closing && client != nil { lock() }
    }

    private func observeSession() {
        for event in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                      NSWorkspace.sessionDidResignActiveNotification] {
            workspace.notificationCenter.addObserver(self, selector: #selector(protectSession(_:)),
                name: event, object: nil)
        }
        workspace.notificationCenter.addObserver(self, selector: #selector(checkAfterWake(_:)),
            name: NSWorkspace.didWakeNotification, object: nil)
        // Best effort only. This distributed notification is not a guaranteed macOS API.
        DistributedNotificationCenter.default().addObserver(self,
            selector: #selector(protectSession(_:)), name: Notification.Name("com.apple.screenIsLocked"), object: nil)
    }

    @objc func requestPasswordChange() {
        guard !closing, !quitPending, !changingPassword, ownsMount, let app = client, !app.isTerminated else { return }
        guard dialog("Перейти к смене пароля?",
            "Сначала VaultLatch закроет Obsidian и извлечёт том. Понадобятся текущий и новый пароли образа. Сохраните резервную копию отключённого образа.",
            ["Закрыть Obsidian и продолжить", "Отмена"]) == 0 else { return }
        guard !closing, !safetyClose else { return }
        if Upgrade.hasOldKey {
            guard dialog("Пароль старых заметок останется прежним",
                "Если вы использовали VL1, снимите защиту в версии 0.7.0 до смены пароля. Смена пароля здесь относится только к образу.",
                ["Отмена", "Изменить пароль образа"]) == 1 else { return }
        }
        guard !closing, !safetyClose else { return }
        changingPassword = true
        lock()
    }

    @objc func disableTouchID(_ sender: NSMenuItem) {
        guard !closing, ownsMount, TouchUnlock.configured else { return }
        guard dialog("Отключить Touch ID?", "Локальная зашифрованная копия пароля будет удалена. При следующем запуске потребуется пароль хранилища.", ["Отключить", "Отмена"]) == 0 else { return }
        do {
            try TouchUnlock.disable()
            sender.isHidden = true
        } catch { dialog("Не удалось отключить Touch ID", error.localizedDescription) }
    }

    func applicationDidFinishLaunching(_ note: Notification) {
        Task { @MainActor in await self.begin() }
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if readyToExit { return .terminateNow }
        if client != nil { DispatchQueue.main.async { self.lock() } }
        return .terminateCancel
    }
    func finish() {
        monitor.stop()
        readyToExit = true
        NSApp.terminate(nil)
    }
    @objc func requestAccess() {
        if AXIsProcessTrusted() {
            if let app = client { watch.start(app.processIdentifier) }
            return
        }
        let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true]
        _ = AXIsProcessTrustedWithOptions(options as CFDictionary)
    }
    func begin() async {
        guard let installed = workspace.urlForApplication(withBundleIdentifier: obsidianID) else {
            dialog("Obsidian не найден", "Установите и один раз запустите Obsidian, затем выйдите через ⌘Q.")
            return finish()
        }
        guard NSRunningApplication.runningApplications(withBundleIdentifier: obsidianID).isEmpty else {
            dialog("Obsidian уже запущен", "Завершите его через ⌘Q и снова запустите VaultLatch. Если том уже открыт, проверьте его в Finder.")
            return finish()
        }
        if !AXIsProcessTrusted() && !UserDefaults.standard.bool(forKey: "offeredAX") {
            let action = dialog("Закрывать том вместе с последним окном?", "Для этого VaultLatch нужно разрешение «Универсальный доступ». Включите его для VaultLatch и снова запустите приложение. Без разрешения используйте ⌘Q или значок замка.",
                                ["Запросить доступ", "Продолжить без доступа"])
            UserDefaults.standard.set(true, forKey: "offeredAX")
            if action == 0 {
                requestAccess()
                return finish()
            }
        }
        var attemptedMount = false
        do {
            monitor.unexpectedExit = { [weak self] in
                guard let self = self else { return }
                self.guardFailed = true
                self.changingPassword = false
                self.safetyClose = true
                if !self.closing {
                    if NSApp.modalWindow != nil { NSApp.abortModal() }
                    if self.client != nil { self.lock() }
                }
            }
            try monitor.start()
            observeSession()
            try PasswordChange(source: imageURL).checkInterrupted()
            if fm.fileExists(atPath: imageURL.path), let previous = try attached() {
                guard mountedHere(previous) else {
                    throw Failure("Образ уже подключён в другом месте. Проверьте его и извлеките в Дисковой утилите.")
                }
                ownsMount = true
                try verifiedDetach(imageURL, at: mountURL)
                ownsMount = false
            }
            guard !fm.fileExists(atPath: mountURL.path) else {
                throw Failure("Путь \(mountURL.path) занят. Проверьте подключённые тома в Finder.")
            }
            guard try await unlockImage(cancelled: { self.safetyClose }, willAttach: {
                try self.monitor.arm()
                attemptedMount = true
            }, didAttach: {
                self.ownsMount = true
                let current = try deviceID(at: mountURL)
                self.volumeID = current
                try self.monitor.mounted(current)
            }) else { return finish() }
            guard !safetyClose else { return detach() }
            try confirmVolume()
            try Upgrade.checkJournal(mountURL)
            guard try prepareFolder(), !safetyClose else { return detach() }
            guard try Upgrade.prepare(), !safetyClose else { return detach() }
            let arguments = try cacheArguments()
            let id = registeredID()
            if id == nil {
                let action = dialog("Добавьте папку в Obsidian", "В окне выбора хранилища нажмите «Открыть папку как хранилище». Нажмите ⇧⌘G и введите путь ниже.\n\n\(notes.path)\n\nПри следующих запусках VaultLatch попробует открыть её по ID.", ["Открыть Obsidian", "Отмена"])
                guard action == 0 else { return detach() }
            }
            if safetyClose { return detach() }
            workspace.notificationCenter.addObserver(self, selector: #selector(terminated(_:)),
                name: NSWorkspace.didTerminateApplicationNotification, object: nil)
            try confirmVolume()
            guard NSRunningApplication.runningApplications(withBundleIdentifier: obsidianID).isEmpty else {
                throw Failure("Obsidian запущен параллельно. Завершите его и повторите вход.")
            }
            let config = NSWorkspace.OpenConfiguration()
            config.arguments = arguments
            let completion: @Sendable (NSRunningApplication?, Error?) -> Void = { app, error in
                DispatchQueue.main.async {
                    guard let app = app, app.bundleIdentifier == obsidianID else {
                        return self.detach(problem: error?.localizedDescription ?? "Не удалось запустить Obsidian.")
                    }
                    self.client = app
                    if app.isTerminated { return self.detach() }
                    self.showMenu()
                    do { try self.monitor.launched(app.processIdentifier) }
                    catch { self.guardFailed = true; self.safetyClose = true }
                    if self.safetyClose { return self.lock() }
                    self.watch.lastClosed = { [weak self] in self?.lock() }
                    self.watch.start(app.processIdentifier)
                }
            }
            if let id = id, let uri = URL(string: "obsidian://open?vault=" + id) {
                workspace.open([uri], withApplicationAt: installed, configuration: config, completionHandler: completion)
            } else {
                workspace.openApplication(at: installed, configuration: config, completionHandler: completion)
            }
        } catch {
            if attemptedMount, !ownsMount, let current = try? attached(), mountedHere(current) { ownsMount = true }
            let hint = attemptedMount && !ownsMount
                ? "\n\nПроверьте в Дисковой утилите, подключён ли том VaultLatch."
                : ""
            if ownsMount { detach(problem: error.localizedDescription) }
            else {
                dialog("Запуск остановлен", error.localizedDescription + hint)
                finish()
            }
        }
    }
    private func confirmVolume() throws {
        guard let id = volumeID, try deviceID(at: mountURL) == id,
              let info = try attached(), mountedHere(info) else {
            throw Failure("Не удалось подтвердить точку подключения образа.")
        }
    }
    func showMenu() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        status = item
        item.button?.image = NSImage(systemSymbolName: "lock.open.fill", accessibilityDescription: "VaultLatch открыт")
        item.button?.toolTip = "Зашифрованный том подключён"
        let menu = NSMenu()
        stateLabel = menu.addItem(withTitle: "Том открыт · выход через ⌘Q", action: nil, keyEquivalent: "")
        watch.stateChanged = { [weak self] active in
            self?.stateLabel?.title = active ? "Том открыт · наблюдение за окнами" : "Том открыт · выход через ⌘Q"
        }
        menu.addItem(withTitle: "Сменить пароль хранилища…", action: #selector(requestPasswordChange), keyEquivalent: "").target = self
        if TouchUnlock.configured {
            menu.addItem(withTitle: "Отключить Touch ID…", action: #selector(disableTouchID(_:)), keyEquivalent: "").target = self
        }
        menu.addItem(withTitle: "Включить наблюдение за окнами", action: #selector(requestAccess), keyEquivalent: "").target = self
        let safety = menu.addItem(withTitle: "Завершать Obsidian при блокировке экрана и сне",
                                  action: #selector(toggleSafety(_:)), keyEquivalent: "")
        safety.target = self
        safety.state = safetyEnabled ? .on : .off
        menu.addItem(.separator())
        menu.addItem(withTitle: "Завершить Obsidian и извлечь том", action: #selector(lock), keyEquivalent: "").target = self
        item.menu = menu
    }
    @objc func lock() {
        guard !closing, !quitPending, let app = client else { return }
        if app.isTerminated { return detach() }
        quitPending = true
        quitAttempt += 1
        let attempt = quitAttempt
        if !app.terminate() {
            quitPending = false
            if app.isTerminated { return detach() }
            changingPassword = false
            dialog("Том остаётся открытым", "Сохраните изменения и завершите Obsidian через ⌘Q.")
        } else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in
                guard let self = self, !self.closing, self.quitAttempt == attempt else { return }
                self.quitPending = false
                if self.client?.isTerminated != false { return self.detach() }
                if self.changingPassword {
                    self.changingPassword = false
                    dialog("Смена пароля отменена", "Obsidian ещё работает. Проверьте диалоги сохранения и повторите операцию.")
                    return
                }
                dialog("Том остаётся открытым", "Obsidian ещё работает. Проверьте диалоги сохранения и завершите приложение через ⌘Q.")
            }
        }
    }
    @objc func terminated(_ note: Notification) {
        guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
              app.processIdentifier == client?.processIdentifier else { return }
        detach()
    }
    func detach(problem: String? = nil) {
        guard !closing else { return }
        closing = true
        watch.stop()
        status?.menu = nil
        workspace.notificationCenter.removeObserver(self, name: NSWorkspace.didTerminateApplicationNotification, object: nil)
        while ownsMount {
            do {
                try verifiedDetach(imageURL, at: mountURL, expected: volumeID)
                guard !fm.fileExists(atPath: mountURL.path) else {
                    throw Failure("Не удалось подтвердить извлечение тома.")
                }
                ownsMount = false
            } catch {
                status?.button?.title = " !"
                let response = dialog("Блокировка не подтверждена", error.localizedDescription +
                    "\nЗакройте файлы на томе и повторите попытку. При выходе без проверки данные могут остаться доступны. Извлечь том вручную можно в Дисковой утилите.",
                    ["Повторить", "Выйти без проверки"])
                if response == 1 { break }
            }
        }
        if let detail = problem { dialog("Запуск остановлен", detail) }
        if guardFailed { dialog("Контроль аварийного извлечения остановлен", "Проверьте состояние тома перед повторным запуском.") }
        if changingPassword && !ownsMount && !safetyClose {
            guard NSRunningApplication.runningApplications(withBundleIdentifier: obsidianID).isEmpty else {
                dialog("Пароль не изменён", "Obsidian ещё работает.")
                return finish()
            }
            do { try monitor.rotating() }
            catch { dialog("Пароль не изменён", error.localizedDescription); return finish() }
            Task { @MainActor in
                await PasswordChangeUI.run(cancelled: { self.safetyClose })
                self.finish()
            }
            return
        }
        finish()
    }
}

// AppKit starts synchronously on the main thread. Keep its weak delegate alive.
MainActor.assumeIsolated {
    let application = NSApplication.shared
    let session = Session()
    application.setActivationPolicy(.accessory)
    application.delegate = session
    withExtendedLifetime(session) {
        application.run()
    }
}
