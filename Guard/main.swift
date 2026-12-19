import AppKit
import Darwin

var state = VLState()
let result = vl_watch(imageURL.deletingLastPathComponent().path, &state)
if result < 0 { exit(1) }
if result > 0 {
    MainActor.assumeIsolated {
        while true {
            do {
                try recover(state, source: imageURL, mount: mountURL)
                break
            } catch {
                let app = NSApplication.shared
                app.setActivationPolicy(.accessory)
                app.activate(ignoringOtherApps: true)
                let alert = NSAlert()
                alert.messageText = "VaultLatch завершился аварийно"
                alert.informativeText = "Блокировка не подтверждена. " + error.localizedDescription +
                    "\n\nЗакройте файлы на томе и повторите попытку. При выходе проверьте том в Дисковой утилите."
                alert.addButton(withTitle: "Повторить")
                alert.addButton(withTitle: "Выйти без проверки")
                if alert.runModal() != .alertFirstButtonReturn { break }
            }
        }
    }
}
