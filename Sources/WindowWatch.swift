import AppKit
import ApplicationServices

// Optional Accessibility integration. A missing window list is never treated as an empty one.
final class WindowWatch {
    var observer: AXObserver?
    var target: AXUIElement?
    var sawWindow = false
    var pending: DispatchWorkItem?
    var lastClosed: (() -> Void)?
    var stateChanged: ((Bool) -> Void)?
    var armed = false
    var initialTries = 0
    var failures = 0

    func stop() {
        pending?.cancel()
        pending = nil
        if let ref = observer {
            CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(ref), .commonModes)
        }
        observer = nil
        target = nil
        lastClosed = nil
        stateChanged = nil
    }
    func start(_ pid: pid_t) {
        guard AXIsProcessTrusted() else { return }
        if observer != nil { schedule(); return }
        let targetApp = AXUIElementCreateApplication(pid)
        var ref: AXObserver?
        let result = AXObserverCreate(pid, { _, _, _, context in
            guard let context = context else { return }
            Unmanaged<WindowWatch>.fromOpaque(context).takeUnretainedValue().schedule()
        }, &ref)
        guard result == .success, let ref = ref else { return }
        target = targetApp
        observer = ref
        CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(ref), .commonModes)
        schedule()
    }
    func schedule() {
        pending?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.check() }
        pending = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6, execute: work)
    }
    func check() {
        guard let target = target, let observer = observer else { return }
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        // Retry only during startup if the Electron UI is not ready yet.
        defer {
            if !armed && !sawWindow && initialTries < 5 {
                initialTries += 1
                schedule()
            }
        }
        for event in [kAXWindowCreatedNotification, kAXFocusedWindowChangedNotification, kAXUIElementDestroyedNotification] {
            _ = AXObserverAddNotification(observer, target, event as CFString, ctx)
        }
        var result: CFTypeRef?
        guard AXUIElementCopyAttributeValue(target, kAXWindowsAttribute as CFString, &result) == .success,
              let windows = result as? [AXUIElement] else {
            armed = false
            stateChanged?(false)
            if sawWindow && failures < 3 {
                failures += 1
                schedule()
            }
            return
        }
        failures = 0
        if windows.isEmpty && sawWindow {
            sawWindow = false
            lastClosed?()
        } else if !windows.isEmpty {
            sawWindow = true
            armed = true
            for window in windows {
                let code = AXObserverAddNotification(observer, window, kAXUIElementDestroyedNotification as CFString, ctx)
                if code != .success && code != .notificationAlreadyRegistered { armed = false }
            }
            stateChanged?(armed)
        }
    }
}

