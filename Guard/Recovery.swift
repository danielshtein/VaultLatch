import AppKit
import Darwin

// This process has no password access. All AppKit work is deferred until EOF
// on an armed session, i.e. the owner exited without confirming a clean stop.
@MainActor
func recover(_ state: VLState, source: URL, mount: URL) throws {
    let rotating = state.state == Int32(VL_ROTATING)
    let work = source.deletingLastPathComponent().appendingPathComponent(".VaultLatch-change")
    let image = rotating ? work.appendingPathComponent("Candidate.sparsebundle") : source
    let point = rotating ? work.appendingPathComponent("Mount") : mount
    let expected: UInt64? = state.device == 0 ? nil : state.device
    guard image.resolvingSymlinksInPath().path == image.path else {
        throw Failure("Путь к пакету изменился.")
    }
    // A child hdiutil may still be finishing an attach after its owner died.
    var current = try attached(image)
    if current == nil && expected == nil {
        for _ in 0..<6 {
            Thread.sleep(forTimeInterval: 0.5)
            current = try attached(image)
            if current != nil { break }
        }
    }
    guard let entry = current else { return }
    guard mountedHere(entry, at: point) else { throw Failure("Точка подключения изменилась.") }
    if let id = expected, try deviceID(at: point) != id {
        throw Failure("Идентификатор подключённого тома изменился.")
    }
    if !rotating && source == imageURL {
        let apps = NSRunningApplication.runningApplications(withBundleIdentifier: obsidianID)
        if let app = apps.first(where: { $0.processIdentifier == state.client && !$0.isTerminated }) {
            _ = app.terminate()
            let end = Date().addingTimeInterval(12)
            while !app.isTerminated && Date() < end {
                RunLoop.current.run(until: Date().addingTimeInterval(0.25))
            }
        }
        guard NSRunningApplication.runningApplications(withBundleIdentifier: obsidianID)
                .allSatisfy({ $0.isTerminated }) else {
            throw Failure("Сохраните изменения и завершите Obsidian через ⌘Q.")
        }
    }
    try verifiedDetach(image, at: point, expected: expected)
}

