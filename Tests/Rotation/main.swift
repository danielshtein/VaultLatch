// Optional macOS-only integration test. Isolated random test image, no real vault.
import AppKit
import Darwin

@MainActor @discardableResult
func dialog(_ title: String, _ detail: String, _ options: [String] = ["OK"]) -> Int {
    fatalError("Unexpected UI in isolated test")
}

func require(_ condition: Bool, _ why: String) throws {
    if !condition { throw Failure(why) }
}

@MainActor
func testRotation() throws {
    let dir = fm.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("VaultLatch-" + UUID().uuidString)
    try fm.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    let testImage = dir.appendingPathComponent("Test.sparsebundle")
    let testMount = dir.appendingPathComponent("Check")
    let operation = PasswordChange(source: testImage)
    let old = Data(("Старый-" + UUID().uuidString + "\0").utf8)
    let new = Data(("Новый-" + UUID().uuidString + "\0").utf8)
    let wrong = Data((UUID().uuidString + "\0").utf8)
    let note = testMount.appendingPathComponent("LockedNotes/Пример.md")
    let plain = testMount.appendingPathComponent("LockedNotes/Plain.md")
    let metadata = testMount.appendingPathComponent(".vaultlatch-keys-v1")
    let sample = Data("Сохранить текст и [[ссылку]] 🗂\r\n".utf8)
    func attach(_ password: Data) throws {
        try hdi(["attach", "-stdinpass", "-mountpoint", testMount.path, "-noautoopen", "-nobrowse", "-plist", testImage.path], password: password)
        guard let entry = try attached(testImage), mountedHere(entry, at: testMount) else { throw Failure("Unexpected test mount") }
    }
    func detach() throws {
        if let entry = try attached(testImage), mountedHere(entry, at: testMount) {
            try hdi(["detach", testMount.path])
        }
        try require(try attached(testImage) == nil, "Test disk is busy")
    }
    defer {
        do {
            try detach()
            // Never recurse into an unexpected or mounted volume.
            if !fm.fileExists(atPath: dir.appendingPathComponent(".VaultLatch-change").path) {
                try fm.removeItem(at: testImage)
                _ = Darwin.rmdir(testMount.path)
                _ = Darwin.rmdir(dir.path)
            }
        } catch { print("Check temporary directory:", dir.path) }
    }
    try hdi(["create", "-size", "256m", "-type", "SPARSEBUNDLE", "-fs", "APFS", "-volname", "VaultLatchTest",
             "-encryption", "AES-256", "-stdinpass", testImage.path], password: old)
    try attach(old)
    try fm.createDirectory(at: note.deletingLastPathComponent(), withIntermediateDirectories: false)
    let settings = Data("[\"one\",\"vaultlatch\",\"two\"]".utf8)
    guard let changed = try Upgrade.disablingLegacy(in: settings) else { throw Failure("Expected upgrade") }
    try require(try JSONDecoder().decode([String].self, from: changed) == ["one","two"], "Other plugins changed")
    try require(try Upgrade.disablingLegacy(in: changed) == nil, "Upgrade not idempotent")
    let journal = testMount.appendingPathComponent(".vaultlatch-open-v1")
    try fm.createDirectory(at: journal, withIntermediateDirectories: false)
    let pending = journal.appendingPathComponent("note.json")
    try sample.write(to: pending)
    var rejected = false
    do { try Upgrade.checkJournal(testMount) } catch { rejected = true }
    try require(rejected, "Unfinished journal ignored")
    try fm.moveItem(at: pending, to: journal.appendingPathComponent("note.saved"))
    try Upgrade.checkJournal(testMount)
    try sample.write(to: plain)
    let opaque = Data("Opaque payload. Preserve bytes as is.\n".utf8)
    try opaque.write(to: note)
    try Data(repeating: 81, count: 64).write(to: metadata)
    let id = try deviceID(at: testMount)
    var mismatch = false
    do { try verifiedDetach(testImage, at: testMount, expected: id + 1) } catch { mismatch = true }
    try require(mismatch, "Wrong device accepted")
    try require(try deviceID(at: testMount) == id, "Test disk detached unexpectedly")
    var session = VLState()
    session.state = Int32(VL_MOUNTED)
    session.device = id
    try recover(session, source: testImage, mount: testMount)
    try require(try attached(testImage) == nil, "Recovery did not eject the test image")
    do {
        _ = try operation.run(old: wrong, new: new)
        throw Failure("Wrong password accepted")
    } catch AttachError.passwordRejected {}
    try attach(old)
    try require(try Data(contentsOf: note) == opaque, "Original changed on failure")
    try detach()
    let result = try operation.run(old: old, new: new)
    try require(result.warning == nil, "Unexpected cleanup warning")
    do {
        try attach(old)
        throw Failure("Previous password accepted")
    } catch AttachError.passwordRejected {}
    try attach(new)
    try require(try Data(contentsOf: plain) == sample, "Ordinary note changed")
    try require(try Data(contentsOf: note) == opaque, "Opaque data changed")
    try require(try Data(contentsOf: metadata) == Data(repeating: 81, count: 64), "Legacy metadata changed")
    try require(try Data(contentsOf: journal.appendingPathComponent("note.saved")) == sample, "Archive changed")
    try detach()
}
do {
    try MainActor.assumeIsolated { try testRotation() }
    print("OK · password change, failure rollback, device checks, upgrade and byte preservation")
} catch {
    print("FAILED ·", error.localizedDescription)
    exit(1)
}
