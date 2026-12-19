import Foundation
import Darwin

@MainActor
final class SessionGuard {
    private let child = Process()
    private let input = Pipe()
    private var stopped = false
    private var armed = false
    var unexpectedExit: (() -> Void)?

    func start() throws {
        let parent = imageURL.deletingLastPathComponent()
        try fm.createDirectory(at: parent, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        let attrs = try fm.attributesOfItem(atPath: parent.path)
        guard attrs[.type] as? FileAttributeType == .typeDirectory,
              (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
              parent.resolvingSymlinksInPath().path == parent.path else {
            throw Failure("Проверьте владельца и путь каталога VaultLatch.")
        }
        if let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue, mode & 0o077 != 0 {
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: parent.path)
        }
        let output = Pipe()
        child.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/VaultLatchGuard")
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        guard vl_ignore_pipe_signal(input.fileHandleForWriting.fileDescriptor) == 0 else {
            throw Failure("Не удалось настроить канал аварийного извлечения.")
        }
        child.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self = self, !self.stopped else { return }
                self.unexpectedExit?()
            }
        }
        try child.run()
        guard output.fileHandleForReading.readData(ofLength: 1) == Data([82]) else {
            throw Failure("Другой сеанс VaultLatch ещё работает или каталог приложения недоступен.")
        }
    }
    private func send(_ line: String) throws {
        guard child.isRunning, !stopped else { throw Failure("Контроль аварийного извлечения остановлен.") }
        try input.fileHandleForWriting.write(contentsOf: Data((line + "\n").utf8))
    }
    func arm() throws {
        if !armed { try send("ARM"); armed = true }
    }
    func mounted(_ id: UInt64) throws { try send("D\(id)") }
    func launched(_ pid: pid_t) throws { try send("P\(pid)") }
    func rotating() throws { try send("ROTATE") }
    func stop() {
        guard !stopped else { return }
        if child.isRunning { try? send("STOP") }
        stopped = true
        try? input.fileHandleForWriting.close()
    }
}
