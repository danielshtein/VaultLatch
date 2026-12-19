import Foundation
import Darwin

let fm = FileManager.default
let imageURL = fm.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/VaultLatch/Notes.sparsebundle")
let mountURL = URL(fileURLWithPath: "/Volumes/VaultLatch", isDirectory: true)

struct Failure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum AttachError: Error {
    case passwordRejected
}

// An exit code of 1 also covers permissions, a busy mount point and damaged images.
// Match the actual failure, even if a deprecation warning precedes it on stderr.
private func passwordWasRejected(_ diagnostic: String) -> Bool {
    let messages = [
        "authentication error", "authentication failed", "incorrect password",
        "wrong password", "ошибка аутентификации", "неверный пароль"
    ]
    return diagnostic.lowercased().components(separatedBy: .newlines).contains { line in
        let text = line.trimmingCharacters(in: .whitespacesAndNewlines)
        return messages.contains { text == $0 || text.hasSuffix(" - " + $0) || text.hasSuffix(": " + $0) }
    }
}

// Keep diagnostics separate from the plist. Drain both streams concurrently.
@discardableResult
func hdi(_ arguments: [String], password: Data? = nil) throws -> Data {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
    task.arguments = arguments
    let stdout = Pipe()
    let stderr = Pipe()
    task.standardOutput = stdout
    task.standardError = stderr
    if let password = password {
        // chpass reads two separately terminated strings, in option order.
        let pair = arguments.starts(with: ["chpass", "-oldstdinpass", "-newstdinpass"])
        let fields: [Data.SubSequence] = password.split(separator: UInt8(0), omittingEmptySubsequences: false)
        guard pair || arguments.contains("-stdinpass"), fields.count == (pair ? 3 : 2),
              password.last == 0, fields.dropLast().allSatisfy({ (1...1024).contains($0.count) }) else {
            throw Failure("Некорректный формат пароля.")
        }
        let input = Pipe()
        try input.fileHandleForWriting.write(contentsOf: password)
        try input.fileHandleForWriting.close()
        task.standardInput = input.fileHandleForReading
    } else {
        task.standardInput = FileHandle.nullDevice
    }
    try task.run()
    var errorBytes = Data()
    let readErrors = DispatchWorkItem {
        errorBytes = stderr.fileHandleForReading.readDataToEndOfFile()
    }
    DispatchQueue.global(qos: .userInitiated).async(execute: readErrors)
    let bytes = stdout.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    readErrors.wait()
    guard task.terminationStatus == 0 else {
        let diagnostic = String(decoding: errorBytes, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: fm.homeDirectoryForCurrentUser.path, with: "~")
        if ["attach", "chpass"].contains(arguments.first ?? ""), passwordWasRejected(diagnostic) {
            throw AttachError.passwordRejected
        }
        let reason = diagnostic.isEmpty ? "Система не вернула текст ошибки." : String(diagnostic.suffix(1000))
        throw Failure("hdiutil \(arguments[0]) · код \(task.terminationStatus)\n\n\(reason)")
    }
    return bytes
}

typealias Record = [String: Any]
private func record(_ data: Data) throws -> Record {
    guard let value = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? Record
    else { throw Failure("Не удалось прочитать ответ hdiutil.") }
    return value
}
func attached(_ image: URL = imageURL) throws -> Record? {
    guard let all = try record(hdi(["info", "-plist"]))["images"] as? [Record] else {
        throw Failure("Не удалось проверить подключённые образы.")
    }
    let expected = image.resolvingSymlinksInPath().path
    let matches = all.filter {
        guard let path = $0["image-path"] as? String else { return false }
        return URL(fileURLWithPath: path).resolvingSymlinksInPath().path == expected
    }
    guard matches.count <= 1 else { throw Failure("Один образ подключён несколько раз.") }
    return matches.first
}
func mountedHere(_ entry: Record, at point: URL = mountURL) -> Bool {
    let entities = entry["system-entities"] as? [Record] ?? []
    return entities.contains { ($0["mount-point"] as? String) == point.path }
}

let obsidianID = "md.obsidian"

func deviceID(at point: URL) throws -> UInt64 {
    var details = stat()
    guard lstat(point.path, &details) == 0, (details.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR),
          details.st_dev != 0, point.resolvingSymlinksInPath().path == point.path else {
        throw Failure("Не удалось определить устройство тома.")
    }
    return UInt64(UInt32(bitPattern: details.st_dev))
}

func verifiedDetach(_ image: URL, at point: URL, expected: UInt64? = nil) throws {
    if let info = try attached(image) {
        guard mountedHere(info, at: point) else { throw Failure("Точка подключения образа изменилась.") }
        if let number = expected, try deviceID(at: point) != number {
            throw Failure("Устройство тома изменилось. Отключение отменено.")
        }
        try hdi(["detach", point.path])
    }
    guard try attached(image) == nil else { throw Failure("Образ всё ещё подключён.") }
}
