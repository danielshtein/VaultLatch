import Foundation
import Security
import LocalAuthentication
import CryptoKit
import Darwin

// The app is locally signed. No persistent Keychain group or saved plaintext
// is required. The opaque private key can only be used by this Secure Enclave.
enum TouchUnlock {
    private static let file = imageURL.deletingLastPathComponent()
        .appendingPathComponent("TouchID-v1.json")
    private static let purpose = Data("VaultLatch/Notes.sparsebundle/TouchID/v1".utf8)
    private typealias EnclaveKey = SecureEnclave.P256.KeyAgreement.PrivateKey

    private struct Envelope: Codable {
        let version: Int
        let deviceKey: Data
        let peer: Data
        let sealed: Data

        var valid: Bool {
            version == 1 && (1...32768).contains(deviceKey.count) &&
            peer.count == 65 && (30...1053).contains(sealed.count)
        }
    }

    static var configured: Bool { fm.fileExists(atPath: file.path) }

    static var available: Bool {
        let context = LAContext()
        defer { context.invalidate() }
        return supportsTouchID(context)
    }

    private static func supportsTouchID(_ context: LAContext) -> Bool {
        SecureEnclave.isAvailable &&
        context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) &&
        context.biometryType == .touchID
    }

    private static func checkedLocation() throws {
        let parent = file.deletingLastPathComponent()
        let flags = try parent.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard flags.isDirectory == true, flags.isSymbolicLink != true,
              (try? fm.destinationOfSymbolicLink(atPath: file.path)) == nil else {
            throw Failure("Недопустимый путь к настройкам Touch ID.")
        }
    }

    private static func load() throws -> Envelope {
        try checkedLocation()
        let attrs = try fm.attributesOfItem(atPath: file.path)
        guard attrs[.type] as? FileAttributeType == .typeRegular,
              (attrs[.referenceCount] as? NSNumber)?.intValue == 1,
              let count = (attrs[.size] as? NSNumber)?.intValue, (1...65536).contains(count) else {
            throw Failure("Проверьте настройки Touch ID.")
        }
        let bytes = try Data(contentsOf: file)
        guard bytes.count == count else { throw Failure("Файл Touch ID изменён.") }
        let box = try JSONDecoder().decode(Envelope.self, from: bytes)
        guard box.valid else { throw Failure("Неверный формат записи Touch ID.") }
        return box
    }

    private static func store(_ box: Envelope) throws {
        try checkedLocation()
        let temp = file.deletingLastPathComponent().appendingPathComponent(".touch-" + UUID().uuidString)
        let bytes = try JSONEncoder().encode(box)
        guard fm.createFile(atPath: temp.path, contents: bytes, attributes: [.posixPermissions: 0o600]) else {
            throw Failure("Не удалось записать настройки Touch ID.")
        }
        defer { try? fm.removeItem(at: temp) }
        guard try Data(contentsOf: temp) == bytes else {
            throw Failure("Не удалось проверить запись Touch ID.")
        }
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var url = temp
        try url.setResourceValues(values)
        guard Darwin.rename(temp.path, file.path) == 0 else {
            throw Failure("Не удалось сохранить настройки Touch ID.")
        }
    }

    static func disable() throws {
        try checkedLocation()
        guard configured else { return }
        let attrs = try fm.attributesOfItem(atPath: file.path)
        guard attrs[.type] as? FileAttributeType == .typeRegular else {
            throw Failure("Ожидался файл настроек Touch ID.")
        }
        try fm.removeItem(at: file)
    }

    private static func wrappingKey(_ shared: SharedSecret, deviceKey: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(SHA256.hash(data: deviceKey)),
                                      sharedInfo: purpose, outputByteCount: 32)
    }

    // Only the ephemeral public point is persisted. The enclave private
    // operation is mandatory on every read, including the enrollment test.
    private static func makeEnvelope(_ password: Data) throws -> Envelope {
        var error: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .biometryCurrentSet], &error) else {
            if let cause = error?.takeRetainedValue() { throw cause }
            throw Failure("Не удалось настроить доступ по Touch ID.")
        }
        let key = try EnclaveKey(compactRepresentable: false, accessControl: acl, authenticationContext: nil)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let peer = ephemeral.publicKey.x963Representation
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey)
        let deviceKey = key.dataRepresentation
        let aes = wrappingKey(shared, deviceKey: deviceKey)
        guard let payload = try AES.GCM.seal(password, using: aes, authenticating: purpose + peer).combined else {
            throw Failure("Не удалось зашифровать пароль.")
        }
        return Envelope(version: 1, deviceKey: deviceKey, peer: peer, sealed: payload)
    }

    private static func unwrap(_ box: Envelope, enrolling: Bool) async throws -> Data {
        guard box.valid else { throw Failure("Некорректная запись Touch ID.") }
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: box.peer)
        let payload = try AES.GCM.SealedBox(combined: box.sealed)
        let context = LAContext()
        defer { context.invalidate() }
        guard supportsTouchID(context) else { throw Failure("Touch ID сейчас недоступен.") }
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        context.localizedCancelTitle = enrolling ? "Отмена" : "Ввести пароль"
        let reason = enrolling ? "Разрешите открывать хранилище с Touch ID" : "Откройте хранилище Obsidian"
        context.localizedReason = reason
        guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                               localizedReason: reason) else {
            throw Failure("Touch ID не подтвердил вход.")
        }
        let key = try EnclaveKey(dataRepresentation: box.deviceKey, authenticationContext: context)
        let shared = try key.sharedSecretFromKeyAgreement(with: peer)
        let aes = wrappingKey(shared, deviceKey: box.deviceKey)
        var secret = try AES.GCM.open(payload, using: aes, authenticating: purpose + box.peer)
        guard (2...1025).contains(secret.count), secret.last == 0, !secret.dropLast().contains(0) else {
            secret.resetBytes(in: 0..<secret.count)
            throw Failure("Некорректный пароль в записи Touch ID.")
        }
        return secret
    }

    static func readPassword() async throws -> Data {
        try await unwrap(load(), enrolling: false)
    }

    static func enroll(_ password: Data) async throws {
        let box = try makeEnvelope(password)
        var check = try await unwrap(box, enrolling: true)
        defer { check.resetBytes(in: 0..<check.count) }
        guard check == password else { throw Failure("Не прошла проверка пароля Touch ID.") }
        try store(box)
    }
}
