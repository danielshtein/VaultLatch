import AppKit

let notes = mountURL.appendingPathComponent("LockedNotes", isDirectory: true)


// Read the ID for this exact path. Never choose a vault only by display name.
func registeredID() -> String? {
    let file = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/obsidian/obsidian.json")
    guard let data = try? Data(contentsOf: file),
          let root = (try? JSONSerialization.jsonObject(with: data)) as? Record,
          let vaults = root["vaults"] as? [String: Record] else { return nil }
    return vaults.first { id, data in
        id.count == 16 && id.allSatisfy { $0.isHexDigit } && (data["path"] as? String) == notes.path
    }?.key
}

@MainActor
func prepareFolder() throws -> Bool {
    if !fm.fileExists(atPath: notes.path) {
        let choice = dialog("Первый запуск", "Можно проверить работу на пустой папке или выбрать существующий локальный vault для копирования. Оригинал останется на месте. Сначала закройте Obsidian.",
                            ["Пустая папка", "Копировать vault…", "Отмена"])
        guard choice == 0 || choice == 1 else { return false }
        if choice == 0 {
            try fm.createDirectory(at: notes, withIntermediateDirectories: false)
        } else {
            let panel = NSOpenPanel()
            panel.canChooseDirectories = true
            panel.canChooseFiles = false
            panel.allowsMultipleSelection = false
            panel.prompt = "Копировать"
            guard panel.runModal() == .OK, let source = panel.url?.resolvingSymlinksInPath() else { return false }
            let prefix = source.path + "/"
            guard source.path != "/", !imageURL.path.hasPrefix(prefix),
                  !source.path.hasPrefix(mountURL.path + "/"), source.path != mountURL.path,
                  !notes.path.hasPrefix(prefix),
                  fm.fileExists(atPath: source.appendingPathComponent(".obsidian").path) else {
                throw Failure("Выберите отдельную локальную папку Obsidian с каталогом .obsidian.")
            }
            let staging = mountURL.appendingPathComponent(".import-" + UUID().uuidString)
            do {
                try fm.copyItem(at: source, to: staging)
                try fm.moveItem(at: staging, to: notes)
            } catch {
                try? fm.removeItem(at: staging)
                throw error
            }
        }
    }
    let flags = try notes.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
    guard flags.isDirectory == true, flags.isSymbolicLink != true else {
        throw Failure("LockedNotes должна быть обычной папкой внутри образа.")
    }
    return true
}


// Compatibility is limited to the old plugin's activation flag and journal
// filenames. Never read or rewrite note contents or the old plugin's data.
enum Upgrade {
    static var legacyKey: URL { mountURL.appendingPathComponent(".vaultlatch-keys-v1") }
    static var hasOldKey: Bool { fm.fileExists(atPath: legacyKey.path) }

    static func checkJournal(_ root: URL) throws {
        let journal = root.appendingPathComponent(".vaultlatch-open-v1")
        guard fm.fileExists(atPath: journal.path) else { return }
        guard journal.resolvingSymlinksInPath().path == journal.path,
              try fm.attributesOfItem(atPath: journal.path)[.type] as? FileAttributeType == .typeDirectory else {
            throw Failure("Недопустимый путь к журналу старой версии.")
        }
        let files = try fm.contentsOfDirectory(atPath: journal.path)
        if files.contains(where: { $0.lowercased().hasSuffix(".json") }) {
            throw Failure("У старой версии остались незакрытые заметки. Завершите восстановление в VaultLatch 0.7.0. Новый клиент не изменяет журнал.")
        }
    }

    static func disablingLegacy(in bytes: Data) throws -> Data? {
        let plugins = try JSONDecoder().decode([String].self, from: bytes)
        guard plugins.contains("vaultlatch") else { return nil }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .withoutEscapingSlashes]
        return try encoder.encode(plugins.filter { $0 != "vaultlatch" })
    }

    @MainActor static func prepare() throws -> Bool {
        let list = notes.appendingPathComponent(".obsidian/community-plugins.json")
        let marker = mountURL.appendingPathComponent(".vaultlatch-volume-only-v8")
        var newList: Data?
        var saved: Data?
        if fm.fileExists(atPath: list.path) {
            let attrs = try fm.attributesOfItem(atPath: list.path)
            guard list.resolvingSymlinksInPath().path == list.path,
                  attrs[.type] as? FileAttributeType == .typeRegular,
                  (attrs[.referenceCount] as? NSNumber)?.intValue == 1,
                  let count = (attrs[.size] as? NSNumber)?.intValue, count < 1048576 else {
                throw Failure("Проверьте файл настроек сторонних плагинов Obsidian.")
            }
            let bytes = try Data(contentsOf: list)
            if !bytes.isEmpty {
                newList = try disablingLegacy(in: bytes)
                saved = bytes
            }
        }
        guard newList != nil || (hasOldKey && !fm.fileExists(atPath: marker.path)) else { return true }
        let action = newList == nil ? "Продолжить" : "Отключить старый плагин"
        let message = "Теперь VaultLatch защищает весь том. Если остались заметки VL1, сначала снимите с них защиту в версии 0.7.0. Сохраните копию закрытого образа и старый пароль. Файлы заметок и данные плагина останутся без изменений."
        guard dialog("Обновление VaultLatch", message, ["Отмена", action]) == 1 else { return false }
        if let replacement = newList, let previous = saved {
            guard list.resolvingSymlinksInPath().path == list.path,
                  NSRunningApplication.runningApplications(withBundleIdentifier: obsidianID).isEmpty,
                  try Data(contentsOf: list) == previous else {
                throw Failure("Настройки Obsidian изменились. Повторите запуск.")
            }
            try replacement.write(to: list, options: .atomic)
        }
        if !fm.fileExists(atPath: marker.path) {
            try Data("0.8.0\n".utf8).write(to: marker, options: .withoutOverwriting)
        }
        return true
    }
}

// Request an on-volume Chromium disk cache. Do not touch the user's existing
// Obsidian profile, IndexedDB, local storage, recovery history or other vaults.
func cacheArguments() throws -> [String] {
    let cache = mountURL.appendingPathComponent(".VaultLatch-Cache", isDirectory: true)
    if !fm.fileExists(atPath: cache.path) {
        try fm.createDirectory(at: cache, withIntermediateDirectories: false,
                               attributes: [.posixPermissions: 0o700])
    }
    guard cache.resolvingSymlinksInPath().path == cache.path,
          try deviceID(at: cache) == deviceID(at: mountURL) else {
        throw Failure("Недопустимый каталог кэша на томе.")
    }
    return ["--disk-cache-dir=" + cache.path, "--disk-cache-size=67108864"]
}
