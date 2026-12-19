SHELL := /bin/sh
APP := build/VaultLatch.app
RES := $(APP)/Contents/Resources
BIN := $(APP)/Contents/MacOS/VaultLatch
HELPER := $(APP)/Contents/Helpers/VaultLatchGuard
TARGET := arm64-apple-macosx13.0
CLANG := xcrun --sdk macosx clang -target $(TARGET) -Os -Wall -Wextra
SWIFTC := xcrun --sdk macosx swiftc -swift-version 5 -Osize -target $(TARGET)
CORE := Sources/DiskCommands.swift Sources/DiskImage.swift Sources/Vault.swift Sources/TouchUnlock.swift Sources/PasswordChange.swift
SWIFT := $(CORE) Sources/main.swift Sources/WindowWatch.swift Sources/SessionGuard.swift
ICON := Artwork/VaultLatch.icns

.PHONY: all round build-app prepare test-guard test-password test
all: build-app
round: ICON := Artwork/VaultLatch-Round.icns
round: build-app

prepare:
	@test "$$(uname -s)" = Darwin || { echo "Для сборки нужна macOS."; exit 1; }
	@xcrun --sdk macosx --find swiftc >/dev/null
	@test ! -L build && test ! -L build/Bridge.o && test ! -L build/Control.o
	mkdir -p build

build-app: prepare
	@echo "VaultLatch 0.8.0 · Apple Silicon"
	plutil -lint Packaging/VaultLatch.plist
	@for p in "$(APP)" "$(APP)/Contents" "$(APP)/Contents/MacOS" "$(BIN)" \
	  "$(APP)/Contents/Helpers" "$(HELPER)" "$(APP)/Contents/Info.plist" "$(RES)" \
	  "$(RES)/VaultLatch.icns" "$(RES)/Tabler-LICENSE.txt" "$(APP)/Contents/_CodeSignature"; do \
	  if test -L "$$p"; then echo "Символическая ссылка в пути сборки — $$p"; exit 1; fi; \
	done
	@test ! -e "$(RES)/vaultlatch" || { echo "Распакуйте исходники в новую папку без старой сборки."; exit 1; }
	mkdir -p "$(APP)/Contents/MacOS" "$(APP)/Contents/Helpers" "$(RES)"
	$(CLANG) -c Guard/Control.c -o build/Control.o
	$(SWIFTC) -import-objc-header Guard/Control.h Guard/main.swift Guard/Recovery.swift Sources/DiskCommands.swift build/Control.o -o "$(HELPER)"
	$(CLANG) -c Sources/Bridge.c -o build/Bridge.o
	$(SWIFTC) -import-objc-header Sources/Bridge.h $(SWIFT) build/Bridge.o -o "$(BIN)"
	cp -X Packaging/VaultLatch.plist "$(APP)/Contents/Info.plist"
	cp -X "$(ICON)" "$(RES)/VaultLatch.icns"
	cp -X Artwork/Tabler-LICENSE.txt "$(RES)/Tabler-LICENSE.txt"
	codesign --force --sign - --options runtime "$(HELPER)"
	codesign --force --sign - --options runtime "$(APP)"
	codesign --verify --strict --verbose "$(HELPER)"
	codesign --verify --strict --verbose "$(APP)"
	@echo "Готово — $(APP)"

# Explicit, isolated tests. Never invoked by make or make round.
test-guard:
	python3 Tests/Guard/test.py

test-password: prepare
	@test ! -L build/TestBridge.o && test ! -L build/TestRotation
	$(CLANG) -c Sources/Bridge.c -o build/TestBridge.o
	$(SWIFTC) -import-objc-header Tests/Rotation/TestBridge.h $(CORE) Guard/Recovery.swift Tests/Rotation/main.swift build/TestBridge.o -o build/TestRotation
	./build/TestRotation

test: test-guard test-password

# One snapshot. No background polling and no arguments printed.
.PHONY: stats
stats:
	@ps -ax -o pid=,rss=,%cpu=,comm= | awk 'BEGIN { print "PID\tRSS MiB\tCPU %\tProcess" } /\/VaultLatch(Guard)?$$/ { n=split($$0,path,"/"); printf "%s\t%.1f\t%s\t%s\n", $$1,$$2/1024,$$3,path[n]; count++ } END { if (!count) print "VaultLatch не запущен" }'
