K ?= k
KFLAGS ?= --offline
ZIG ?= zig

.PHONY: build check windows-inspect windows-x64

build:
	mkdir -p build
	$(K) build knix.k $(KFLAGS) -o build/knix
	@case "$$(uname -s)/$$(uname -m)" in Linux/x86_64|Linux/aarch64) \
		$(CC) -O2 -Wall -Wextra -Werror -fPIE -pie src/platform/bootstrap.c -o build/knix-bootstrap ;; \
	esac

check: build
	$(K) build check.k $(KFLAGS) --debug -o build/contracts
	./build/contracts
	python3 tests/architecture.py
	@case "$$(uname -s)/$$(uname -m)" in Linux/x86_64|Linux/aarch64) \
		CC="$(CC)" python3 tests/integration.py ;; \
	esac

windows-inspect:
	mkdir -p build/windows
	$(K) -o build/windows/knix.c --standalone $(KFLAGS) knix.k
	$(ZIG) cc -target x86_64-windows-gnu -O2 build/windows/knix.c src/platform/native.c \
		-lws2_32 -lbcrypt -o build/windows/knix.exe

windows-x64:
	mkdir -p build/windows-x64
	$(K) -o build/windows-x64/knix.c --standalone $(KFLAGS) knix.k
	$(ZIG) cc -target x86_64-windows-gnu -O2 -DKNIX_WINDOWS_PARTITION build/windows-x64/knix.c \
		src/platform/native.c src/platform/windows_x64.c -lwinhvplatform -lws2_32 -lbcrypt \
		-o build/windows-x64/knix.exe
