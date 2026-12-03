K ?= k
KFLAGS ?= --offline

.PHONY: build check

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
