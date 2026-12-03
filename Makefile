K ?= k
KFLAGS ?= --offline

.PHONY: build check

build:
	mkdir -p build
	$(K) build knix.k $(KFLAGS) -o build/knix
	@if [ "$$(uname -s)/$$(uname -m)" = Linux/x86_64 ]; then \
		$(CC) -O2 -Wall -Wextra -Werror -fPIE -pie src/platform/bootstrap.c -o build/knix-bootstrap; \
	fi

check: build
	$(K) build check.k $(KFLAGS) --debug -o build/contracts
	./build/contracts
	python3 tests/architecture.py
	@if [ "$$(uname -s)/$$(uname -m)" = Linux/x86_64 ]; then \
		CC="$(CC)" python3 tests/integration.py; \
	fi
