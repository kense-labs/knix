K ?= k
KFLAGS ?= --offline
ZIG ?= zig
BENCH_CC ?= musl-gcc

.PHONY: build check benchmark windows-inspect windows-x64 windows-user-mode windows-admission-test windows-partition-preview optee-ta-source optee-runner-source snp-report snp-verify

build:
	mkdir -p build
	$(K) build knix.k $(KFLAGS) -o build/knix
	@case "$$(uname -s)/$$(uname -m)" in Linux/x86_64|Linux/aarch64) \
		$(K) -o build/knix-bootstrap.c --standalone --stack-reserve 64K \
			--include "$(CURDIR)/src/platform/bootstrap_runtime.h" $(KFLAGS) knix_bootstrap.k && \
		$(CC) -O2 -Wall -Wextra -Werror -fPIE -c src/platform/bootstrap.c -o build/bootstrap-abi.o && \
		$(CC) -O2 -Wall -Wextra -Werror -fPIE -c src/platform/linux_file.c -o build/linux-file-abi.o && \
		$(CC) -O2 -fPIE -pie -pthread build/knix-bootstrap.c build/bootstrap-abi.o build/linux-file-abi.o \
			-lm -o build/knix-bootstrap ;; \
	esac

check: build
	$(K) build check.k $(KFLAGS) --debug -o build/contracts
	./build/contracts
	python3 tests/architecture.py
	@case "$$(uname -s)/$$(uname -m)" in Linux/x86_64|Linux/aarch64) \
		CC="$(CC)" python3 tests/integration.py ;; \
	esac

benchmark: build
	$(K) build tests/benchmark/runner.k $(KFLAGS) -o build/knix-benchmark
	$(BENCH_CC) -O2 -Wall -Wextra -Werror -static -no-pie tests/benchmark/workload.c -o build/benchmark-workload

windows-inspect: windows-x64
	mkdir -p build/windows
	cp build/windows-x64/knix.exe build/windows/knix.exe

windows-partition-preview:
	mkdir -p build/$@
	$(K) -o build/$@/knix.c --standalone $(KFLAGS) knix.k
	$(ZIG) cc -target x86_64-windows-gnu -O2 -DKNIX_PARTITION_TRANSPORT build/$@/knix.c \
		src/platform/native.c src/platform/linux_file.c src/platform/windows_x64.c -lwinhvplatform -lws2_32 -lbcrypt \
		-o build/$@/knix.exe

windows-x64 windows-user-mode:
	mkdir -p build/$@
	$(K) -o build/$@/knix.c --standalone $(KFLAGS) windows_user_mode.k
	$(ZIG) cc -target x86_64-windows-gnu -O2 build/$@/knix.c -lws2_32 -lbcrypt \
		-o build/$@/knix.exe

windows-admission-test: windows-user-mode
	$(K) -o build/windows-user-mode/admission-test.c --standalone $(KFLAGS) tests/windows_admission.k
	$(ZIG) cc -target x86_64-windows-gnu -O2 build/windows-user-mode/admission-test.c -lws2_32 -lbcrypt \
		-o build/windows-user-mode/windows-admission-test.exe
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		tests/fixtures/hello.S -o build/windows-user-mode/hello-x86-64.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		tests/fixtures/files.S -o build/windows-user-mode/files-x86-64.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		tests/fixtures/pages.S -o build/windows-user-mode/pages-x86-64.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		tests/fixtures/file_pages.S -o build/windows-user-mode/file-pages-x86-64.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start -DREAD_BEYOND_EOF \
		tests/fixtures/file_pages.S -o build/windows-user-mode/file-bus-x86-64.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		tests/fixtures/protected_page.S -o build/windows-user-mode/protected-page-x86-64.elf
	$(ZIG) cc -target x86_64-linux-musl -O2 -static -no-pie \
		tests/fixtures/static_c.c -o build/windows-user-mode/static-musl-x86-64.elf
	$(ZIG) cc -target aarch64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		tests/fixtures/hello_arm64.S -o build/windows-user-mode/hello-aarch64.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -shared -Wl,-e,_start \
		tests/fixtures/interpreter.S -o build/windows-user-mode/interpreter.so
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -no-pie -Wl,-e,_start -Wl,--dynamic-linker,/interpreter \
		tests/fixtures/dynamic_entry.S -Wl,--no-as-needed build/windows-user-mode/interpreter.so \
		-o build/windows-user-mode/dynamic-x86-64.elf

optee-ta-source:
	mkdir -p build/optee/ta
	$(K) -o build/optee/ta/admission.c --header build/optee/ta/admission.h $(KFLAGS) optee.k
	sed -n 's/^#define K_RUNTIME_VERSION /#define KNIX_K_RUNTIME_VERSION /p' \
		build/optee/ta/admission.c > build/optee/ta/runtime_version.h
	$(ZIG) cc -target aarch64-linux-musl -O2 -ffreestanding -fPIC -ffunction-sections -fdata-sections \
		-c build/optee/ta/admission.c -o build/optee/ta/admission.o
	$(ZIG) ar rcs build/optee/ta/libadmission.a build/optee/ta/admission.o
	cp src/platform/optee/Makefile src/platform/optee/sub.mk src/platform/optee/*.c \
		src/platform/optee/user_ta_header_defines.h build/optee/ta/

optee-runner-source: optee-ta-source
	mkdir -p build/optee/runner
	$(K) -o build/optee/runner/runner_k.c --header build/optee/runner/runner_k.h $(KFLAGS) optee_runner.k
	sed -n 's/^#define K_RUNTIME_VERSION /#define KNIX_K_RUNTIME_VERSION /p' \
		build/optee/runner/runner_k.c > build/optee/runner/runtime_version.h
	$(ZIG) cc -target aarch64-linux-musl -mcpu=generic-neon-fp_armv8 -O2 -ffreestanding -fPIC \
		-fno-unwind-tables -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections \
		-c build/optee/runner/runner_k.c -o build/optee/runner/runner_k.o
	$(ZIG) ar rcs build/optee/runner/libknix_runner.a build/optee/runner/runner_k.o
	cp src/platform/optee/runtime.c src/platform/optee/runner/*.c src/platform/optee/runner/*.h \
		src/platform/optee/runner/sub.mk build/optee/runner/

snp-report:
	mkdir -p build
	$(K) build snp_report.k $(KFLAGS) -o build/knix-snp-report

snp-verify:
	mkdir -p build
	$(K) -o build/snp_verify.c --standalone $(KFLAGS) snp_verify.k
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -pthread build/snp_verify.c src/platform/native.c src/platform/linux_file.c \
		src/platform/snp_crypto.c $(LDFLAGS) -lcrypto -lm -o build/knix-snp-verify
