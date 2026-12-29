K ?= k
KFLAGS ?= --offline --locked
ZIG ?= zig
WINDOWS_LDFLAGS ?=
BENCH_CC ?= musl-gcc

.PHONY: build check benchmark windows-inspect windows-x64 windows-user-mode windows-admission-test optee-ta-source optee-runner-source snp-verify

build: build-inputs
	@case "$$(uname -s)/$$(uname -m)" in Linux/x86_64|Linux/aarch64) \
		$(K) run tests/abi/layout.k $(KFLAGS) -- linux > build/bootstrap-abi-check.c && \
		$(CC) -Wall -Wextra -Werror -c build/bootstrap-abi-check.c -o build/bootstrap-abi-check.o && \
		$(K) run scripts/linux_abi.k $(KFLAGS) > build/knix-linux-abi.S && \
		$(K) -o build/knix-bootstrap.c --standalone --stack-reserve 64K $(KFLAGS) knix_bootstrap.k && \
		$(CC) -O2 -fPIE -pie -pthread -DKNIX_BUILD_BOOTSTRAP build/knix-bootstrap.c build/knix-linux-abi.S \
			-lm -o build/knix-bootstrap && \
		$(K) -o build/knix.c --standalone $(KFLAGS) knix_linux.k && \
		$(CC) -O2 -fPIE -pie -pthread -DKNIX_LINUX_NATIVE_BUILD build/knix.c build/knix-linux-abi.S \
			-lm -o build/knix ;; \
	Darwin/arm64|Darwin/x86_64) \
		set -- knix_darwin.k; \
		if [ "$$(uname -m)" = x86_64 ]; then set -- knix_darwin_x64.k scripts/darwin_x64.S; fi; \
		$(K) run tests/abi/layout.k $(KFLAGS) -- darwin > build/darwin-file-abi-check.c && \
		$(CC) -Wall -Wextra -Werror -c build/darwin-file-abi-check.c -o build/darwin-file-abi-check.o && \
		$(K) run scripts/darwin_abi.k $(KFLAGS) > build/knix-darwin-abi.S && \
		$(K) -o build/knix.c --standalone $(KFLAGS) "$$1" && shift && \
		$(CC) -O2 build/knix.c build/knix-darwin-abi.S "$$@" -o build/knix ;; \
	*) printf '%s\n' 'No native build for this host. Use windows-x64 for a Windows x64 executable.' >&2; exit 1 ;; \
	esac

.PHONY: deps vendor-deps build-inputs check-fixtures
# A previous build may already have a root vendor directory. Resolve the
# fixture package separately so a new K_HOME also works in fresh rebuilds.
deps:
	cd tests/fixtures && $(if $(findstring /,$(K)),$(abspath $(K)),$(K)) install --locked
	$(K) install --locked
	$(K) tree --offline --locked

# K emits source paths into diagnostics. Keep dependency paths relative to
# the project so a fresh rebuild is independent of the location of K_HOME.
vendor-deps:
	$(K) vendor --offline --locked

# Direct C generation for proof replay needs the same embedded input.
build-inputs: vendor-deps
	mkdir -p build
	@case "$$(uname -s)/$$(uname -m)" in \
	Linux/x86_64) $(CC) -nostdlib -shared -Wl,--hash-style=sysv,--build-id=none,-soname,linux-vdso.so.1,-T,scripts/linux_clock.ld \
		scripts/linux_clock.S -o build/clock.so ;; \
	Linux/aarch64) \
		if [ "$(KNIX_X64_CLOCK)" = 1 ]; then \
			x86_64-linux-gnu-as scripts/linux_clock.S -o build/clock.o && \
			x86_64-linux-gnu-ld -shared --hash-style=sysv --build-id=none -soname linux-vdso.so.1 \
				-T scripts/linux_clock.ld build/clock.o -o build/clock.so; \
		else printf 'unused' >build/clock.so; fi ;; \
	esac

check-fixtures:
	@set -e; for src in tests/fixtures/*.k tests/benchmark/writev.k tests/output_proof/quota.k tests/windows_admission.k; do \
		$(K) check $(KFLAGS) "$$src"; \
	done

.PHONY: darwin-image-plan
darwin-image-plan:
	mkdir -p build
	$(K) run scripts/darwin_abi.k $(KFLAGS) > build/darwin-image-plan.S
	$(K) -o build/darwin-image-plan.c --standalone $(KFLAGS) tests/darwin_image_plan.k
	$(CC) -O2 build/darwin-image-plan.c build/darwin-image-plan.S -o build/darwin-image-plan

check: build
	$(K) build check.k $(KFLAGS) --debug -o build/contracts
	./build/contracts
	$(K) build tests/windows_display_cache.k $(KFLAGS) -o build/display-cache
	./build/display-cache
	$(K) run tests/diagnostic_matrix.k $(KFLAGS) > build/diagnostic-matrix.jsonl
	python3 tests/diagnostics.py --matrix build/diagnostic-matrix.jsonl
	python3 tests/architecture.py
	$(K) run scripts/portable_abi.k $(KFLAGS) > build/portable-abi.S
	$(K) -o build/portable-file-test.c --standalone $(KFLAGS) --debug tests/portable_files.k
	$(CC) -O2 -pthread build/portable-file-test.c build/portable-abi.S -lm -o build/portable-file-test
	python3 tests/portable_files.py ./build/portable-file-test ./build/knix
	# Importing fixtures.build must not add bytecode to the locked fixture package.
	@case "$$(uname -s)/$$(uname -m)" in Linux/x86_64|Linux/aarch64) \
		CC="$(CC)" K="$(K)" KFLAGS="$(KFLAGS)" python3 -B tests/integration.py ;; \
	esac

benchmark: build
	$(K) build tests/benchmark/runner.k $(KFLAGS) -o build/knix-benchmark
	CC="$(BENCH_CC)" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/benchmark/workload.k build/benchmark-workload static

windows-inspect: windows-x64
	mkdir -p build/windows
	cp build/windows-x64/knix.exe build/windows/knix.exe

windows-x64 windows-user-mode: vendor-deps
	mkdir -p build/$@
	$(K) run scripts/windows_sse.k $(KFLAGS) > build/$@/knix-windows-sse.S
	$(K) run scripts/windows_atomic.k $(KFLAGS) > build/$@/knix-windows-atomic.S
	$(K) -o build/$@/knix.c --standalone $(KFLAGS) windows_user_mode.k
	$(ZIG) cc -target x86_64-windows-gnu -O2 $(WINDOWS_LDFLAGS) build/$@/knix.c build/$@/knix-windows-sse.S build/$@/knix-windows-atomic.S \
		-lws2_32 -lbcrypt \
		-o build/$@/knix.exe

windows-admission-test: windows-user-mode
	$(K) -o build/windows-user-mode/admission-test.c --standalone $(KFLAGS) tests/windows_admission.k
	$(ZIG) cc -target x86_64-windows-gnu -O2 build/windows-user-mode/admission-test.c build/windows-user-mode/knix-windows-atomic.S -lws2_32 -lbcrypt \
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
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/tls.k build/windows-user-mode/static-musl-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/clocks.k build/windows-user-mode/clocks-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_cpu_time.k build/windows-user-mode/cpu-time-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/entropy.k build/windows-user-mode/entropy-x86-64.elf
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/cwd.k build/windows-user-mode/cwd-x86-64.elf
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/stdin.k build/windows-user-mode/stdin-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/pipes.k build/windows-user-mode/pipes-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/pipe_threads.k build/windows-user-mode/pipe-threads-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_processes.k build/windows-user-mode/processes-x86-64.elf
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_job_control.k build/windows-user-mode/job-control-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_vfork.k build/windows-user-mode/vfork-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_terminal.k build/windows-user-mode/terminal-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_live_terminal.k build/windows-user-mode/live-terminal-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_readiness.k build/windows-user-mode/readiness-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_timers.k build/windows-user-mode/timers-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_signal_stack.k build/windows-user-mode/signal-stack-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_signalfd.k build/windows-user-mode/signalfd-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_eventfd.k build/windows-user-mode/eventfd-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_timerfd.k build/windows-user-mode/timerfd-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_unix_sockets.k build/windows-user-mode/unix-sockets-x86-64.elf static
	$(ZIG) cc -target x86_64-linux-musl -O2 -static -no-pie tests/fixtures/netlink_arm64.c -o build/windows-user-mode/netlink-x86-64.elf
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_pidfd.k build/windows-user-mode/pidfd-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_clone_pidfd.k build/windows-user-mode/clone-pidfd-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_pidfd_getfd.k build/windows-user-mode/pidfd-getfd-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_futex_requeue.k build/windows-user-mode/futex-requeue-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_futex_wake_op.k build/windows-user-mode/futex-wake-op-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_futex_waitv.k build/windows-user-mode/futex-waitv-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_futex2.k build/windows-user-mode/futex2-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_futex_pi.k build/windows-user-mode/futex-pi-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_futex_pi_requeue.k build/windows-user-mode/futex-pi-requeue-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_scheduling.k build/windows-user-mode/scheduling-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_cpu_placement.k build/windows-user-mode/cpu-placement-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/fair_scheduling.k build/windows-user-mode/fair-scheduling-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/scheduling_limits.k build/windows-user-mode/scheduling-limits-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/deadline_scheduling.k build/windows-user-mode/deadline-scheduling-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/deadline_pi.k build/windows-user-mode/deadline-pi-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/guest_identity.k build/windows-user-mode/identity-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/runtime_credentials.k build/windows-user-mode/runtime-credentials-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_faults.k build/windows-user-mode/guest-faults-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_workspace.k build/windows-user-mode/workspace-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_namespace.k build/windows-user-mode/namespace-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_metadata.k build/windows-user-mode/metadata-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_ownership.k build/windows-user-mode/ownership-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_symlinks.k build/windows-user-mode/symlinks-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_hard_links.k build/windows-user-mode/hard-links-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_filetimes.k build/windows-user-mode/filetimes-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_xattrs.k build/windows-user-mode/xattrs-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_statfs.k build/windows-user-mode/statfs-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_limits.k build/windows-user-mode/limits-x86-64.elf static
	$(K) run tests/fixtures/windows_sse.k $(KFLAGS) > build/windows-user-mode/sse-x86-64.S
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		build/windows-user-mode/sse-x86-64.S -o build/windows-user-mode/sse-x86-64.elf
	$(K) run tests/fixtures/windows_divide.k $(KFLAGS) > build/windows-user-mode/divide-x86-64.S
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		build/windows-user-mode/divide-x86-64.S -o build/windows-user-mode/divide-x86-64.elf
	$(K) run tests/fixtures/windows_isa_o20.k $(KFLAGS) > build/windows-user-mode/isa-o20-x86-64.S
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		build/windows-user-mode/isa-o20-x86-64.S -o build/windows-user-mode/isa-o20-x86-64.elf
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_workspace_pages.k build/windows-user-mode/workspace-pages-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_workspace_shared.k build/windows-user-mode/workspace-shared-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_shared_futex.k build/windows-user-mode/shared-futex-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_parity_o16.k build/windows-user-mode/parity-o16-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/file_locks.k build/windows-user-mode/file-locks-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/syscalls_o20.k build/windows-user-mode/syscalls-o20-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/o23_lifecycle.k build/windows-user-mode/o23-lifecycle-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/exec_request.k build/windows-user-mode/exec-request-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/exec_target.k build/windows-user-mode/exec-target-x86-64.elf static
	$(K) run tests/fixtures/windows_exec_thread.k $(KFLAGS) > build/windows-user-mode/exec-thread.S
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		build/windows-user-mode/exec-thread.S -o build/windows-user-mode/exec-thread-x86-64.elf
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/windows_signals.k build/windows-user-mode/signals-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/clone3.k build/windows-user-mode/clone3-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/thread_condition.k build/windows-user-mode/pthread-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/futex_interrupt.k build/windows-user-mode/futex-interrupt-x86-64.elf static
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/robust_mutex.k build/windows-user-mode/robust-mutex-x86-64.elf static
	$(K) run tests/fixtures/windows_thread_slice.k $(KFLAGS) > build/windows-user-mode/thread-slice.S
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		build/windows-user-mode/thread-slice.S -o build/windows-user-mode/thread-slice-x86-64.elf
	CC="$(ZIG) cc -target x86_64-linux-musl" K="$(K)" KFLAGS="$(KFLAGS)" \
		python3 tests/fixtures/build.py tests/fixtures/directories.k build/windows-user-mode/directories-x86-64.elf static
	$(ZIG) cc -target aarch64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		tests/fixtures/hello_arm64.S -o build/windows-user-mode/hello-aarch64.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -shared -Wl,-e,_start \
		tests/fixtures/interpreter.S -o build/windows-user-mode/interpreter.so
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -no-pie -Wl,-e,_start -Wl,--dynamic-linker,/interpreter \
		tests/fixtures/dynamic_entry.S -Wl,--no-as-needed build/windows-user-mode/interpreter.so \
		-o build/windows-user-mode/dynamic-x86-64.elf

optee-ta-source:
	mkdir -p build/optee/ta
	$(K) run scripts/optee_runtime.k $(KFLAGS) > build/optee/ta/runtime.S
	$(K) -o build/optee/ta/admission.c --header build/optee/ta/admission.h $(KFLAGS) optee.k
	sed -n 's/^#define K_RUNTIME_VERSION /#define KNIX_K_RUNTIME_VERSION /p' \
		build/optee/ta/admission.c > build/optee/ta/runtime_version.h
	$(ZIG) cc -target aarch64-linux-musl -O2 -ffreestanding -fPIC -ffunction-sections -fdata-sections \
		-c build/optee/ta/admission.c -o build/optee/ta/admission.o
	$(ZIG) ar rcs build/optee/ta/libadmission.a build/optee/ta/admission.o
	$(K) run scripts/optee_sdk.k $(KFLAGS) -- admission > build/optee/ta/admission_abi.c
	$(K) run scripts/optee_sdk.k $(KFLAGS) -- ta-header > build/optee/ta/user_ta_header_defines.h
	cp src/platform/optee/Makefile src/platform/optee/sub.mk build/optee/ta/

optee-runner-source: optee-ta-source
	mkdir -p build/optee/runner
	cp build/optee/ta/runtime.S build/optee/runner/
	$(K) -o build/optee/runner/runner_k.c --header build/optee/runner/runner_k.h $(KFLAGS) optee_runner.k
	sed -n 's/^#define K_RUNTIME_VERSION /#define KNIX_K_RUNTIME_VERSION /p' \
		build/optee/runner/runner_k.c > build/optee/runner/runtime_version.h
	$(ZIG) cc -target aarch64-linux-musl -mcpu=generic-neon-fp_armv8 -O2 -ffreestanding -fPIC \
		-fno-unwind-tables -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections \
		-c build/optee/runner/runner_k.c -o build/optee/runner/runner_k.o
	$(ZIG) ar rcs build/optee/runner/libknix_runner.a build/optee/runner/runner_k.o
	$(K) run scripts/optee_sdk.k $(KFLAGS) -- core > build/optee/runner/sdk.c
	$(K) run scripts/optee_sdk.k $(KFLAGS) -- offsets > build/optee/runner/sdk_offsets.h
	$(K) run scripts/optee_native.k $(KFLAGS) > build/optee/runner/native.S
	cp src/platform/optee/runner/sub.mk build/optee/runner/
	python3 tests/optee/build_fixtures.py --zig "$(ZIG)" build/optee/runner

snp-verify:
	mkdir -p build
	@target=$$($(CC) $(CPPFLAGS) $(CFLAGS) -dumpmachine 2>/dev/null) || target=; \
	case "$$target" in \
		x86_64-*linux*|aarch64-*linux*) \
			entry=snp_verify_linux.k; \
			$(K) run scripts/linux_abi.k $(KFLAGS) > build/snp-verify-linux-abi.S || exit; \
			set -- build/snp-verify-linux-abi.S ;; \
		arm64-*darwin*|arm64-*macos*|aarch64-*darwin*|aarch64-*macos*|x86_64-*darwin*|x86_64-*macos*) \
			entry=snp_verify_darwin.k; \
			$(K) run scripts/darwin_abi.k $(KFLAGS) > build/snp-verify-darwin-abi.S || exit; \
			set -- build/snp-verify-darwin-abi.S ;; \
		*) entry=snp_verify.k; \
			$(K) run scripts/portable_abi.k $(KFLAGS) > build/snp-verify-portable-abi.S || exit; \
			set -- build/snp-verify-portable-abi.S ;; \
	esac; \
	$(K) -o build/snp_verify.c --standalone $(KFLAGS) "$$entry" && \
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -pthread build/snp_verify.c "$$@" \
		$(LDFLAGS) -lcrypto -lm -o build/knix-snp-verify

.PHONY: check-darwin-parent-death
check-darwin-parent-death:
	$(ZIG) cc -target aarch64-linux-musl -mcpu=generic+reserve_x18 -static -fPIE -pie -O2 tests/fixtures/parent_death.c -o build/parent-death
	build/knix run -- ./build/parent-death

.PHONY: check-darwin-sleep
check-darwin-sleep:
	python3 -B tests/formal/darwin_sleep.py

.PHONY: verify-isolation kx86 kx86-linux-arm64 verify-kx86
verify-isolation:
	$(K) verify verify_isolation.k $(KFLAGS) --solver builtin --stats --no-cache --only knix_ro_mounts::allow_leaf_creation --check-freeze specs/allow_leaf_creation.lock
	$(K) verify verify_isolation.k $(KFLAGS) --solver builtin --stats --no-cache --only knix_net_policy::pod_connect_result --check-freeze specs/pod_connect_result.lock

kx86:
	mkdir -p build
	$(K) build kx86.k -O2 $(KFLAGS) -o build/kx86

kx86-linux-arm64:
	mkdir -p build
	$(K) -o build/kx86.c --standalone $(KFLAGS) kx86.k
	$(ZIG) cc -target aarch64-linux-musl -static -O2 build/kx86.c -lm -o build/kx86-linux-arm64

verify-kx86: kx86 kx86-linux-arm64
	$(K) verify src/domain/execution/x86_64_decode_ctx.k --solver builtin --stats --no-cache
	python3 -B tests/architecture.py
	python3 -B tests/x86_64_pure_k_e2e.py

# Identical x86-64 Linux executables for the native reference and both SFI hosts.
.PHONY: native-x64-fixtures
native-x64-fixtures:
	mkdir -p build/native-x64
	$(ZIG) cc -target x86_64-linux-musl -mcpu=x86_64 -static -no-pie -O1 \
		tests/fixtures/code_replace_x86_64.c -o build/native-x64/code_replace.elf
	$(ZIG) cc -target x86_64-linux-musl -mcpu=x86_64 -static -no-pie -O1 \
		tests/fixtures/fork_futex_x86_64.c -o build/native-x64/fork_futex.elf
	$(ZIG) cc -target x86_64-linux-musl -mcpu=x86_64 -static -no-pie -O1 \
		tests/fixtures/unix_msg_x86_64.c -o build/native-x64/unix_msg.elf
	$(ZIG) cc -target x86_64-linux-musl -mcpu=x86_64 -static -no-pie -O1 \
		tests/fixtures/process_signal_x86_64.c -o build/native-x64/process_signal.elf
	$(ZIG) cc -target x86_64-linux-musl -mcpu=x86_64 -static -no-pie -O1 \
		tests/fixtures/interval_x86_64.c -o build/native-x64/interval.elf
	$(ZIG) cc -target x86_64-linux-musl -mcpu=x86_64 -static -no-pie -O1 \
		tests/fixtures/threads_x86_64.c -o build/native-x64/threads.elf
	$(ZIG) cc -target x86_64-linux-musl -mcpu=x86_64 -static -no-pie -O1 \
		tests/fixtures/signal_fd_x86_64.c -o build/native-x64/signal_fd.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -static -no-pie -Wl,-e,_start \
		tests/fixtures/hello.S -o build/native-x64/low.elf
	$(ZIG) cc -target x86_64-linux-musl -nostdlib -fPIE -pie -Wl,--no-dynamic-linker,-e,_start \
		tests/fixtures/packed_words_x86_64.S -o build/native-x64/words.elf
	$(ZIG) cc -target x86_64-linux-musl -static -O2 -fPIE -pie -Wl,--no-dynamic-linker \
		tests/fixtures/sysv_shm_x86_64.c -o build/native-x64/shm.elf
	$(ZIG) cc -target x86_64-linux-musl -static -O2 -fPIE -pie -Wl,--no-dynamic-linker \
		tests/fixtures/socket_flags_x86_64.c -o build/native-x64/sockets.elf
	$(ZIG) cc -target x86_64-linux-musl -static -O2 -fPIE -pie -Wl,--no-dynamic-linker \
		tests/fixtures/events_x86_64.c -o build/native-x64/events.elf
	$(ZIG) cc -target x86_64-linux-musl -static -O2 -fPIE -pie -Wl,--no-dynamic-linker \
		tests/fixtures/sync_range_x86_64.c -o build/native-x64/sync-range.elf
	$(ZIG) cc -target x86_64-linux-musl -static -O2 -fPIE -pie -Wl,--no-dynamic-linker \
		tests/fixtures/loopback_x86_64.c -o build/native-x64/loopback.elf
