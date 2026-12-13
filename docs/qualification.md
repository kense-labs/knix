# Candidate qualification

This is the release checklist for O25–O30. A passing automated run permits a
test candidate. Production isolation requires independent review and physical
qualification on each target. Track the exact candidate in a separate evidence
record so that adding evidence does not change the tested commit.

| Scope | Status | Evidence needed |
| --- | --- | --- |
| O25 Linux application matrix | Passed | [Main CI](https://github.com/kense-labs/knix/actions/runs/48924666908), b595ced, 15 asserted cases on each Linux architecture |
| Candidate packages and lifecycle | Passed | [1bcf175 test record](#candidate-1bcf175), four clean installs and three full lifecycle runs |
| Linux x86-64 hardware | Passed for this host | [H8230 test record](#linux-x86-64-hardware) |
| Linux ARM64 hardware | Pending | 4 KiB host, sample and integration checks, physical-host benchmark reports |
| Windows x64 hardware | Partial | Windows 11 passed with a hypervisor present. Hardware-off run still required |
| Windows 10 Hyper-V guest | Automated retest passed | [Virtual machine record](#windows-10-hyper-v-guest). Initial timeout remains unexplained |
| Independent isolation review | Pending | Reviewer independent of authors, dated findings and retest links |
| OP-TEE | Experimental | Physical TrustZone board, private and shared mapping checks |
| SEV-SNP | Experimental | External signed deployment evidence, expected measurement and verification policy |

## Record for each target

Record the date, reviewer, host model, OS build, CPU, page size, virtualization
state, full Git commit, package and binary SHA-256 digests, exact commands, exit
codes and report locations. Use passed, failed, pending or out of scope.
Document failures and fixes separately. Keep original results on failure.
Requalify changed binaries and any isolation changes after review. Outstanding
high severity issues block production use.

## Automated qualification

Run Knix checks with the soak input enabled from the candidate branch. The
normal push path runs a 30 second smoke test and two lifecycle rounds. The
full path runs 100 rounds followed by one continuous 7200 second guest. Each
checkpoint follows 100 open/close, map/unmap and fork/wait cycles. Linux records
file descriptors and RSS for the controller and the surviving worker. Windows
records handles and working sets, with console hosts identified separately.
Compare the first and last ten minute windows after ten minutes of warmup.
Investigate RSS increases above both 10% and 8 MiB or idle handle count drift.

To rerun with the CI bundle, install psutil 7.2.2 in a test environment. On Linux
restore executable bits in the extracted suite. Substitute the two Windows
paths shown in the compatibility guide on Windows.

```sh
python3 tests/soak.py suite/lifecycle.elf --knix suite/knix --seconds 7200 --report soak.jsonl
python3 tests/o23_lifecycle.py suite/lifecycle.elf --knix suite/knix --repeat 100 --report lifecycle.jsonl
```

## Physical verification

Start from the same candidate ZIP. Run the bundled smoke script against the
directory containing one ZIP and its digest. Match the manifest to the checkout
before running tests. On Linux use the native [integration instructions](compatibility.md#run-verification)
and [benchmark procedure](compatibility.md#linux-performance-measurements).
Use the extracted controller with its own bootstrap. Record three 31-pair
groups per architecture. Do not mark VM results as bare metal.

On Windows capture the [host configuration](compatibility.md#windows-user-mode-target)
and run the admission, lifecycle and Bash suites with the candidate executable.
Run `../tests/benchmark/windows.ps1 -Samples 31 -Report group1.json` from the
suite directory, changing the report name for each of three groups. Run
`python tests/o24_windows_bash.py suite --live` from an interactive console.
Check editing and history, change the window size and compare `echo "$LINES $COLUMNS"`,
interrupt a foreground loop with Ctrl+C, stop a foreground loop with Ctrl+Z,
use jobs, bg and fg, interrupt again and exit. Confirm that input echo, line
editing and console dimensions still work on the host. Record each observation.
The automated guest PTY result alone cannot qualify this case.

## Independent review handoff

Provide the exact source revision, package manifest, [design](design.md),
[compatibility boundaries](compatibility.md#explicit-scope-boundaries) and
negative-test logs. Review guest-to-host authorization, executable code
validation, worker parentage, handle ownership, deadlines and resource cleanup
on each platform. For each finding record severity, affected target, owner,
fix commit, retest result and reviewer disposition. Record the signed decision
outside the candidate tree. Do not include host secrets in CI artifacts.

## Candidate 1bcf175

On 2026-12-12 the [full CI run](https://github.com/kense-labs/knix/actions/runs/48926969861)
tested `1bcf17568ae4b892afb75743466d03758e853fb0`. All 12 applicable jobs passed.
The ARM comparison ran separately. [Machine-readable results](rc-1bcf175.json)
include ZIP and binary digests, sample counts, resident memory in bytes, and
timing medians. Review status remains pending. Use this build for evaluation.

Both Linux hosts passed all 15 required application checks. On x64 Linux and
Windows Server 2025, Bash ran the Ubuntu cat/tr pipeline ten times and reopened
the workspace after each launch. Four fresh runners installed packages without
checking out source. Each checked SHA-256 and ELF inspection. The three execution
targets also verified hello, grant access, persistent writes and timeout. Windows
verified admission. macOS returned 125 for execution as expected.

| Target | Lifecycle rounds | Resident cycles | Seconds | Idle controller / worker descriptors or handles |
| --- | ---: | ---: | ---: | ---: |
| Linux x64 | 100 | 332400 | 7200.66 | 4 / 0 |
| Linux ARM64 | 100 | 326900 | 7201.17 | 4 / 0 |
| Windows x64 | 100 | 286300 | 7200.16 | 139 / 76 |

The reports contain every maps, exit, timeout and quota case. The two Linux
hosts also ran native maps once per round. The resident instances retained
their original worker and controller identities throughout. No sustained RSS
increase or post-warmup idle handle drift appeared in these samples.

The [ARM64 comparison](https://github.com/kense-labs/knix/actions/runs/48925475769/job/150474801232)
tested `f14ea49` against `94c194f` on one VM with alternating build order.
Three groups of 31 observations reduced the median 64 MiB read-stream time
from 8.157 ms to 6.464 ms. Other measured regressions were at most 2.7%.
The candidate retains this copy loop. Bare-metal qualification is pending.

### Linux x86-64 hardware

On 2026-12-12 a physical H8230 host with a Xeon Gold 5418Y ran Ubuntu
24.04.5, kernel 6.8.0-147-generic, with 4096-byte pages. The operator identified
the host as bare metal. systemd-detect-virt returned none. Tests ran as UID
65534 without additional groups. The package ZIP, controller and bootstrap
digests matched the candidate. The controller and bootstrap were checked
again after integration and benchmarking. Only test fixtures and tools were
compiled locally.

[Recorded evidence](evidence/1bcf175/linux-x64/) covers smoke and timeout,
strict integration including 15 application cases, O19/O20/O23, ten Bash
pipeline and workspace reopen cycles, 100 rounds of lifecycle checks
(500 records including native maps), and three groups of 31 paired timings
per workload. The benchmarks ran after the lifecycle test. Median startup
was 3.930 ms and 64 MiB read-stream was 6.774 ms. These are single-host
observations. The two-hour soak remains CI evidence. The independent
review and ARM64 hardware checks are open.

[Reproduction and decision criteria](production-qualification.zh-CN.md)
include how to rerun the measurements without rebuilding the controller.

### Windows 11 host

A separate Windows 11 x64 host (build 22631, Xeon w5-2445, MW53-HP0-000)
ran the same knix.exe digest as the CI package. HypervisorPresent was true,
VirtualizationFirmwareEnabled and VMMonitorModeExtensions were false, and
HypervisorPlatform InstallState was 1. No system settings were changed.
The clean installation, three additional lifecycle rounds, admission suite,
dynamic Bash, guest PTY, Readline and ten pipeline iterations passed. The
admission run took 188.89 seconds. Allow at least the CI job timeout when
reproducing this run. Startup took 438.81 ms on this host versus 62.01 ms
in the Windows CI environment. Both values use the median of three 31-sample
groups. These environments differ, so this observation does not isolate the
cause of the difference.

A follow-up [Windows 11 hardware run](evidence/1bcf175/windows-x64-hypervisor/)
on the same package completed 100 lifecycle rounds in the original boot
environment. All 400 cases passed and the harness observed 800 descendant
exits, including console processes. A first attempt stopped at the missing
psutil import. The complete run used psutil 7.2.2 in the temporary test
directory. A separate [controller termination test](../tests/windows_controller_exit.py)
terminated only its own test controller while a guest child held a file.
Both descendants exited and the host reopened the file exclusively in 46 ms.
This supplements the deadline and normal exit tests. A one-time boot with
hypervisor launch set to Off still reported a running hypervisor.

An interactive Windows console through SSH exercised the live `--tty` bridge
using the verified Ubuntu files and the command built by `bash_command` in
live mode. Backspace editing and history replay produced EDIT_OK. Bash reported
30 rows and 100 columns, then 38 rows and 114 columns after resizing. Ctrl+C
returned 130. Ctrl+Z stopped a foreground loop, jobs confirmed it, bg resumed
it and fg brought it back. A second Ctrl+C returned 130. After Bash exited,
host input editing produced RESTORED and the console retained its resized
dimensions.

### Windows 10 Hyper-V guest

On 2026-12-12 a separate generation 2 VM on the restored Windows 11 host
booted Windows 10 build 19042 from a new differencing disk. The host
assigned two virtual CPUs and 4 GiB of RAM with no virtual switch and
no nested virtualization extensions. PowerShell Direct transferred the
verified offline bundle. The guest reported a hypervisor. See the
[guest records](evidence/1bcf175/windows-x64-hyperv/) for boot time, VM
identity, package hashes and measurements. The host returned to its original
default boot entry with hypervisor launch set to Auto and VBS running.

The [attempt history](evidence/1bcf175/windows-x64-hyperv/attempts.json)
includes a quota readiness timeout in round 27 followed by a timeout
waiting for the controller to exit during cleanup. No Knix process remained
at inspection. The trigger is unknown. The second run passed 100 rounds,
then PowerShell 7.6.6 stopped before benchmarking with a CET compatibility
error. A three-sample preflight verified all seven outputs on Windows
PowerShell 5.1. Only the test harness and its dependencies changed.

The final full run passed the package smoke test, abrupt controller exit
and exclusive file reopen, AppContainer admission and denial cases, dynamic
Bash, PTY job control, Readline, ten pipeline cycles and 400 lifecycle cases.
Three groups of 31 measured samples per workload yielded a median startup
of 73.269 ms. A separate 100 repetitions of the quota case passed without
a threshold change. No knix.exe survived. Preserve the initial failure for
follow-up. There was no manual guest console session. This VM result covers
execution without exposed nested virtualization. Physical firmware-off
qualification and independent review remain open.

The original results archive has SHA-256
`e32fc6663733827b8fecec06a715f6ef55548ee66cc375c0d5cd830a95ad1fe1`.
The selected text records here use LF line endings and UTF-8 without BOM.

### Failures found during qualification

* Linux fork workers left zombies attached to the guest worker. Commit
  `ce28f79` makes the controller the host parent. The full resident test
  counts descendants, including zombies.
* Ubuntu tr required additional packed integer instructions. Commit
  `50cf35e` added them. A Windows 11 pipeline launch subsequently failed
  once with exit 132. The exact trigger was intermittent. The addr32 LEA
  instruction from the suspected glibc path independently reproduced 132
  on the old build and returned 42 with `1bcf175` semantics. The new ISA
  fixture and all candidate pipeline iterations passed. Keep monitoring this
  path because the original failing process did not capture instruction bytes.

### Optional platform checks

An isolated checkout of the candidate passed 14 offline SEV-SNP checks with
the pinned public GCP and debug fixtures and five synthetic CRL checks on
macOS ARM64 with OpenSSL 3. The OP-TEE runner library, 12 embedded ELF
fixtures, TA admission adapter and runtime objects compiled for AArch64
using K 0.4.1, Zig 0.16.0 and local OP-TEE SDK headers. These results cover
offline evidence and cross-compilation. Production deployment evidence and
physical board execution remain open.
