# Candidate qualification

This is the release checklist for O25–O30. A passing automated run permits a
test candidate. Production isolation requires independent review and physical
qualification on each target. Track the exact candidate in a separate evidence
record so that adding evidence does not change the tested commit.

| Scope | Status | Evidence needed |
| --- | --- | --- |
| O25 Linux application matrix | Passed | [Main CI](https://github.com/kense-labs/knix/actions/runs/48924666908), b595ced, 15 asserted cases on each Linux architecture |
| Candidate packages and lifecycle | Pending | Four clean installs, three lifecycle reports, Windows Bash and Linux application reports from one commit |
| Linux x86-64 and ARM64 hardware | Pending | Separate 4 KiB hosts, sample and integration checks, physical-host benchmark reports |
| Windows x64 hardware | Pending | Hardware virtualization disabled, AppContainer suite, live console checks and timing report |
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
