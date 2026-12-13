# Knix test candidate

This build is for evaluation with trusted test workloads. Independent isolation
review and physical platform qualification are pending. The manifest identifies
the exact revision, target and SHA-256 digest of each file. No guest distribution
or third-party application is included. This repository currently provides no
general redistribution license. Confirm permissions before redistribution.

Verify the ZIP digest against the accompanying SHA-256 file before extraction.
Use a fresh directory. On Unix restore executable permissions on knix and, on
Linux, knix-bootstrap. Keep the two Linux binaries together. Run
`./knix inspect example.elf` or `.\knix.exe inspect example.elf` on Windows.

| Target | Requirements and smoke check |
| --- | --- |
| Linux x64 or ARM64 | Matching CPU, 4 KiB pages, glibc, procfs, ptrace, seccomp and close_range. Run `./knix run -- example.elf` and expect exit 42. |
| Windows x64 | AppContainer support. Run `.\knix.exe admit example.elf` then `.\knix.exe run -- example.elf` and expect exit 42. |
| macOS ARM64 | Apple Silicon and libSystem. The supplied x64 example is for inspection only. |

For the execution targets, grant only the files the application needs. The
included sample copies four bytes from /input containing knix to /work/result
when both grants are present. Host networking is unavailable. Use a separate
scratch directory for writable data. Back it up before changing versions.
To roll back, stop the guest and switch to the entire previous verified directory.
Restore writable data separately if needed.

On Linux and Windows, use `--rw-exclusive HOST_DIRECTORY` for SQLite or another
single-writer workload. Set `"exclusive_workspace":true` with `rw` in operator
policies. Conflicts with a cooperating launcher on the same directory return 126
before guest startup. Ordinary `--rw` mounts share the directory. Guest record
locks cover processes inside one controller. Keep host writers, older controllers
and overlapping directory roots away from the data. Linux requires directory
flock support; Windows requires NTFS stream locking (`:knix-workspace-lock` with
`LockFileEx`).

The optional operator tool uses Python 3.10+ from a trusted installation.
Create a UTF-8 policy with an absolute path to the example, such as
`{"schema":1,"image":"/opt/knix/example.elf","timeout_ms":4000}`.
Run `python3 -I knixctl.py check policy.json` to obtain its SHA-256.
Run `python3 -I knixctl.py run policy.json --expect DIGEST --report fresh-directory`
with the approved digest. Add `--previous old.json` to either command to
list changed fields. Reports omit paths, environment, arguments and guest
streams. A policy grants access with the authority of the invoking user.
Review the policy before running it and protect the program, policy and
inputs against changes. The digest covers the policy, not input contents.
