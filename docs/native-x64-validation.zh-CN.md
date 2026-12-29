# Knix x86-64 应用兼容性验收

**双机原生验收未通过。** 4090 的新版已通过 70 项功能测试。Intel Mac Pro 还没有新版结果。Apple Silicon 上的 Rosetta 复跑用来定位 Darwin x86-64 后端问题，单独计数。性能、完整网络、常驻服务和包管理仍有缺口。

## 2026-12-29 实测

以 `99c1cba` 工作树为起点，使用 K 0.9.3 构建。应用取自 Debian x86-64 文件树，Node 使用默认 JIT。以下链接指向独立的完整运行记录。[汇总和二进制摘要](evidence/native-x64/implementation/summary.json)包含测试分组、未通过项和性能数据。

| 环境及记录 | 基础与应用样例 | 工作流 | 回环服务 | 总计 |
| --- | ---: | ---: | ---: | ---: |
| [Zorin 原生 Linux，已保存对照](evidence/native-x64/implementation/zorin.jsonl) | 21/21 | 45/45 | 4/4 | 70/70 |
| [4090，Windows 11 x64](evidence/native-x64/implementation/4090.jsonl) | 21/21 | 45/45 | 4/4 | 70/70 |
| Mac Pro，macOS 12.7.6 Intel | 待测 | 待测 | 待测 | 待测 |
| [本机 Rosetta，首轮](evidence/native-x64/implementation/rosetta-first.jsonl) | 20/21 | 45/45 | 4/4 | 69/70 |
| [本机 Rosetta，同构建整套复跑](evidence/native-x64/implementation/rosetta.jsonl) | 21/21 | 45/45 | 4/4 | 70/70 |

- 4090 和本机复跑分别通过 `native_x64_compare.py` 的逐项比较。首轮 Rosetta 的 `python-json` 在 20 秒限时下退出 124，复跑为 14.832 秒。两轮没有拼接用例。该项仍有超时风险。
- 三机严格检查 `--require-both` 要求三份 x86-64 宿主记录和两份目标程序摘要。保存的 Zorin 数据早于 `host_arch` 字段，Rosetta 的宿主为 arm64。Mac Pro 和 Zorin 的 UU 转发端口 22222、22223 本轮拒绝连接。待恢复后用现在的脚本在两台机器上重新采集。
- [首轮基线及失败分析](native-x64-baseline.zh-CN.md)记录的 4090 为 69/70，Mac Pro 为 19/70。Mac Pro 当时缺少可写目录、工作目录等参数，大量用例在启动应用前被拒绝。Windows 上的 Node 在 V8 分配代码内存时失败。两者的历史数字都不用于判断当前 Mac Pro 结果。

## 已实现与覆盖范围

- **应用**涵盖 Coreutils、Bash 管道和后台作业、Git 克隆与本地推送、GCC 编译链接与执行、SQLite 事务、Python 扩展、线程、异步和子进程。服务测试中，Node 与双进程 Nginx 各完成 41 次 HTTP 请求。Redis 保存、停止、重启和读回均通过。PostgreSQL 15 从空目录初始化，回滚后为零行，两个不同的后端进程提交 17 和 25，停机前与重启后都得到两行、总和 42，两次正常停机。
- **指令与内存**在 `src/shim/x86_64` 和 `src/domain/execution/page_arena.k` 中记录私有匿名页来源，补充指令译码和代码替换。对私有匿名内存的写入阶段只授予读写权限，转为只读可执行后对快照做指令翻译。Darwin 将 ELF 与可替换代码分开缓存，禁止稳定代码直接链接到可替换目标。替换时撤销相应翻译、重建查找目录，保留已翻译的 ELF 块。两部分共用 96 MiB 的翻译字节预算。
- **Darwin x86-64** 在 `src/application/darwin_x64_*.k` 中实现目录和文件授权、进程创建与替换、协作式线程、信号、计时器、事件等待、共享内存与回环套接字。进程间 futex 目前只匹配同次运行内经 fork 继承的相同来宾地址，单进程多线程与跨进程同时等待的组合仍有限制。作业控制、带掩码的部分等待调用、Unix 套接字的多向量和多描述符传递尚需完善。`sync_file_range` 对可写文件做同步整文件刷新，代价可能高于区间写回。
- **补充测试**在 [4090](evidence/native-x64/implementation/4090-extras.jsonl) 和 [本机 Rosetta](evidence/native-x64/implementation/rosetta-extras.jsonl) 均通过 9/9。包括重复替换代码、跨进程 futex、线程、进程信号、signalfd、定时器、IPv4/IPv6 TCP 与 UDP 回环、Unix 消息和文件写回。写回后宿主校验文件内容为 `keep-42`。这些用例独立于 70 项，仍待 Zorin 和 Mac Pro 验证。
- **Windows 工作进程**的旧测试比较用户目录全局差集，出现过无法归属的临时目录告警。现使用每轮独立的临时目录，握手后确认工作进程的暂存目录和同名 AppContainer 配置存在，退出后核对两者均消失。[三轮测试](evidence/native-x64/implementation/4090-worker-isolation.txt)各检查 27 次热调用，另交错执行不同 ELF。

## 性能

4090 在同一构建上轮换执行十个 Coreutils 命令。每条命令预热一次，再测 20 次并校验输出和退出码。每条命令按耗时排序后取第 19 个样本作为 P95，表中给出十个 P95 的范围。计时在目标机内完成，排除外层 SSH。工作进程握手另耗 573.985 毫秒。

| 指标 | 4090 实测 | 首轮上限 |
| --- | ---: | ---: |
| [独立短命令 P95](evidence/native-x64/implementation/4090-standalone.jsonl) | 2842.000–4945.200 ms | 250 ms |
| [同一 KNIXW1 连接热调用 P95](evidence/native-x64/implementation/4090-worker.jsonl) | 45.766–64.823 ms | 20 ms |
| GCC 双文件编译链接再运行 | 12.250 + 3.640 s | 2 s |
| PostgreSQL 初始化 | 106.453 s | 30 s |

上述四项均未达标。PostgreSQL 整套流程耗时 386.641 秒，Zorin 为 2.419 秒。不同硬件和后台负载下的总耗时仅用于定位问题。本机 Rosetta 复跑的初始化用时 58.786 秒，不计入 Intel Mac 性能。

另一个[诊断构建](evidence/native-x64/implementation/4090-phases.jsonl)各采集 8 次。独立执行 `true` 总耗时中位数为 3097.22 ms，从启动到完成清理为 1080.03 ms，从最后一次清理到父进程收到退出为 2016.39 ms。仅查询版本的总耗时中位数也有 2295.95 ms。各阶段中位数分别计算。现有[进程退出对照](evidence/native-x64/implementation/4090-exit.jsonl)和[调用耗时](evidence/native-x64/implementation/4090-ticks.jsonl)尚不足以确定额外延迟的来源。

## 后续验收顺序

1. 恢复两条转发后，先在 Zorin 和 Mac Pro 重跑相同输入，再执行严格比较。重复测试 Python JSON 和 Node 就绪时间，保留每轮失败与主机架构。补齐原生短命令、编译和数据库性能数据。
2. 在 4090 分别测量进程退出、文件快照、翻译与工作进程重置耗时。对照同一负载验证缓存优化，同时复跑跨请求隔离测试。任何提速都要保留原版应用和结果断言。
3. 在 Knix 中实现独立运行与常驻环境的生命周期，验证所有客户端离开后服务仍可用、重连可读写、显式停止可回收。单连接 `KNIXW1` 仅覆盖热执行。KRun 保留上层编排，本轮没有改动 KRun。
4. 分别验收独立网络和宿主网络。当前 Darwin x86-64 只有离线和回环模式。继续覆盖 DNS、外网、授权跨机入站和出站、重连与故障恢复。
5. 在可丢弃系统盘上验证 apt、dpkg、pip 和 npm 的安装、升级、卸载与重启持久化。补齐 16 客户端并发 P95 ≤ 50 ms 和连续 2 小时稳定性测试。现有测试使用预制文件树，不能证明通用 Linux 安装能力。

## 复跑

使用可信的 Debian x86-64 文件树，包含 glibc、Coreutils、Bash、Git、GCC 12、binutils、Python 3.11 及标准库、SQLite、Node、Redis、Nginx、PostgreSQL 15 和各自运行依赖。文件树应提供 `usr`、`lib64`、`etc`，保留真实执行权限及动态加载器。Windows 上应保留或恢复 Knix 的执行位元数据。为避免宿主 Python 等同名程序影响结果，脚本显式指定来宾二进制路径。测试输入只使用自行生成的可信归档。

在仓库中运行下列命令。K 的锁文件依赖需要在本地缓存或 vendor 中可用。Intel Mac 在本机编译，Windows x64 可用 Zig 交叉构建。将同一份 `build/native-x64` 复制到三台机器。单独运行 `loopback.elf` 时仅向 Knix 授予 `--net loopback`，运行 `sync-range.elf` 时用 `--rw-dir /work HOST_DIRECTORY` 指定空的临时目录并指定 `--cwd /work`。

```sh
K="$(sh scripts/toolchain.sh)"
"$K" tree --locked --offline
"$K" run check.k --locked --offline --debug
python3 tests/architecture.py
python3 tests/test_native_x64_compare.py
make native-x64-fixtures
make windows-user-mode K="$K"
# 在 Intel Mac 上执行
make build K="$K"
```

Zorin 需要 bubblewrap。首次使用 `--prepare` 生成输入包，之后复跑时去掉此参数。三机使用同一份输入包。本轮三机基础测试共用 `python311.zip`。重新生成标准库归档时也可以在三处同时省略 `--stdlib-zip`，并重新生成对照记录。

```sh
python3 tests/native_x64_e2e.py --native --rootfs guest --fixtures build/native-x64 --apps --sysv --sockets --stdlib-zip python311.zip > zorin.jsonl
python3 tests/native_x64_workflows.py --native --rootfs guest --inputs inputs.zip --prepare >> zorin.jsonl
python3 tests/native_x64_services.py --native --rootfs guest >> zorin.jsonl
python3 tests/native_x64_supplementary.py --native --fixtures build/native-x64 > zorin-extras.jsonl
```

目标机使用各自的 Python 3 运行相同脚本。下面以 POSIX shell 展示参数，Windows 将 `$BIN` 替换为构建出的 `knix.exe`。即使某组返回非零，也应继续运行其余组并保留结果。把两份目标结果分别保存为 `4090.jsonl` 和 `macpro.jsonl`。

```sh
BIN=./build/knix
python3 tests/native_x64_e2e.py --knix "$BIN" --rootfs guest --fixtures build/native-x64 --apps --sysv --sockets --stdlib-zip python311.zip > target.jsonl
python3 tests/native_x64_workflows.py --knix "$BIN" --rootfs guest --inputs inputs.zip --jobs 3 >> target.jsonl
python3 tests/native_x64_services.py --knix "$BIN" --rootfs guest >> target.jsonl
python3 tests/native_x64_supplementary.py --knix "$BIN" --fixtures build/native-x64 > target-extras.jsonl
python3 tests/native_x64_latency.py --mode standalone --knix "$BIN" --rootfs guest --repeat 20 > standalone.jsonl
# 当前仅 Windows 支持以下两个测试
python3 tests/native_x64_latency.py --mode worker --knix "$BIN" --rootfs guest --repeat 20 > worker.jsonl
python3 tests/windows_worker_isolation_e2e.py --knix "$BIN" --hello build/native-x64/low.elf

# 收齐三份 70 项记录后检查原生宿主和功能
python3 tests/native_x64_compare.py --require-both zorin.jsonl 4090.jsonl macpro.jsonl

# 各机补充记录按主机名保存，将 9 项补充回归与工作流耗时也纳入检查
for host in zorin 4090 macpro
do
    cat "$host.jsonl" "$host-extras.jsonl" > "$host-all.jsonl"
done
python3 tests/native_x64_compare.py --require-both --with-extras --workflow-budgets \
    zorin-all.jsonl 4090-all.jsonl macpro-all.jsonl
```

比较脚本默认核对 70 个用例名、通过状态、退出码、基础测试的程序与授权文件摘要、服务主程序摘要以及工作流输入包摘要。它不逐一校验服务依赖树或工作流的每个工具。若有缺失、重复、校验不一致或断言失败，脚本以非零状态结束。服务测试的 PostgreSQL 初始化和事务阶段分别允许 240 秒与 600 秒，宿主脚本另留 15 秒用于回收。启用 `--workflow-budgets` 后，另行检查编译加执行不超过 2 秒、初始化不超过 30 秒。短命令 P95 由 `native_x64_latency.py` 单独判断。
