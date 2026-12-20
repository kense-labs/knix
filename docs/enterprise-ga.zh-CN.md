# 企业 GA 验收计划

最新一轮开发包的跨平台实测、形式化验证与未结项见[工程验收记录](ga-results.zh-CN.md)。

候选版本 `1bcf175` 的[已归档验收记录](qualification.md)与本文中的开发构建分开。当前仅允许可信工作负载评估。版本字符串 `0.9.0-dev` 标识开发系列，不能代替构建提交和 SHA-256。正式发布需要签署平台、版本与支持周期。

## 发布决策

按平台分别判断兼容性、隔离、可恢复性和交付来源。首个优先验证目标是 4 KiB 页的 Linux x86-64。Linux ARM64 和 Windows x64 继续验证。macOS ARM64 已支持基于 `(deny default)` Seatbelt + AArch64 SFI（含 `classify_insn` 与 `validate_and_patch_segment` CBMC 证明）的 Linux AArch64 来宾执行；其中 `offline`/`loopback` 及配合 `KNIX_DARWIN_EGRESS_PROXY_PORT` 外置代理的 `online` 模式由 XNU Seatbelt 在内核态强制隔离，无外置代理的直连 `online` 模式依赖进程内策略，当前仅适用于开发/半可信评估。OP-TEE 和 SNP 延续实验性范围。不得从单机功能通过推导跨平台、长期运行或不可信多租户安全保证。

| 工作项 | 执行人与验收证据 | 状态 |
|---|---|---|
| O31 支持矩阵与决策 | 发布负责人核对本文和风险表，明确每个版本的使用范围、退出条件和签署人 | [支持范围与期限检查](ga-execution.zh-CN.md#产品确认)已实现，待确认和签署 |
| O32 诊断 | 运行时维护者在各平台验证版本、宿主、ELF、执行结果与脱敏诊断包，覆盖失败路径 | 四个目标的开发包通过[诊断和脱敏测试](operator-policy.zh-CN.md)，Linux x64 演练包新增[结构化复核](evidence/ga-dev/ga-check/rehearsal/linux-x64/operator-run/O32.log) |
| O33 策略 | 运行时维护者验证声明式授权、拒绝未知字段、版本兼容、策略摘要和变更审计 | [操作工具 v1](operator-policy.zh-CN.md)通过四目标测试，Linux ARM64 在虚拟环境执行。Linux x64 演练包可复核[策略与诊断记录](evidence/ga-dev/ga-check/rehearsal/linux-x64/operator-run/O33.log) |
| O34 稳定性 | 测试负责人验证 72 小时同一实例，7 天耐久，10,000 轮跨实例及 1、8、32、64 并发，零错写、无残留、无异常退出 | Windows 宿主 4090 直接 SSH 32 并发 16/32 逾期已[归因到宿主外部模块](windows-exit.zh-CN.md#退出阻塞模块与命名管道归因)（`external-6b3e074c...` 在 `LdrShutdownProcess` 期间同步 `ReadFile`/`NtReadFile` 阻塞于管道句柄，最小 C 对照同样复现，嵌套路径未注入且 0/32 逾期），Hyper-V 无注入环境 630/630 通过，Windows 保持 HOLD 待洁净物理机验收；`toyou` 已于 12 月 13 日 09:24 恢复连接，[Linux 两组长测](ga-results.zh-CN.md)连续性确认（10,000/10,000 轮均完成，常驻 10.9 小时 RSS 零增长，耐久 655/10,081 批继续运行，PREFIX_ONLY），修复前的记录只作对照 |
| O35 安全 | 维护者提交形式化检查、可信假设和负面用例。独立评审人复核、关闭严重及高危项并在代码树外签署 | [修复版交付包联合复验](formal-verification.zh-CN.md#修复版交付包联合复验)通过，覆盖 x64 联合报告、Linux ARM64 模型复验、十进制与选项分派、共享配额、向量累计和表项解码。四目标入口矩阵通过，[评审记录与修复历史核对](ga-execution.zh-CN.md#独立评审交接)已实现，独立评审待安排 |
| O36 工作负载 | 测试负责人比较原生与来宾的退出、输出和持久化数据，覆盖真实试点应用及失败恢复 | 15 项应用、32 项 SQLite 恢复场景、8 项独占模式故障测试和 16 项 Git 冲突恢复测试通过，缺客户样本 |
| O37 性能 | 平台负责人确定工作负载 SLO，记录启动 P50、P95、P99、RSS、吞吐与并发退化，按同机基线检查 | Linux [修复版三配置对照与追加 20 组](#writev-修复版开发包复验)已归档，Windows 宿主和来宾均见 P99 退化，退出超时待查，业务阈值待定 |
| O38 供应链 | 发布负责人核对版本、源码、固定工具链、SBOM、构建重现性、来源证明、签名和撤回演练 | 四目标重编译、直接依赖、[Linux ELF 启动依赖](delivery.zh-CN.md#linux-宿主的-elf-传递依赖)、[macOS 共享缓存依赖](delivery.zh-CN.md#macos-检查器的共享缓存依赖)、[操作工具运行时清单](delivery.zh-CN.md#操作工具的-python-运行时依赖)、[Windows 控制器模块快照](delivery.zh-CN.md#windows-控制器模块快照)和[第二版签名与持久化撤回演练](delivery.zh-CN.md)已完成，两个外部模块、其余传递依赖、许可审查与正式签名待复核 |
| O39 升级 | 运维负责人在独立目录复测 N-1 → N、故障中断、回滚、配置和工作区恢复、离线安装 | 四个目标的开发包演练及[验签后目录发布](delivery.zh-CN.md#从已验证的内容发布到新目录)通过，待正式版本复测 |
| O40 发布 | 产品负责人提供授权边界、支持周期、安全响应机制、试点和发布审批记录 | [试点与产品验收关联检查](ga-execution.zh-CN.md#产品确认)已实现，未放行 |

## 执行顺序与停止条件

1. 先收齐 Linux x86-64 同一交付包的两组长测原始记录。测试负责人核对进程、摘要和完整审计结果。[当前开发包](ga-results.zh-CN.md)（ZIP 摘要前缀 6d2eaffdf237）普通与独占两组于北京时间 2026 年 12 月 12 日 22 时 31 分启动，最早于 12 月 19 日 22 时 32 分后复核七天测试。此前的长测均单独保留。记录不连续或任一检查失败时保留失败现场，修复后重测。
2. Windows 维护者已完成 4090 直接 SSH 退出超时的根因定位。[退出阻塞模块与命名管道归因](windows-exit.zh-CN.md#退出阻塞模块与命名管道归因)证实直接 SSH 下的 3/3 最小 C 对照和 32 并发中全部 22/22 慢控制器（含 16/16 逾期）均阻塞在 `ntdll.dll!LdrShutdownProcess -> external-6b3e074c... -> kernelbase.dll!ReadFile -> ntdll.dll!NtReadFile` 的管道读取上；嵌套路径未注入该模块，0/32 逾期，且另一外部模块 `external-4c872c13...` 在两组均加载可排除。不修改控制器退出路径规避宿主组件，也不降低 15 秒门槛；需在洁净物理机或获准宿主配置上复测两版全矩阵。ARM64 和 Windows 物理机验证分别补齐。若只发布 Linux x86-64，须先由发布负责人批准缩小支持范围。
3. 试点负责人提供代表性应用、脱敏数据和可接受的尾延迟、吞吐与内存上限。按同机基线和故障恢复用例验收。安全负责人并行安排独立评审，跟踪严重和高危问题到复测签署。
4. 冻结干净提交，针对实际候选包重新执行 CI、形式化检查、长测、升级和回滚。发布负责人核对完整依赖许可、来源、正式签名、撤回与支持承诺。任一适用门槛缺证据时保持评估状态。

## 风险与处置

| 风险 | 处置与关闭标准 |
|---|---|
| 隔离边界缺独立结论 | 沿用[评审交接要求](qualification.md#independent-review-handoff)。形式化检查仅支持已写明的函数性质 |
| ARM64 缺裸机、Windows 缺固件关闭记录 | 由对应硬件复测，保留系统与固件证据。Hyper-V 结果只覆盖未暴露嵌套虚拟化的来宾 |
| Windows 历史退出 132、配额就绪超时和持续负载下的控制器退出超时 | 保留原始失败，重现时收集最小样本和时序，评估根因及修复。重跑通过不能抹去此前失败 |
| Windows 真机与 VM 启动开销差异 | 同机、同版本复测，记录资源占用。没有业务目标时不宣布达标 |
| 长时运行、并发和数据恢复 | 按 O34、O39 报告核对。中断保留原数据，重新计时，禁止拼接多段报告 |
| 分发授权和长期维护缺决策 | 权利人确认许可、依赖清单、支持周期和漏洞联络渠道后再对外发布 |

## 复现开发检查

```sh
export K="$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)"
make check K="$K"
python3 tests/diagnostics.py build/knix
tests/formal/check.sh
sh tests/entry_proof/check.sh
```

`knix version --json` 输出开发系列。`knix doctor --json` 描述后端与平台支持条件，仍需实际运行样本验证宿主授权。`knix inspect --json ELF` 在标准输出产生单个 JSON 对象，输入不可读和 ELF 拒绝均返回 2，内容不回显路径。无选项的 inspect 保留原文本。

在独立 Linux 测试目录按[裸机流程](production-qualification.zh-CN.md)生成同架构 lifecycle.elf，安装 psutil 7.2.2。默认任务超时未变。显式超时最大值为 259290000 毫秒，含 72 小时采样和 90 秒退出余量。每次使用新证据目录。长测期间不要原地替换运行文件。

```sh
python3 tests/soak.py build/lifecycle.elf --knix build/knix --seconds 259200 --report evidence/resident.jsonl
python3 tests/o23_lifecycle.py build/lifecycle.elf --knix build/knix --repeat 10000 --report evidence/repeat.jsonl
```

验收必须核对进程身份、完整周期、稳定窗口的空闲句柄基线和 RSS。预热后首末十分钟 RSS 中位数同时增长超过 10% 和 8 MiB 时阻止放行。单实例 72 小时与七天持续多任务耐久分别记录。


## 开发构建证据

2026-12-12 在 df66ba6 的未提交工作树上执行。运行时测试使用[摘要清单](evidence/ga-dev/binaries.sha256)标识 Linux 文件。Linux x86-64 以非特权用户运行，严格集成的 [15 项应用](evidence/ga-dev/applications.json)、O23 回归与 30 秒预检通过。macOS ARM64 的 make check 与 JSON 诊断通过。Windows x64 在启用 Hyper-V 的 Windows 11 宿主上运行，未替代固件关闭验收。

[Linux 并发](evidence/ga-dev/linux-concurrency.jsonl)与 [Windows 并发](evidence/ga-dev/windows-concurrency.jsonl)各测一批 1、8、32、64 个实例。每个实例从独立授权快照读取 32 字节随机值，全部同时就绪后再放行。检查独立目录内容、原始输入、标准输出、退出 42 和观测到的后代退出。Windows 的后代计数包含控制台进程。RSS 为各进程读数之和，可能重复计算共享内存。单批总耗时不能代表稳态吞吐或 P99。

```sh
CC=musl-gcc K="$K" python3 tests/fixtures/build.py tests/fixtures/concurrent.k build/concurrent.elf
python3 tests/concurrency.py build/concurrent.elf --knix build/knix --report evidence/concurrency.jsonl
python3 tests/endurance.py build/concurrent.elf --knix build/knix --preflight --report evidence/preflight.jsonl
python3 tests/endurance.py build/concurrent.elf --knix build/knix --report evidence/endurance.jsonl
# 长测进行中保存首个审计结果，再保留一份到独立存储
python3 tests/stability.py evidence --build build --progress --save o34-anchor.json
# 全部完成后使用相同的可执行文件和先前保留的审计结果
python3 tests/stability.py evidence --build build --previous o34-anchor.json --save o34-final.json
```

长测时执行 `python3 tests/stability.py evidence --progress` 可核对已写入的前缀。PREFIX_ONLY 仅表示现有样本通过核对，不推断进程仍在运行。另行核对测试机上的进程与二进制摘要。最后一条在 72 小时、10,000 轮、四档并发及七天耐久全部完成后执行。审计程序拒绝缺失完成标记、周期跳变、错序和进程变更。七天耐久使用同一套可执行文件，每分钟一批 8 个重叠任务，含起止两批共 10,081 批。每批须在一分钟内完成。此项衡量周期性工作负载，不提供持续满载结论。

[开发长测的首次审计](evidence/ga-dev/o34-anchor.json)保留四个执行文件摘要和五份原始日志的已读长度与 SHA-256。使用 --previous 可核对早先的字节是否原样保留，--save 只创建新文件。审计默认读取 build 目录中的 knix、knix-bootstrap、lifecycle.elf 和 concurrent.elf。Windows 用 --windows，控制器文件为 knix.exe。重新审计旧版无分阶段计时的批次时，使用全部就绪至批次完成的时长作为放行至退出的上界。上界超过 15 秒时不能凭该记录判定通过。检查点无法证明两次采样之间没有临时替换，也不替代受控归档和签署。

## Linux ARM64 虚拟环境

2026-12-12 在 OrbStack 的 Ubuntu 24.04 ARM64 容器内以非特权用户复测，内核 7.2.12-orbstack-00394-gbecdd6130068，页大小 4096。修正汇编符号表随机文件名后重新运行严格集成，[15 项应用](evidence/ga-dev/arm-vm-applications.json)、[两轮生命周期](evidence/ga-dev/arm-vm-lifecycle.jsonl)、[四档并发](evidence/ga-dev/arm-vm-concurrency.jsonl)、[SQLite 中断恢复](evidence/ga-dev/arm-vm-sqlite.json)、诊断、安装包策略和回滚均通过。该环境缺少独立的物理机证据和长测结果。

## 打包与回滚

`scripts/package.py` 记录基线提交与工作树状态。变更未提交时只生成 dev 包。ZIP 固定排序、时间、权限和存储方式。文件级 SPDX 2.3 清单覆盖程序、引导文件、样例和说明，使用基线提交时间作为可重现时间。清单不推断静态链接依赖或授权。摘要只能发现相对已知值的变更，分发前仍需可信签名。

```sh
python3 tests/repackage.py build/packages
python3 tests/package_smoke.py build/packages
python3 tests/rollback.py path/to/verified-previous-directory build/packages
```

四个目标分别在同一构建宿主的不同目录重编译，控制器逐字节一致。详见[构建记录](evidence/ga-dev/rebuild.json)和[覆盖范围](delivery.zh-CN.md)。各目标重打包时改变时区、输入时间和权限，验证 ZIP 与摘要。使用 1bcf175 旧包演练截断下载、切换前中断、新版启动、配置与数据恢复、回退旧版。演练使用临时目录和模拟配置，macOS 仅运行 inspect。尚未测试真实客户迁移或掉电后的文件系统恢复。


Windows 默认链接的两个 EXE 有 20 字节不同，差异位于 PE 时间戳与调试记录。保留默认开发构建，候选 CI 改用 `make windows-user-mode WINDOWS_LDFLAGS=-s` 去除调试信息。用 Zig 0.16.0 在 macOS 上两个独立源码目录交叉编译，均得到 SHA-256 `9dea9487fe95b7241da111871c04c5cb30ecff9eb7b40f81f4ed5a82d67538cb`。在 Windows 11 通过 AppContainer 准入与执行套件，并重新验证安装、回滚、诊断、[两轮 O23](evidence/ga-dev/windows-release-lifecycle.jsonl)和[并发](evidence/ga-dev/windows-release-concurrency.jsonl)。不推断其他工具链或构建主机也生成相同字节。


## Git 合并冲突恢复

[Linux x64 裸机](evidence/ga-dev/git/linux-x64.json)和 [Linux ARM64 虚拟环境](evidence/ga-dev/git/linux-arm64.json)各验证 8 个场景。Git 2.43.0 在原生、开发版、从 1bcf175 升级和回滚至 1bcf175 四条路径分别中止合并或解决冲突后提交。创建、冲突、恢复和重开各使用独立进程。开发版使用 `--rw-exclusive`，旧版使用 `--rw`，各阶段顺序执行。

冲突时预期退出码为 1，索引保留三个阶段。恢复后由原生和来宾分别执行 `git fsck --full --strict`，只接受与冲突时 `AUTO_MERGE` 相同的悬空树，工作区必须干净。运行 `python3 tests/test_git_recovery.py` 可从固定文件内容和提交元数据重新计算对象 ID，核对两版控制器摘要、索引、父提交和输出。CI 现场运行原生和开发版，跨版本结果取自归档。这些用例覆盖可重复的合并冲突，未模拟写入中途断电或客户仓库。

## 真实事务与跨版本恢复

在 [Linux x64 裸机](evidence/ga-dev/sqlite/linux-x64/) 和 [Linux ARM64 虚拟环境](evidence/ga-dev/sqlite/linux-arm64/) 上验证原生、开发版、旧版写入后升级至开发版、开发版写入后回滚至 1bcf175 四条路径。每条路径分别使用 DELETE 和 WAL 日志，覆盖不正常关闭及超时中断，合计 32 个场景。每个场景重新创建数据库，调用 /usr/bin/python3 和 SQLite，设置 FULL 同步与 4 页缓存，写入 128 条记录。

- 不正常关闭使用 os._exit(73) 跳过 SQLite 清理。超时场景先在未提交事务内写入就绪标记并休眠，来宾必须由控制器在 3 秒期限触发超时、输出指定诊断并返回 124。原生对照由测试程序发送 SIGKILL。
- DELETE 场景验证主文件已改变且回滚日志仍在。WAL 场景先提交一笔增加 10 的修改，随后未提交事务改写全部记录。中断时主文件未改变，WAL 含 1 个提交帧及其后 128 个未提交帧。校验帧边界与盐值，恢复由 SQLite 自行验证。
- 恢复时逐条核对原始负载和已提交金额，执行完整性检查，再提交一笔增加 1 的修改并重新打开。DELETE 最终合计 8129，WAL 合计 8139。同一日志模式下，两个架构的所有恢复路径最终文件 SHA-256 均一致。

仅覆盖单写者和进程级中断。宿主断电、并发写者、客户应用和实际迁移仍待验收。复核归档使用 `python3 tests/audit_sqlite.py`。复测命令如下。

```sh
for journal in delete wal; do
  for fault in exit timeout; do
    python3 tests/sqlite_recovery.py --knix build/knix --previous-package path/to/previous \
      --journal "$journal" --fault "$fault" --report "evidence/sqlite-$journal-$fault.json"
  done
done
```

## 独占工作区复验

同一 Linux 来宾内的两个进程在 DELETE 和 WAL 模式下均观察到 SQLite 写锁冲突。第一个事务提交后第二个事务可以继续更新，重新打开后的余额为 115，与原生数据库摘要一致。两个独立控制器使用普通 rw 时都能预留写入，跨控制器测试只申请预留并回滚，未修改数据。涉及同一数据库的任务必须按[工作区独占说明](operator-policy.zh-CN.md#工作区独占)隔离写者。

本次修订后的[四目标构建记录](evidence/ga-dev/workspace/rebuild.json)与原开发包使用同一基线提交，须按 ZIP 和程序摘要区分。新控制器在 [Linux x86-64 裸机](evidence/ga-dev/workspace/linux-x64/exclusive.json)、[Linux ARM64 虚拟环境](evidence/ga-dev/workspace/linux-arm64/exclusive.json)及 [x86-64 模拟环境](evidence/ga-dev/workspace/x64-emulation.json)均通过独占与普通、普通与独占、独占与独占三种冲突组合。使用目录别名时第二个控制器同样在启动前返回 126，首个控制器退出后可再次运行。两种原生指令集的构建还重跑了上节 32 个恢复场景，最终数据库摘要与上次完全一致。

```sh
python3 tests/sqlite_contention.py --knix build/knix --report evidence/contention.json
python3 tests/sqlite_workspace.py --guard --knix build/knix --report evidence/exclusive.json
python3 tests/workspace_recovery.py --knix build/knix --report evidence/recovery.json
```

[Linux x86-64 裸机](evidence/ga-dev/workspace/linux-x64/recovery.json)和 [Linux ARM64 虚拟环境](evidence/ga-dev/workspace/linux-arm64/recovery.json)各执行 4 项独占故障测试。测试在 SQLite 写出未提交的脏页后确认其他进程无法取得目录锁，分别强制终止测试控制器或等待 3 秒来宾超时。前者由测试进程接管并回收一个因 SIGKILL 退出的来宾，后者由控制器返回 124。两条路径均能重新取得目录锁。用新控制器恢复并再次打开数据库后，128 行内容、完整性检查和最终文件摘要均与原生对照一致。DELETE 和 WAL 各有独立对照。此项覆盖进程故障，断电和存储故障仍需单独验证。运行 `python3 tests/audit_sqlite.py` 可复核已归档的两代常规矩阵和独占故障记录。

新控制器的独占模式于北京时间 2026-12-12 17 时 14 分 36 秒在 Linux x86-64 裸机独立启动三项长测。预检覆盖四档并发、两轮生命周期及 30 秒驻留。按前文命令复测时，给 soak、o23_lifecycle、concurrency、endurance 和 stability 脚本都加上 --exclusive。使用[独立检查点](evidence/ga-dev/workspace/initial.json)核对新日志。独占模式七天任务最早于 12 月 19 日 17 时 14 分 36 秒后结束。旧任务的样本和时间不得并入新任务。

北京时间 2026-12-12 17 时 29 分复核了两个初始检查点的原始日志前缀和程序摘要。[普通模式](evidence/ga-dev/standard-1729.json)完成 3,297 轮、305,300 个驻留循环及 97 批耐久测试。[独占模式](evidence/ga-dev/workspace/exclusive-1729.json)完成 435 轮、40,100 个驻留循环及 16 批耐久测试。两份记录均为 PREFIX_ONLY，后续可用对应文件作为 --previous 参数。完整验收须移除 --progress 并收齐全部结束记录。

## 持续负载和性能

本轮[开发包摘要](evidence/ga-dev/packages.sha256)覆盖引入独占模式前的四个 ZIP。配对基准使用原生控制器和相同的开发包样例。每版预热 5 次，交替次序测量 101 次短任务，从创建进程到退出并校验问候语。P50、P95、P99 取排序后第 51、96、100 个样本。每档并发运行 3 批，吞吐按批内任务数除以总时间，含等待全部就绪的时间。RSS 是就绪时进程 RSS 累加。宿主同时运行其他测试，设备未独占。

Linux x86-64 的[第一组](evidence/ga-dev/linux-launch.json)、[第二组](evidence/ga-dev/linux-launch-2.json)和[第三组](evidence/ga-dev/linux-launch-3.json)按各组统计的中位数汇总。

| 版本 | P50 毫秒 | P95 毫秒 | P99 毫秒 | 64 并发任务/秒 | 64 并发 RSS 合计 |
|---|---:|---:|---:|---:|---:|
| 1bcf175 | 4.117 | 5.696 | 6.643 | 59.02 | 359178240 B |
| 开发版 | 4.044 | 5.701 | 6.603 | 52.10 | 358842368 B |

上述 64 并发吞吐下降 11.7%。[追加 20 对同机交替测量](evidence/ga-dev/linux-paired64.jsonl)中，7 对较慢，吞吐比中位数 1.004。结果方向不稳定，保留全部观测，不据此判定性能达标。

Windows 11 第一轮配对基准在两版短任务各执行 106 次后，旧版 32 并发等待控制器退出超过 15 秒，基准中止，未保存短任务样本。开发版[单独复测](evidence/ga-dev/windows-sustained.jsonl)同样超时。32 份输出在放行后 89 毫秒内全部核对正确，超时时已无存活后代，仍有 16 个控制器，随后均自行退出。计时从启动首个进程到最终回收共 25.19 秒。[再次复测](evidence/ga-dev/windows-recheck.jsonl)通过四档并发。已定位到写回之后的退出阶段，根因尚未确定。详见[退出对照实验](windows-exit.zh-CN.md)。后续宿主及 Hyper-V 来宾各完成 212 次短任务和 24 批并发。两组开发版的短任务 P99 均高于旧版。保留历史失败为 Windows 发布风险。

```sh
python3 tests/benchmark/launch.py previous current build/concurrent.elf evidence/launch.json
python3 tests/benchmark/audit_events.py evidence/launch.events.jsonl
python3 tests/benchmark/audit_launch.py evidence/launch.json
python3 tests/benchmark/paired64.py previous current build/concurrent.elf evidence/pairs.jsonl
```

在新计时逻辑下，[Linux 复核](evidence/ga-dev/linux-launch.events.jsonl)通过了 212 次短任务及 24 批并发，单独保留原始事件，不混入前三组统计。基准额外保留 .events.jsonl 逐项记录，失败时不生成完整报告。逐项审计会校验每版各 5 次预热、101 次短任务和四档各 3 批的次序。只有全部完成才输出 PASS。中止时可复查已完成的短任务，整组仍按失败处理。审计脚本接受 --max-p99-ms 与 --min-jobs-sec-64 指定获批阈值。省略阈值时仅复算统计。

## 同一 Linux 交付包的双模式审计

2026 年 12 月 12 日北京时间 21 时 22 分复核[最早的普通组重复测试](evidence/ga-dev/old-repeat.jsonl.gz)。控制器 d57db938 完成 10000 轮，每轮包含原生 maps 及 Knix maps、exit、timeout、quota，共 50000 条。按顺序、退出码、工作进程回收和两个历史前缀逐条复核通过。只确认这个版本的重复测试，72 小时常驻、七天耐久与后续版本各自独立验收。

旧普通组的控制器摘要以 `d57db938` 开头，与当前包的 `bd6d1181` 不同。北京时间 2026 年 12 月 12 日 18 时 50 分 38 秒，在同一 x86-64 裸机的独立目录启动当前包普通模式的 72 小时常驻、10,000 轮生命周期和七天耐久测试。二进制取自当前开发 ZIP，两个 ELF 测试文件与独占组相同。启动前三项预检覆盖四档并发和耐久首批、两轮生命周期、30 秒常驻。原有任务均保留。

[普通组检查点](evidence/ga-dev/workspace/standard-current.json)、[独占组检查点](evidence/ga-dev/workspace/exclusive-1729.json)及[首次联合审计](evidence/ga-dev/workspace/pair-initial.json)均只证明已写入的部分记录。每个测试根目录分别含 build 和 evidence。使用交付包配套的独立重建报告和直接清单，执行以下命令。

```sh
python3 tests/stability_pair.py "$ZIP" "$REPORT" "$INVENTORY" "$STANDARD_ROOT" "$EXCLUSIVE_ROOT" \
  --target linux-x64 --commit "$COMMIT" \
  --standard-anchor docs/evidence/ga-dev/workspace/standard-current.json \
  --exclusive-anchor docs/evidence/ga-dev/workspace/exclusive-1729.json \
  --previous-pair docs/evidence/ga-dev/workspace/pair-initial.json \
  --previous-pair docs/evidence/ga-dev/workspace/pair-restored-1939.json \
  --allow-development --progress --save pair-progress.json
```

2026 年 12 月 12 日 19 时 39 分，[恢复连接后的联合检查点](evidence/ga-dev/workspace/pair-restored-1939.json)记录普通组 1,404 轮及 49 批、独占组 4,169 轮及 145 批。重新读取原始日志后，两次联合检查点均通过逐字节前缀校验和汇总复算。重复传入 `--previous-pair` 时按时间从早到晚排列，任一日志长度倒退、摘要变化、交付包不匹配或统计量不同即失败。检查点只覆盖相应时间前已写入的内容。

两组全部结束后移除 `--progress` 并使用新的输出文件名。正式候选必须另行保存该版本两组独立检查点，移除 `--allow-development`。脚本从 ZIP 和重建报告重新生成直接依赖清单，与提供的清单逐字节比较。两组分别审计原始日志及之前保存的前缀，要求控制器和引导程序匹配交付包，两个测试文件摘要在组间一致。禁止合并轮数或时间。这批未完成记录在完整审计时被拒绝，旧版普通组与当前独占组的组合也已实测被拒绝。此项不验证授权签名和测试机器身份，仍需单独核对。

## 当前 Linux 交付包的可写任务性能

2026-12-12 在同一台 Linux x86-64 裸机轮换执行旧版普通、当前普通、当前独占三种配置。控制器和引导程序从各自的 ZIP 解包。三个配置共用当前包的 example.elf 和长测的 concurrent.elf。每个短任务独立创建工作区，读取授权输入并写回 4 字节。启动计时包含创建进程、执行和退出，工作区准备与结果核对在计时区间外。并发批次各实例均使用独立目录，此项没有测量竞争同一目录时的拒绝开销。测试机还在运行九项长测。

[主实验原始记录](evidence/ga-dev/workspace/linux-x64/workspace-perf.jsonl)共三组。每组每配置预热 5 次、计入 101 次短任务，并发 1、8、32、64 各 3 批。共运行 954 次短任务和 108 批并发。每组先计算短任务分位数和各档并发三批中位数，下表再取三组的中位数。RSS 是就绪时进程读数的累加，共享页可能重复计算。

| 配置 | P50 毫秒 | P95 毫秒 | P99 毫秒 | 64 并发任务/秒 | 64 并发 RSS 字节 |
|---|---:|---:|---:|---:|---:|
| 1bcf175 普通 | 4.520 | 6.544 | 7.391 | 59.58 | 359383040 |
| 当前普通 | 4.660 | 6.188 | 6.746 | 51.61 | 358940672 |
| 当前独占 | 4.831 | 6.279 | 6.479 | 51.70 | 359071744 |

```sh
python3 tests/benchmark/workspace.py previous current build/concurrent.elf workspace-perf.jsonl
python3 tests/benchmark/workspace.py previous current build/concurrent.elf workspace-repeat64.jsonl --repeat64
python3 tests/benchmark/audit_workspace.py workspace-perf.jsonl --repeat64 workspace-repeat64.jsonl
```

首轮三组的 64 并发吞吐中位数相对旧版分别下降 13.4% 和 13.2%。[追加 20 组交替测量](evidence/ga-dev/workspace/linux-x64/workspace-repeat64.jsonl)共 60 批，按每组吞吐比取中位数。当前普通相对旧版为 1.019，8 组较慢。当前独占相对旧版为 1.002，9 组较慢。独占相对当前普通为 0.998，14 组较慢。首轮降幅未稳定复现。两轮分别报告，当前负载和样本不足以证明性能等价或符合业务要求。

审计脚本核对本次归档的两版 ZIP、程序和样例摘要、轮换顺序、样本数量、写回和退出期限。可用 `--max-p99-ms` 与 `--min-jobs-sec-64` 分别限制主实验的两种当前模式。尚无批准的业务 SLO，默认只复算数据，不判定业务达标。

## writev 修复版开发包复验

2026 年 12 月 12 日重新执行四目标[交付包重建](evidence/ga-dev/writev/rebuild.json)。324 个输入相较上一个开发包仅变更 src/application/guest_io.k。各版本仍在同一未提交工作树中，必须按 ZIP 和源码清单的 SHA-256 区分。Windows 按 CI 用 Zig 生成样例，上一轮的外部 musl 样例仅用于上一轮结果。macOS 只验证检查器。运行 `python3 tests/test_writev_release.py` 离线检查归档。

| 目标 | 交付包 SHA-256 前 16 位 | 实测范围 |
|---|---|---|
| [Linux x64](evidence/ga-dev/writev/linux-x64.json) | e4a60dfc9246cedf | 裸机，普通和独占长测进行中 |
| [Linux ARM64](evidence/ga-dev/writev/linux-arm64.json) | f190530f9640ca23 | Ubuntu 24.04 容器，两种模式各 100 轮，1、8、32、64 并发 |
| [Windows x64](evidence/ga-dev/writev/windows-x64.json) | 1588583276fffa43 | Windows 11 宿主，保留高并发超时阻断 |
| [macOS ARM64](evidence/ga-dev/writev/macos-arm64.json) | 9969003ae3cafbe3 | 检查器和 80 个共享缓存库 |

四个控制器分别完成 5278 个入口位置及权限边界用例。三个执行目标分别通过 10 个输出边界场景、24 个选项分派和 54 个资源参数检查。Linux 两个架构分别通过严格模式 15 项应用检查和 99 次挂载检查。以修复前同架构交付包为对照，两个架构共通过 32 个 SQLite 恢复场景、8 个独占模式故障场景和 16 个 Git 恢复场景。应用复验使用的控制器和引导程序与包内文件一致。普通可写挂载仍不能为两个控制器提供跨实例 SQLite 写入互斥。

[初始联合检查点](evidence/ga-dev/writev/stability/first.json)和[第二次复验](evidence/ga-dev/writev/stability/second.json)对应不同采样时刻。[首个稳定窗口](evidence/ga-dev/writev/stability/first-window.json.gz)包含第三至第五次联合检查点和第五次复验时的日志前缀。启动后约 34 分钟两组各完成 978 轮和 34 个耐久批次。第 10 至 20 分钟与最近 10 分钟的控制器和工作进程常驻内存中位数相同，句柄计数未变，现场继续追加。使用上节联合审计命令时必须切换到本节的 ZIP、重建报告、直接依赖和两组目录，并以本节 standard-anchor.json 与 exclusive-anchor.json 为起点。未完成的结果只能是 PREFIX_ONLY。

在 x64 裸机使用修复前普通模式、修复后普通模式和修复后独占模式轮换测量。三者的[短任务 P99](evidence/ga-dev/writev/linux-x64/workspace.jsonl)分别为 7.638、7.679 和 8.106 毫秒，统计量为三组各自 P99 的中位数。[追加 20 组 64 并发](evidence/ga-dev/writev/linux-x64/workspace-repeat64.jsonl)中，两个修复版模式相对修复前吞吐比的中位数分别为 1.007 和 1.000，各有 5 组和 11 组较慢。测试时同机另有长测和求解器任务。该工作负载不能单独量化向量表复制成本，业务 SLO 尚未确定。

```sh
d=docs/evidence/ga-dev/writev/linux-x64
python3 tests/benchmark/audit_workspace.py "$d/workspace.jsonl" --repeat64 "$d/workspace-repeat64.jsonl" --writev
```

### writev 表长度专项对照

[测试程序](../tests/benchmark/writev.k)每个进程固定执行 512 次 writev。每次仅最后一项输出 Z，之前的项均为空。先用原生 Linux 核对输出，再轮换两个交付包和三种表长，每个表长预热两对，正式采集 20 对。每次检查退出码 42、标准输出正好 512 字节且标准错误为空。时间包含进程启动、系统调用、输出与退出。耗时比按每对的修复后耗时除以修复前耗时，再取中位数。

| 平台 | 表长 | 修复前中位数 ms | 修复后中位数 ms | 配对耗时比中位数 | 修复后较慢对数 |
|---|---:|---:|---:|---:|---:|
| [x64 裸机](evidence/ga-dev/writev/linux-x64/writev.jsonl) | 1 | 17.502 | 18.044 | 0.986 | 9 |
| x64 裸机 | 8 | 20.637 | 17.919 | 0.872 | 0 |
| x64 裸机 | 1024 | 480.430 | 31.970 | 0.067 | 0 |
| [ARM64 容器](evidence/ga-dev/writev/linux-arm64/writev.jsonl) | 1 | 28.239 | 17.435 | 0.688 | 8 |
| ARM64 容器 | 8 | 38.668 | 26.442 | 0.895 | 7 |
| ARM64 容器 | 1024 | 399.693 | 39.404 | 0.144 | 0 |

两个架构在 1024 项的 20 对中均较快。快照将描述符表读取从逐项跨进程复制改成一次批量读取。本组数据只代表大量空片段的负载，不能据此推算连续大块数据写入速度。复现需对照两个同架构的交付包目录，每个目录包含 ZIP 与摘要文件。

```sh
CC=musl-gcc K="$(sh scripts/toolchain.sh)" python3 tests/fixtures/build.py tests/benchmark/writev.k build/writev.elf static
python3 tests/benchmark/writev.py "$OLD" "$NEW" build/writev.elf writev.jsonl
```
