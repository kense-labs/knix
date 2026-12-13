# Knix 企业 GA 工程验收记录

2026-12-13，发布判断 **[HOLD](evidence/ga-dev/ga-check/linux-x64/development-decision.json)**。正式验收工具对[开发包输入](evidence/ga-dev/ga-check/linux-x64/development-input.json)在构建身份检查处停止，十项均未放行。建议首发范围为 4 KiB 页 Linux x86-64 裸机上的非特权可信离线任务，仍待产品确认。除独立检出演练外，以下记录来自开发包。正式候选需在干净提交上重建并独立完成[验收流程](ga-execution.zh-CN.md)。

Windows 11 [退出阶段复验](windows-exit.zh-CN.md#分离回调时一次写出测量值)在直接 SSH 首轮 32 并发时仍有 16 个实例逾期。首次诊断写入之前已观测到最长 21.9023 秒的延迟。嵌套对照 315 个实例通过。运行时未修改，Windows 保持 HOLD。

干净检出演练包在 Windows 直接启动矩阵中有 78/315 个实例逾期。[短命令并行对照](windows-exit.zh-CN.md#短命令与单个来宾并行)中，直接启动的 48 个 knix version 进程有 11 个从输出到退出超过 15 秒，Python 对照为 0/48。加入该记录的复核测试后，断网 Linux ARM64 容器通过 179 项回归，Mac 通过 178 项并跳过 1 项 Linux 专用测试。

[现场时间对齐复验](windows-exit.zh-CN.md#现场等待事件与退出区间对齐)在 4090 上检查了 41 个测试进程的时间区间，32 并发有 16 个逾期。未采集系统级事件，等待原因未确定。加入对齐测试后，断网 Linux ARM64 容器通过 186 项回归，Mac 通过 185 项并跳过 1 项 Linux 专用测试。

[退出阻塞模块与命名管道归因](windows-exit.zh-CN.md#退出阻塞模块与命名管道归因)在 4090 上对 `clean-1213` 控制器（`9dea9487fe95`）和最小 C 对照（`exit_barrier.c`）执行直接 SSH 与嵌套 `cmd.exe /d /c` 对比。直接 SSH 下，3/3 个最小 C 对照（中位数 2013.672 ms）及 32 并发中全部 22/22 个慢控制器（含全部 16/16 个逾期实例，最晚 22.730 s）均停在 `ntdll.dll!LdrShutdownProcess -> external-6b3e074c... -> kernelbase.dll!ReadFile -> ntdll.dll!NtReadFile` 且阻塞句柄均为 `PIPE`/`File`；嵌套路径下 `external-6b3e074c...` 未注入（0/3、0/32），而另一外部模块 `external-4c872c13...` 在两组 32 并发中均注入（32/32），嵌套组全部在 0.619 s 内通过。两个外部模块磁盘 SHA-256 与 [host-windows-x64.json](evidence/ga-dev/provenance/host-windows-x64.json) 逐字节一致。归因复算保持 `FAIL` 与 Windows HOLD，未改动控制器退出逻辑或 15 秒门槛。

## Linux x64 长测前预检

2026-12-13 在独立临时仓库固定 1144 个文件，演练提交为 222c371c9809261159048203f4ef0f30fd83123c。toyou 校验本地 Git bundle 的 SHA-256 后，以非特权用户在干净检出中运行 [19 组共 168 项测试](evidence/ga-dev/ga-check/clean-1213/test.log)，全部通过。该提交仅用于演练，原仓库未创建提交、标签或发布记录。

[源码核对](evidence/ga-dev/ga-check/clean-1213/source.json)确认 325 个构建输入与前次演练一致。新 ZIP 摘要前缀为 14aacd026ce5，[独立重建](evidence/ga-dev/ga-check/clean-1213/reproduction.json)逐字节相同。使用本次包运行[13 项运行与恢复检查](evidence/ga-dev/ga-check/clean-1213/runtime/runtime.json)、[42 项文件向量](evidence/ga-dev/ga-check/clean-1213/package-vectors.json)、[SQLite 工程试点短测](evidence/ga-dev/ga-check/clean-1213/pilot.log)及[双模式短测](evidence/ga-dev/ga-check/clean-1213/smoke/smoke.json)。使用与 CI 一致的 Z3 复算[三组算术证明](evidence/ga-dev/ga-check/clean-1213/arithmetic/)，11 项性质和 7 项错误对照符合预期，报告与既有证明逐字节相同。

本轮重新运行 CBMC 并归档 [152 份求解日志](evidence/ga-dev/ga-check/clean-1213/verified/)，其中 x64 发布模型 46 份、ARM64 模型 38 份、补充模型 64 份、文件向量 4 份。两种架构的 924 条结果一致，包含覆盖与预期反例。在 toyou 和本地分别用 Linux x64、Linux ARM64、Windows x64 三份 ZIP 及对应 Git 检出复核，[包身份报告](evidence/ga-dev/ga-check/clean-1213/bindings.json)逐字节相同。这些有界模型未覆盖 Windows 退出耗时、真实业务或七天耐久。

随后在独立工具目录新增 [ga_preflight.py](../scripts/ga_preflight.py)。测试机与本地分别使用上述候选检出、同一 ZIP 和原始运行目录复算，[预检摘要](evidence/ga-dev/ga-check/clean-1213/preflight.json)逐字节相同。预检工具、证明导出和对应测试均在快照之后开发，另行回归。归档保留报告和日志，未收录 ZIP、可执行文件及临时 Git 仓库。完整复算需保留原始构建目录。结果仅为 SMOKE_ONLY，与正在进行的开发包长测分开。

本轮在独立目录中为演练源码补入新增工具、测试及归档。toyou 的 [19 组离线回归](evidence/ga-dev/ga-check/clean-1213/offline-tests.log)共 171 项全部通过，Mac 上 170 项通过、1 项 Linux 专用用例跳过。此处包含换包、证明文件缺失、错误报告和重复导出的拒绝检查。正式放行仍缺批准的支持范围、实际试点和业务阈值、正式候选的完整长测、独立评审及发布签署。

### 同一 Linux x64 包的 SQLite 工程试点

2026-12-13 在 toyou 使用本轮 ZIP 和工程账本执行 [303 次正常任务与 3 次中断恢复](evidence/ga-dev/ga-check/clean-1213/pilot/)。测量前重新计算独立参考，原始 JSON 的排版与前次不同，解析后各字段相同。每次任务的输出和工作区与预期一致，恢复前的工作区与中断结束时相同。Linux 与 Mac 使用独立留存的参考和同一包复核，[结果](evidence/ga-dev/ga-check/clean-1213/pilot/replay.json)逐字节相同。

| 模式 | P50 毫秒 | P95 毫秒 | P99 毫秒 | 串行任务每秒 | 峰值 RSS 字节 | 恢复毫秒 |
|---|---:|---:|---:|---:|---:|---:|
| 原生 | 38.33 | 39.90 | 40.34 | 26.49 | 14524416 | 39 |
| 普通 | 112.86 | 118.40 | 121.92 | 8.93 | 34926592 | 119 |
| 独占 | 112.67 | 118.60 | 121.05 | 8.95 | 34926592 | 112 |

每种模式有 101 个延迟样本和 1 个恢复样本，均使用 pidfd 计时。普通和独占的 RSS 枚举各回退至 psutil 10 次。宿主同期运行长测。尚无客户业务阈值，结果为 MEASURED_ONLY。单元测试使用本次测量边界验证等值与相邻数值，未将其写入业务阈值。重新运行 Z3 后三份算术报告与原归档逐字节一致。新增[复算工具](../scripts/ga_pilot_review.py)后，[Linux 19 组回归](evidence/ga-dev/ga-check/clean-1213/pilot-tests.log)共 174 项通过，Mac 通过 173 项、跳过 1 项 Linux 专用测试。

### SQLite 工程账本启动对照

2026-12-13 在同一台 toyou 上使用相同的干净检出包、解释器、账本脚本和数据集。先单独复跑[跳过 site 初始化的工程试点](evidence/ga-dev/ga-check/clean-1213/pilot-no-site/replay.json)。正常、中断及恢复参数均增加 -S，独立参考的配置摘要改变，其余字段与原参考相同。三种模式各完成 101 次正常任务与一次中断恢复，结果均符合预期。此轮普通和独占模式的 P99 分别为 107.23 和 110.71 毫秒。两轮是先后执行的独立测量。

随后用[交替启动测试](../tests/benchmark/ledger_startup.py)比较两种配置。共 [1818 次启动](evidence/ga-dev/ga-check/clean-1213/startup/events.jsonl.gz)，每行统计同一模式和任务的 101 对样本。[配对节省](evidence/ga-dev/ga-check/clean-1213/startup/summary.json)是每对默认耗时减去 -S 耗时后取中位数。时间单位均为毫秒。

| 模式 | 任务 | 默认 P50 | -S P50 | 默认 P99 | -S P99 | 配对节省 | -S 更快对数 |
|---|---|---:|---:|---:|---:|---:|---:|
| 原生 | 空解释器 | 21.97 | 11.31 | 24.09 | 13.54 | 10.57 | 101 |
| 原生 | 仅导入 | 35.01 | 30.47 | 37.22 | 33.58 | 4.35 | 101 |
| 原生 | 完整账本 | 38.19 | 33.33 | 41.05 | 37.25 | 4.46 | 100 |
| 普通 | 空解释器 | 77.57 | 57.44 | 84.86 | 61.65 | 19.92 | 101 |
| 普通 | 仅导入 | 106.73 | 95.29 | 117.04 | 103.38 | 11.59 | 99 |
| 普通 | 完整账本 | 113.47 | 102.76 | 122.68 | 108.77 | 10.88 | 100 |
| 独占 | 空解释器 | 77.34 | 57.30 | 84.00 | 61.76 | 20.08 | 101 |
| 独占 | 仅导入 | 106.20 | 95.35 | 112.65 | 101.39 | 11.16 | 100 |
| 独占 | 完整账本 | 114.24 | 102.35 | 124.54 | 110.00 | 11.46 | 100 |

空解释器执行 pass，仅导入执行与示例相同的模块导入，完整账本执行真实脚本。每次启动均核对进程退出、工作区和输出，控制器未修改。原生模式也有收益，因此不能将改善归于 Knix 运行时。即使跳过 site 初始化，普通和独占模式的空解释器 P50 仍约为 57 毫秒，原生约为 11 毫秒。下一步应在同一包上继续区分控制器初始化、装载和解释器执行的耗时。该选项仅对本工程样例验证，业务应用应单独确认依赖。新增的 [--no-site 短测](evidence/ga-dev/ga-check/clean-1213/startup/no-site-smoke.log)与默认短测均通过，[Linux 回归](evidence/ga-dev/ga-check/clean-1213/startup/tests.log)通过 175 项，Mac 通过 174 项，跳过 1 项 Linux 专用测试。

### Linux x64 控制器分段计时

2026-12-13 在 toyou 上用演练提交的生成代码编译单独的诊断程序。每项交替运行原包与诊断程序各 101 次，均使用普通工作区、相同的只读目录及账本样本。两个 Python 任务均使用 -I -B -S。静态示例核对退出码 42 和问候语。空解释器和完整账本核对退出码 0、输出及工作区摘要。每次诊断程序在返回前输出一行十个 CLOCK_MONOTONIC 时间戳。宿主计时从启动前到回收标准流并等待进程退出，不启动 RSS 采样线程。与前一节的测量边界不同。

[606 次原始记录](evidence/ga-dev/ga-check/clean-1213/linux-timing/events.jsonl.gz)和[分位数复算](evidence/ga-dev/ga-check/clean-1213/linux-timing/summary.json)给出以下中位数，单位为毫秒。各阶段分开取中位数，不能直接相加还原整次启动中位数。

| 测量区间 | 静态示例 | 空解释器 | 完整账本 |
|---|---:|---:|---:|
| 原包全程 | 5.045 | 57.011 | 101.799 |
| 诊断版全程 | 5.548 | 57.478 | 101.773 |
| 启动至 main | 0.867 | 0.866 | 0.878 |
| main 至工作区准备入口 | 0.545 | 0.550 | 0.554 |
| 工作区和输入准备 | 0.151 | 0.150 | 0.152 |
| launch 入口至装载规划前，含映像读取 | 0.023 | 6.242 | 6.246 |
| 装载规划 | 0.002 | 0.354 | 0.354 |
| 初始栈及参数准备 | 0.003 | 0.004 | 0.004 |
| 子进程准备至 execute 入口 | 1.732 | 16.858 | 16.706 |
| execute 初始化至循环入口 | 0.625 | 0.647 | 0.649 |
| 执行循环 | 0.137 | 28.833 | 72.872 |
| 循环结束至返回计时点 | 0.146 | 1.282 | 1.582 |
| 最后计时点至宿主回收 | 0.608 | 1.213 | 1.452 |

空解释器和完整账本的装载及初始化各段接近。二者最大差异在执行循环，该区间包含解释器和来宾程序执行、控制器处理及等待。优先继续拆分子进程准备和执行循环。静态示例诊断版全程中位数高约 0.5 毫秒，不能认为计时没有扰动。此次没有更改发布程序，诊断版不用于正式验收。加入计时顺序、输出和工作区复算后，[Linux 回归](evidence/ga-dev/ga-check/clean-1213/linux-timing/tests.log)通过 176 项，Mac 通过 175 项，跳过 1 项 Linux 专用测试。

### Linux ARM64 启动与循环细分

2026-12-13 在本地 4 KiB 页 Linux ARM64 容器使用同次演练的 ARM64 包与引导程序。诊断版使用与 x64 相同的生成 C 源码，另加五个启动计时点和每次获取下一事件的计数及计时。每个任务交替运行原包与诊断版各 101 次。[606 次启动记录](evidence/ga-dev/ga-check/clean-1213/linux-arm64/timing/events.jsonl.gz)已根据 [ARM64 独立参考](evidence/ga-dev/ga-check/clean-1213/linux-arm64/timing/expected.json)复核。下表为[实测中位数](evidence/ga-dev/ga-check/clean-1213/linux-arm64/timing/summary.json)，除调用次数外单位均为毫秒。该对照只适用于此容器。

| 测量区间 | 静态示例 | 空解释器 | 完整账本 |
|---|---:|---:|---:|
| 原包全程 | 2.22 | 29.91 | 78.96 |
| 诊断版全程 | 5.65 | 32.83 | 80.66 |
| 写入启动数据到 fork 前 | 0.01 | 2.72 | 2.72 |
| fork 至父进程继续 | 0.12 | 0.28 | 0.28 |
| 父进程继续至首次等待结束 | 0.50 | 9.92 | 9.92 |
| 执行循环全程 | 0.10 | 11.10 | 58.39 |
| 获取下一事件的调用次数 | 3 | 404 | 1357 |
| 获取下一事件的累计耗时 | 0.04 | 6.23 | 20.46 |
| 循环其余部分 | 0.06 | 4.88 | 38.09 |

父进程等待区间包含启动交接和调度，获取下一事件的耗时包含来宾执行和等待。其余循环时间按每次启动分别相减后取中位数，包含控制器处理和计时开销。以上均为墙钟时间。三项任务诊断版中位数较原包分别增加约 3.43、2.92、1.70 毫秒，不能用诊断版的耗时作业务承诺。

在容器中恢复 Git 演练仓库并补入新工具、测试和归档后，[19 组回归](evidence/ga-dev/ga-check/clean-1213/linux-arm64/timing/tests.log)共 177 项通过。Mac 通过 176 项，跳过一项 Linux 专用测试。此次没有在 x64 裸机上复跑详细版。

### Linux ARM64 试点采集器

断网容器中以非特权用户对同一份 764489ddb09a 演练包运行[采集器对照](ga-execution.zh-CN.md#复验试点采集器的内存占用)。将标准输出和标准错误按 64 KiB 分块计算 SHA-256。八次输出全部与预期摘要一致。表中为采集器 Python 分配峰值，每种条件各测一次，不代表任务本身的 RSS 或性能预算。

| 模式 | 输出字节 | [原版峰值字节](evidence/ga-dev/ga-check/clean-1213/linux-arm64/pilot-output/before.json) | [改后峰值字节](evidence/ga-dev/ga-check/clean-1213/linux-arm64/pilot-output/after.json) |
|---|---:|---:|---:|
| 原生 | 3145745 | 3557488 | 406666 |
| 普通 | 3145745 | 3556282 | 405460 |
| 独占 | 3145745 | 3554999 | 404249 |
| 原生 | 67108881 | 70445067 | 403219 |

采集器首次运行时加载依赖曾使短任务在首个 RSS 样本之前结束。调整后，采集器在启动计时前加载依赖。新解释器首次测量原生短任务的采样成功次数从 0/20 变为 20/20，仍不能保证所有短任务都采到峰值。[默认 SQLite 工程短测](evidence/ga-dev/ga-check/clean-1213/linux-arm64/pilot-output/smoke.log)及 [Python -S 对照](evidence/ga-dev/ga-check/clean-1213/linux-arm64/pilot-output/smoke-no-site.log)均验证三种模式拒绝零退出且标准错误非空的任务，以及来宾主动退出 124、125、错误业务预期、真实超时和恢复。仅调整试点工具，报告格式和交付包保持不变。断网 Linux ARM64 容器通过 184 项回归，Mac 通过 183 项并跳过 1 项 Linux 专用测试。

### 同一提交的其他平台

四份重建记录对应同一棵 Git 树和相同的 325 个构建输入。各目录的 native.log 为测试输出摘录，已去除本地路径行并统一换行。

| 目标 | ZIP 摘要前缀 | 本次实测 |
|---|---|---|
| [Linux ARM64](evidence/ga-dev/ga-check/clean-1213/linux-arm64/) | 764489ddb09a | 4 KiB 页 ARM64 容器通过 42 项文件向量、SQLite 工程短测、诊断和运维策略。生成的 Linux 控制器 C 文件与 x64 一致 |
| [Windows x64](evidence/ga-dev/ga-check/clean-1213/windows-x64/) | e4c7531bcb81 | 在 4090 上通过包校验、检查、准入、退出码 42、0、124、诊断和运维策略。[三轮并发复测](evidence/ga-dev/ga-check/clean-1213/windows-x64/matrix.json)直接启动 78/315 逾期，嵌套启动 0/315 逾期，维持 HOLD |
| [macOS ARM64](evidence/ga-dev/ga-check/clean-1213/macos-arm64/) | abc9dcfe6fb0 | 本机核对 80 个缓存库，安装、恢复、运维及只读检查通过。执行返回 125，不支持来宾执行 |

## 独立检出演练

2026-12-12，使用独立临时仓库固定 972 个项目文件，演练提交为 `acc37bce82d4ec6fdd240f09df7faa39d4e8506b`，Git 树为 `aa9c10aec556337d73abb48ed064bb27a2d6fcd4`。原仓库仍位于 df66ba6。演练提交没有发布标签或正式签署。四份[重建记录](evidence/ga-dev/ga-check/rehearsal/)均为干净检出，325 个构建输入与开发包一致。新 ZIP 独立计量，不沿用开发包的长测记录。

| 目标 | ZIP 摘要前缀 | 本次实测 |
|---|---|---|
| [Linux x64 裸机](evidence/ga-dev/ga-check/rehearsal/linux-x64/runtime/runtime.json) | f12f0a703af7 | 独立重建逐字节相同，42 条文件向量、13 项运行与恢复检查通过，含 15 个应用及与 1bcf175 的升级回滚 |
| [Linux ARM64 容器](evidence/ga-dev/ga-check/rehearsal/linux-arm64/package-vectors.json) | f2477a77b3cc | 42 条向量、工程试点正反向检查通过 |
| [Windows x64](evidence/ga-dev/ga-check/rehearsal/windows-x64/rebuild.json) | c7520b0944e9 | 交叉构建，实机通过包冒烟、诊断和运维策略测试。高并发退出问题待解决 |
| [macOS ARM64](evidence/ga-dev/ga-check/rehearsal/macos-arm64/rebuild.json) | 7437f6d23920 | 检查成功，执行返回 125，诊断确认只支持检查 |

2026-12-13 在 toyou 以非特权账户使用同一 Linux x64 演练包和 1bcf175 基线重跑[13 项运行与恢复检查](evidence/ga-dev/ga-check/rehearsal/linux-x64/operator-run/runtime.json)，全部通过。测试驱动增加了结构化记录，未更换候选包。历史运行记录仍单独保留。

- [O32](evidence/ga-dev/ga-check/rehearsal/linux-x64/operator-run/O32.log) 复核了运行时版本、Linux x64 宿主、4 KiB 页、x64 与 ARM64 两种 ELF 头的检查结果，以及缺失文件和非 ELF 输入。此处 ARM64 仅检查文件。
- [O33](evidence/ga-dev/ga-check/rehearsal/linux-x64/operator-run/O33.log) 逐项记录 30 个无效策略、3 个报告目录错误和 9 份诊断包内的报告。普通写入和独占写入成功，目录忙与超时两例的控制器返回码为 126 和 124，均分类为 unknown。变更记录包含 10 个字段名及新旧策略摘要。运行时校验 ZIP 成员，离线重算成员摘要，不归档真实业务数据。
- [离线复核测试](../tests/test_ga_evidence.py)覆盖缺失或重复的记录、额外日志、成员摘要不符及重算摘要后仍与预期冲突的报告。试点负责人和运行时维护者仍需核对正式候选包上的实测及签署。

[草案判定](evidence/ga-dev/ga-check/rehearsal/draft/draft-decision.json)通过包身份校验，十项清单均为待确认，结果为 HOLD。使用演练包在独立测试目录复测增强后的[短测复算](evidence/ga-dev/ga-check/rehearsal/linux-x64/smoke/smoke.json)，只更新测试驱动和复算器。每种模式覆盖两轮生命周期、四档并发、30 秒常驻及耐久预检。归档包含原始记录，可用下文的离线测试复核。

2026-12-13，演练包的[形式化验证归档](evidence/ga-dev/ga-check/rehearsal/verified/)已在 Linux 裸机和本地分别用 ga_proofs.py 复核。重新运行 CBMC 得到 46 份 x64 发布日志、38 份 ARM64 日志、64 份补充模型日志和 4 份文件向量日志。跨架构的 924 条结果逐条一致，交付模型另有 75 条结果，均含覆盖与预期反例。Z3 的五项算术性质及三个反例符合预期。复核器同时校验三个包的 ZIP、重建清单和生成代码关联。验证限于下文列出的模型和界限，未覆盖 Windows 高并发退出时延。更新后的复核器和测试驱动位于原工作树，演练提交保持不变。

### 构建输入来源复核

2026-12-13，使用 [Git 对象复核工具](../scripts/ga_source.py)独立读取演练提交的目录树和文件内容。四份重建记录中的 325 个文件路径及 SHA-256 与 Git 对象逐项相同。本地复核四个平台，Linux 裸机使用另一份检出复核 Linux x64、Linux ARM64 和 Windows x64，所得[来源记录](evidence/ga-dev/ga-check/rehearsal/git-source.json)逐字节一致。自动化测试覆盖错误提交、缺项、多项和替换文件后同步重算清单摘要的情况。该记录只证明构建输入与演练提交一致，不能证明提交获准发布，也不替代可重复构建和交付签名。

### 运维工具源码与版权材料

2026-12-13，使用演练包在 Ubuntu x64 裸机采集三次，在 Ubuntu ARM64 容器采集一次。[x64 源码及版权记录](evidence/ga-dev/ga-check/rehearsal/linux-x64/operator-sources.json)和 [ARM64 源码及版权记录](evidence/ga-dev/ga-check/rehearsal/linux-arm64/operator-sources.json)均通过离线复算。三次 x64 采集的四份报告逐字节相同，前三份也与该包原始归档一致。

系统 Python 3.12.3 共观察到 98 个模块，含 30 个内建模块、16 个冻结模块、4 个原生扩展和 48 个源码模块。x64 上有 39 个源码模块属于 libpython3.12-minimal，9 个属于 libpython3.12-stdlib。两种架构各涉及 9 个系统包，按内容去重得到相同的 7 份版权文件。复算检查模块清单、原生依赖、源码清单与包摘要之间的关联，并核对每份版权文本的字节摘要。该结果只覆盖观察到的模块与这些系统包的 copyright 文件。对公共许可证的引用、其他交付组件和许可适用性仍需独立审核。

### 离线切换中断与恢复

2026-12-13，在独立临时目录用 [1bcf175](rc-1bcf175.json) 和上述演练包复测。独立子进程在替换 active 文件前退出 71，旧版本仍可用。再次执行切换，在替换后退出 72，新版本可用。随后修改样例数据和配置，保留改动后的目录，恢复备份并切回旧版。共核对五次活动版本、控制器摘要、配置与持久化数据，包含拒绝不完整下载后的旧版复测。

| 环境 | 恢复到旧版用时 | 探测范围 |
|---|---:|---|
| [Linux x64 裸机](evidence/ga-dev/ga-check/rehearsal/linux-x64/rollback-run/O39.log) | 11.70 ms | 检查与样例读写，另通过[全套运行检查](evidence/ga-dev/ga-check/rehearsal/linux-x64/rollback-run/runtime.json) |
| [Linux ARM64 容器](evidence/ga-dev/ga-check/rehearsal/linux-arm64/O39.log) | 7.17 ms | 检查与样例读写 |
| [Windows x64](evidence/ga-dev/ga-check/rehearsal/windows-x64/O39.log) | 5078.00 ms | 检查与样例读写 |
| [macOS ARM64](evidence/ga-dev/ga-check/rehearsal/macos-arm64/O39.log) | 7.08 ms | 仅检查，未执行来宾 |

每个平台只有一次观测。计时从移出已修改的工作区开始，至恢复工作区与配置、切回旧版并完成探测为止。使用同机小型样例，未计入人员响应和外部备份传输。进程退出演练不覆盖整机掉电或生产服务流量切换。演练中的 active 文件只供测试使用。真实交付签名、正式包运维演练和生产恢复目标仍待确认。

### 采样耗时与独立计时复验

2026-12-13，使用上述 f12f0a703af7 包和同一 concurrent.elf 在 Linux x64 裸机另开目录复验。两种工作区各跑 1、8、32、64 并发。先在同一批存活任务上逐棵比对子进程集合，再交替先后顺序运行六轮，共 104 批、2730 个任务。全部通过退出、工作区、输入输出和后代回收检查。对照使用原 psutil 递归查询，新方法仅枚举各控制器及其后代各线程的子进程，校验父进程关系。系统无该接口或读取失败时回退 psutil，本次并发测试无回退。

[原始记录](evidence/ga-dev/ga-check/rehearsal/linux-x64/sampling.jsonl)和[各阶段中位数](evidence/ga-dev/ga-check/rehearsal/linux-x64/sampling.json)均已归档。下表为 64 并发，单位毫秒。各列独立取中位数，创建进程计入启动阶段。

| 工作区与采样方式 | 启动 | 其中创建进程 | 等待就绪文件 | 进程树与 RSS 采样 | 整批 |
|---|---:|---:|---:|---:|---:|
| 普通，原方式 | 22.55 | 17.34 | 2.35 | 1197.62 | 1282.72 |
| 普通，本地枚举 | 23.79 | 19.03 | 0.95 | 14.81 | 86.62 |
| 独占，原方式 | 22.47 | 16.96 | 2.36 | 1201.55 | 1286.61 |
| 独占，本地枚举 | 23.34 | 18.33 | 0.98 | 15.23 | 86.80 |

启动阶段的主要观测开销来自驱动采样。控制器和来宾程序均未修改。结果仅说明此项测试缩短了持有就绪屏障的时间，不能推导业务吞吐提升。运行中的开发包长测保持原采样方式。

使用同一份工程 SQLite 样本、独立预期摘要和演练包，先跑[独立退出计时](evidence/ga-dev/ga-check/rehearsal/linux-x64/pilot/independent/)，再跑[原同步计时](evidence/ga-dev/ga-check/rehearsal/linux-x64/pilot/inline/)。每种方法各完成 303 个正常任务和三次中断恢复，输出及工作区逐次通过复核。下表为各模式 101 次正常任务的毫秒数。

| 模式 | 同步 P50 | 同步 P99 | 独立 P50 | 独立 P99 |
|---|---:|---:|---:|---:|
| 原生 | 43.04 | 55.50 | 38.53 | 40.27 |
| 普通 | 116.46 | 132.18 | 113.61 | 121.41 |
| 独占 | 116.74 | 130.51 | 113.63 | 120.14 |

新方式全部使用 pidfd，普通和独占分别发生 9 次和 5 次采样回退，原生无回退。动态进程树可能在采样期间变化，RSS 峰值仍为抽样值。两轮按顺序进行，有其他测试同时运行，不能把差值完全归因于计时方式。

2026-12-13 在同一裸机、同一演练包上重跑[版本 5 的取消与恢复验证](evidence/ga-dev/ga-check/rehearsal/linux-x64/pilot/continuity/)，预期摘要与前两轮逐字节相同。每种模式 101 次正常任务及一次中断恢复均通过。三组恢复前工作区与各自中断结束时的摘要一致，恢复后的结果与独立参考相符。下表的取消阶段耗时从启动前计至进程退出，截止时间设为 3000 毫秒。每组恢复只有一次观测。

| 模式 | 取消阶段耗时（毫秒） | 退出码 | 恢复耗时（毫秒，向上取整） |
|---|---:|---:|---:|
| 原生 | 3004.65 | -9 | 41 |
| 普通 | 3012.76 | 124 | 116 |
| 独占 | 3011.63 | 124 | 119 |

[取消判定测试](../tests/test_ga_check.py)枚举模式、退出码、诊断、终止请求及耗时边界共 480 种组合。[原始证据复算](../tests/test_ga_evidence.py)另覆盖恢复改从初始数据集启动、标记摘要为空、原生过早取消、来宾仅返回 124 等反例。[实机对照](evidence/ga-dev/ga-check/rehearsal/linux-x64/pilot/continuity/controls.txt)中，来宾主动创建标记并返回 124 或 125，普通和独占两种模式均拒绝将其认定为成功取消。工程样例不构成客户试点或业务性能承诺。

## 构建身份与端到端测试

五份[构建记录](evidence/ga-dev/ga-check/)来自 df66ba6 的未提交工作树，共 325 个构建输入，清单 SHA-256 为 `d36700368c443ef926eb0337cf6811a2b7e8d400d38a91df69b8ebb9cc9080ef`。下表展示 ZIP 摘要前缀。每个目录内的 dependencies.json 包含完整摘要。

| 平台 | ZIP | 结论与范围 |
|---|---|---|
| [Linux x64 裸机](evidence/ga-dev/ga-check/linux-x64/runtime/) | 6d2eaffdf237 | 内核 6.8.0-147-generic，4 KiB 页，非特权账户。解包执行 13 项检查，含 5278 项 ELF 检查、99 项挂载测试、15 个应用、诊断与运维策略、交付演练及回滚 |
| [Linux x64 模拟环境](evidence/ga-dev/ga-check/emulated/) | 2c00aae34bc6 | QEMU 来宾通过 42 条文件向量、99 项挂载测试、诊断和运维策略 |
| [Linux ARM64 容器](evidence/ga-dev/ga-check/linux-arm64/) | 0e635f5649cb | 42 条文件向量通过，完成交付和升级回滚演练。两轮独占模式 64 并发比值约 0.88 和 1.09，需在同架构裸机上复测 |
| [Windows x64](evidence/ga-dev/ga-check/windows-x64/) | ba2f993c315d | Windows 11 22631 的诊断和运维策略通过，直接启动退出超时仍可复现 |
| [macOS ARM64](evidence/ga-dev/ga-check/macos-arm64/) | 752296a7effa | 仅验收 ELF 检查、诊断与运维策略，不承诺运行 Linux 任务 |

两种 x64 环境均在各自环境内重建一致。Ubuntu GCC 13.3.0 的打包版本分别为 6ubuntu2~24.04.1 和 6ubuntu2~24.04.2。生成的 C 相同，控制器和引导程序各相差 21 字节，样例相差 1 字节。固定 GCC 版本后，裸机用系统版本重现了[原裸机 ZIP](evidence/ga-dev/ga-check/linux-x64/reproduction.json)，再用临时解包的 .2 版本重现了[容器 ZIP](evidence/ga-dev/ga-check/emulated/reproduction.json)。两次均从源码重新生成可执行文件、样例、SBOM 和清单，完整 ZIP 和重建报告分别与对应原件逐字节一致。没有更改系统编译器。该结论限于这两套实测环境，仍依赖宿主链接器、头文件及库。两次独立验证均完成 [x64](evidence/ga-dev/ga-check/emulated/release-proofs.json) 与 [ARM64 模型](evidence/ga-dev/ga-check/emulated/linux-arm64/report.json)复算。归一化测试目录的绝对路径后，两份 x64 记录中的 999 条求解器输出逐条一致，包括预期反例。

裸机上从同一份 ZIP 重复收集[控制器依赖](evidence/ga-dev/ga-check/linux-x64/linux-host.json)、[运维工具模块](evidence/ga-dev/ga-check/linux-x64/operator-ubuntu.json)和[解释器与原生扩展依赖](evidence/ga-dev/ga-check/linux-x64/operator-elf.json)，两轮输出逐字节相同。5 个命令场景共观察到 98 个 Python 模块，解释器和 4 个扩展关联 8 个动态库、9 个系统包。控制器、引导程序和 Python 侧的 glibc 文件、包版本及版权文件摘要一致。此记录只覆盖采集时加载的模块，许可结论待审核。

裸机[运行记录](evidence/ga-dev/ga-check/linux-x64/runtime/runtime.json)使用[归档候选 1bcf175](rc-1bcf175.json)做跨版本对照，含 16 组 SQLite、4 组独占写和 8 组 Git 恢复。此前同提交开发包的回归仅用于定位变化。演练签名不具有发布效力。

Windows 初次直接启动时，32 个任务均已写回，15 个控制器超过 15 秒期限，最慢约 22.10 秒。嵌套启动三轮共 315 个任务通过。保留[直接启动](evidence/ga-dev/ga-check/windows-x64/direct3.jsonl)和[嵌套启动](evidence/ga-dev/ga-check/windows-x64/nested3.jsonl)两组原始数据，维持原期限。后续按[退出问题记录](windows-exit.zh-CN.md)验证修复。

[完整三轮复测](windows-exit.zh-CN.md#完整并发矩阵)覆盖 630 个实例。直接启动的 32 并发和 64 并发各有 48 和 45 个控制器逾期，最慢退出 23.026 秒。所有任务写回和输出转发均在期限内完成。嵌套启动对照组全部通过，[联合结论](evidence/ga-dev/ga-check/windows-x64/matrix.json)为 FAIL。

## 业务成本与长测

[SQLite 工程样例](evidence/ga-dev/ga-check/linux-x64/pilot.json)每种模式执行 101 次正常任务和一次中断恢复，核对 128 行账目与工作区结果。[独立参考程序](../tests/pilot_ledger_reference.py)使用递归查询生成账目，通过等差数列公式计算正常合计 8256 和恢复后合计 8257。程序在执行试点前生成[预期摘要](evidence/ga-dev/ga-check/linux-x64/expectations.json)。三组任务的输出与工作区逐次匹配，分别改错正常和恢复阶段的预期时，裸机演练均被拒绝。在 Linux x64 裸机和 ARM64 容器另行运行了[试点命令行短测](../tests/ga_pilot_smoke.py)，均通过正常与两种错误预期用例。下表根据 x64 裸机的[测量记录](evidence/ga-dev/ga-check/linux-x64/measurements.json)复算。RSS 为采样进程树之和，恢复耗时只有单次观测。主机同期有其他任务。

| 模式 | P99 毫秒 | 串行任务每秒 | 峰值 RSS 字节 | 恢复毫秒 |
|---|---:|---:|---:|---:|
| 原生 | 55.930 | 22.779 | 14319616 | 52 |
| 普通写 | 133.437 | 8.458 | 34926592 | 121 |
| 独占写 | 133.735 | 8.440 | 34926592 | 117 |

[短任务并发测试](evidence/ga-dev/ga-check/linux-x64/metrics.json)单独统计。工程样例无法确定真实业务可接受的成本。O36 和 O37 仍缺获准试点、脱敏数据、样本量与业务阈值。

两种写模式的裸机长测于北京时间 12 月 12 日 22 时 31 分启动。每种模式均需完成 72 小时驻留、10000 次生命周期和 7 天连续运行。当前[归档](evidence/ga-dev/ga-check/stability/)保存至 12 月 13 日 09 时 26 分，普通与独占分别连续驻留 39272.41 和 39274.92 秒（约 10.9 小时，1,739,400 / 1,739,600 次循环），均已完成全部 10,000 轮（各 50,000 条用例）和 655 批耐久，已复核[6209 轮检查点](evidence/ga-dev/ga-check/stability/pair-6209.json)及全部更早 14 份检查点的原始日志前缀，检查结果为 PREFIX_ONLY。最早于 12 月 19 日 22 时 32 分后检查最终日志，需逐项重放才能判断结果。开发包长测不能转用于正式包。

12 月 13 日在 toyou 上复现重复传入同一检查点仍能通过进度查询的情况。更新后的 ga_progress.py 在归档前按 O34 规则拒绝了重复项，没有生成不完整目录。随后成功归档 6209 轮并用该检查点继续查询，六个进程保持运行。新增测试穷举六条日志长度变化的 729 种组合，其中 63 种允许保存。此项只验证检查点的顺序规则，日志内容由重放工具另行核对。[更新后的 Linux 回归](evidence/ga-dev/ga-check/clean-1213/progress-tests.log)共 173 项全部通过，Mac 上通过 172 项、跳过 1 项 Linux 专用测试。测试工具在演练提交之后更新。

12 月 13 日北京时间 02:23 最后一次成功在线复核时，普通与独占模式各完成 6688 轮、233 批，六个任务均活跃。02:24 至 08:59 从 4090 经原入口连接 toyou 超时。09:24 原入口恢复连接，确认宿主机未重启（已连续运行 54 天），原驱动进程 `2264745` 及四项剩余常驻与耐久进程（`2267551`、`2267553`、`2267556`、`2267557`）持续运行 10 小时 53 分未中断，两组 10,000 轮生命周期任务均已正常结束。09:26 在线归档 `checks/recovered-10000` 并通过 `ga_archive.py` 串联 `--prior-replay offline-6209.json` 复算全部 16 份检查点，Mac 与断网 Linux ARM64 容器输出[离线报告](evidence/ga-dev/ga-check/stability/offline-10000.json)逐字节一致：两组均完成 10,000 轮（各 50,000 用例）与 655 批耐久，10.9 小时末窗口控制器和工作进程 RSS 中位数变化均为 `0.0` 字节（句柄数仍为 `4` 和 `0`）。状态仍为 `PREFIX_ONLY`，未重启测试。

使用 [ga_archive.py](../scripts/ga_archive.py) 在 Mac 和断网 Linux ARM64 容器中复算原 x64 开发包。两端的[离线报告](evidence/ga-dev/ga-check/stability/offline-6209.json)逐字节相同。共核对启动记录、13 份中间记录和最近一次归档。两种模式各有 31048 条生命周期记录，其中完整轮次各 6209 轮，另有 3 条属于下一轮。每种模式都完成 216 批耐久，控制器和工作进程首末窗口 RSS 中位数变化均为 0。将 ZIP 换为同提交、不同内容的另一份开发包，省略开发包标记，或重复提交同一检查点，均被拒绝。断网 Linux 容器通过 178 项回归，Mac 通过 177 项并跳过一项 Linux 专用测试。状态仍为 PREFIX_ONLY。

用留存的 6022 轮原始归档重建[上次离线报告](evidence/ga-dev/ga-check/stability/offline-6022.json)，通过 --prior-replay 复核 6209 轮归档。Mac 和断网 Linux ARM64 容器输出均与原报告逐字节相同。命令行省略中间一项时拒绝生成报告。在首份摘要固定、其余 13 份保持原顺序的 8192 种子集中，仅完整保留全部记录通过历史核对。该穷举只覆盖本次序列的遗漏情形。新增测试后容器通过 180 项，Mac 通过 179 项并跳过 1 项 Linux 专用测试。两份报告均为事后重放，未证明断联期间的连续性。

[O34 签署材料](ga-execution.zh-CN.md#形成审核材料)新增 checkpoint_sha256。使用 6022 轮留存报告核对首份和 13 份中间记录，逐一移除任意中间记录均被拒绝。[临时签名端到端测试](../tests/test_ga_check.py)模拟普通模式先推进、独占模式随后追平，两次归档分别压缩日志并离线重放。完整记录达到 READY_FOR_APPROVAL，漏掉第一次归档后相邻记录仍能推进，但清单生成失败。用临时密钥重新签署缩短后的清单且保留负责人原摘要，只有 O34 返回 HOLD。可用 `python3 tests/test_ga_check.py Decisions.test_signed_checkpoint_omission` 复现。断网 Linux ARM64 容器通过 182 项，Mac 通过 181 项并跳过 1 项 Linux 专用测试。此处仅验证验收流程，没有形成真实签署。

[并发复算](evidence/ga-dev/ga-check/stability/scaling.json)来自上述开发包长测的初始批次。下表吞吐单位为任务/秒，计时从开始创建工作区到整批退出并核对结果。每档仅一批。

| 工作区 | 1 并发 | 8 并发 | 32 并发 | 64 并发 | 64 并发相对单实例吞吐 |
|---|---:|---:|---:|---:|---:|
| 普通 | 16.33 | 37.84 | 44.69 | 44.59 | 2.73 倍 |
| 独占 | 17.87 | 37.55 | 43.98 | 44.29 | 2.48 倍 |

64 并发时，从开始创建工作区至全部就绪分别用时 1.379 和 1.388 秒，约占批次总时长的 96%。该区段包含测试驱动顺序启动、控制器初始化、任务就绪及采样等待。不能据此把时延归于某个运行时函数。32 到 64 并发未见明显吞吐提升，业务容量仍需试点实测。

对比驻留第 10 至 20 分钟与第 110 至 120 分钟的 RSS 中位数，两组的控制器和工作进程均无变化。普通写分别为 3784704 和 1961984 字节，独占写分别为 3780608 和 1957888 字节。从第 10 分钟起，两组控制器与工作进程的句柄数分别稳定为 4 和 0。上述记录仅覆盖前两小时。

2026-12-13 另在同一裸机使用独立演练包进行[常驻规则短测](evidence/ga-dev/ga-check/rehearsal/linux-x64/rss-smoke/smoke.json)。普通与独占模式均完成 30 秒常驻、两轮生命周期、四档并发和耐久预检。两份原始日志可离线复算，结论为 SMOKE_ONLY。运行中的开发包长测保持原进程，后续进度检查按统一规则读取原始样本。

[RSS 形式化检查](../tests/ga_resident_proof.py)基于[共享实现](../tests/resident_rss.py)提取中位数下标与增长判定，使用 Z3 4.8.12 和 4.13.4 分别求解。[4.8.12 报告](evidence/ga-dev/ga-check/rehearsal/verified/resident-proof.json)与演练证据一并保存。给定非空已排序的正整数样本，下标范围、奇数中点、偶数相邻中点及双阈值等价式均无反例。将同时满足改为任一满足，或将任一严格大于改为大于等于，三种变体均有反例。证明范围不含采样过程、排序实现、内存增长原因或 72 小时运行结果。

## 形式化验证与复核

2026-12-13 新增 [O36/O37 试点取消判定证明](formal-verification.zh-CN.md#o36o37-试点取消判定的形式化检查)。在断网 x64 容器运行 CI 固定的 Z3 4.8.12，五项性质否定均为 `unsat`，四个源码改错对照均为 `sat`，本机 Z3 4.13.4 结论一致。同时补齐 `ga_collect.py` 对随附 `rate-proof.json` 与 `cancellation-proof.json` 的收集前校验，以及 `ga_manifest.py` 在生成 `rc.json` 前对 `slo-proof.json` 与 `cancellation-proof.json` 的前置校验，保持对未含该证明的历史清单向后兼容。临时签名测试扩展至 14 种单文件异常及共享求解器（O34/O36/O37）拦截。加入窗口归因与取消证明测试后，断网 Linux ARM64 容器通过 188/188 项回归，Mac 通过 187 项、跳过 1 项 Linux 专用测试（本机 `make check`、诊断与入口矩阵均通过）。上述测试在本地完成，远程 CI 尚未运行。

2026-12-13 新增 [O34 检查点证明](formal-verification.zh-CN.md#o34-联合检查点的推进规则)。在断网 x64 容器运行 CI 固定的 Z3 4.8.12，四项性质的否定均不可满足，三个错误对照均有反例。本机 Z3 4.13.4 结论相同。将新报告加入演练材料的独立副本，ga_proofs.py 从三个候选 ZIP 复核并导出 20 份文件，包绑定与原记录逐字节一致。该报告验证审核工具中的推进规则，未变更候选构建输入。

修正临时签名测试中按验收项复用输出路径的问题。此前同一项的第二个及后续文件可能因输出已存在而读取上一份结果。现在 13 个单文件异常各自使用新路径，核对 CLI 输出、退出码、对应文件名和唯一 HOLD 项。断网 Linux ARM64 容器通过 185 项，Mac 通过 184 项并跳过 1 项 Linux 专用测试。上述测试在本地完成，远程 CI 尚未运行。

[发布模型](evidence/ga-dev/ga-check/linux-x64/release-proofs.json)关联 Linux x64 与 Windows x64 包及 46 份求解器日志。复算校验了 924 条跨架构对照结果及 75 条交付模型结果，计数包含覆盖目标和预期失败对照。[文件向量模型](evidence/ga-dev/ga-check/linux-x64/report.json)覆盖 42 条性质、7 个覆盖目标和 2 个预期失败对照。CBMC 结果受模型、假设和展开界限约束。模型验证不覆盖整个操作系统、真实负载或长时间调度。

[ARM64 复验](evidence/ga-dev/ga-check/extended/linux-arm64/report.json)共 38 份日志，924 条结果与 x64 完全一致。下表为[补充模型](evidence/ga-dev/ga-check/extended/)的正向性质数。十进制解析按架构验证，其他模型分别从三个目标的生成代码提取。

| 模型 | Linux x64 | Linux ARM64 | Windows x64 |
|---|---:|---:|---:|
| 选项分派 | 162 | 162 | 162 |
| 输出计量 | 44 | 44 | 64 |
| 向量累计 | 37 | 37 | 61 |
| 表项解码 | 47 | 47 | 37 |

十进制解析在 x86-64 和 ARM64 各验证 89 条性质。以上五组补充模型共 64 份日志。全部目标的覆盖检查和预期反例均符合预期。Linux 向量和表项模型的生成代码诊断行号比上一版提前五行。离线复算只还原这些行号，要求还原后的完整模型摘要与上一版相同，并逐条比较求解器结果。

[SLO 计算证明](evidence/ga-dev/ga-check/linux-x64/slo-proof.json)使用 Z3 4.8.12。检查器从实际 Python 计算函数抽取整数表达式，在任意正整数输入下验证 P50、P95、P99 的样本秩及下标范围、恢复毫秒向上取整、整数吞吐门槛与精确有理数比较等价。五个性质的否定均不可满足。三个故意改错的版本分别在样本数 99、恢复耗时 1 纳秒和吞吐恰好等于下限时给出反例。该证明假定输入有效且样本已排序，不覆盖计时器、内存采样和业务测量的真实性。

2026-12-13 新增[分数吞吐门槛证明](evidence/ga-dev/ga-check/rate-proof.json)。Z3 分别核对正实数除法与交叉乘积的等价性，以及 Python 整数换算与交叉乘积的等价性。两个否定式均不可满足。省略时间周期的错误实现对 3 秒完成 1 个任务、下限每 3 秒 1 个任务的边界给出反例。此项为演练提交后的审批工具变更。

在仓库根目录执行以下命令可离线复算归档，并用临时签名测试发布判定。第二项测试枚举十个验收项的 59049 种缺失、保留、通过组合。只有全部通过才进入人工审批。

使用同一 Linux x64 演练包重新生成[产品草案](evidence/ga-dev/ga-check/rehearsal/product-draft/)，保留旧草案。产品确认项均为 PENDING。对 O31 穷举相对审核日期前后各两天及当天的 25 组起止日期，对 O40 穷举四处试点编号的 625 种组合（两个客户编号、空值、待定和工程示例）。仅四处一致的两组客户编号满足编号条件。临时签名测试分别构造维护期过期和产品验收编号不一致的记录，清单生成失败，独立重签后复核分别仅 O31 或 O40 为 HOLD。穷举仅覆盖上述有限输入域，实际授权与试点真实性仍需人工复核。

[O35 演练草案](evidence/ga-dev/ga-check/rehearsal/review-draft/O35.json)保留空评审引用和未填写的问题清单。对单项记录的级别、处置、复测与提交有无穷举 90 种组合，单独在临时 Git 仓库核对祖先、当前提交、后续提交、缺失对象和树对象。临时签名演练覆盖脱敏汇总、无法追溯的修复和评审签名与产品签名相同的情形。该测试未对真实候选给出评审结论。

```sh
python3 tests/test_ga_evidence.py
python3 tests/test_ga_check.py
```

仍需完成独立评审、产品支持范围与周期确认、真实交付签署、正式包长测及运维审批。各项证据按[企业验收计划](enterprise-ga.zh-CN.md)分别归档。
