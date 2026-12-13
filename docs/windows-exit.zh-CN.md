# Windows 控制器退出延迟复验

2026-12-12 在 Windows 11 x64 宿主通过 SSH 运行，Hyper-V 已启用。下表来自同一开发版控制器在不同时段的两次运行，单位为秒。写回和退出分别从全部放行标记创建完毕时起算。写回要求读取所有工作区并核对独立随机值。退出包括子进程结束和管道回收。

| 实例数 | 首次写回 | 首次退出 | 复测写回 | 复测退出 |
|---|---:|---:|---:|---:|
| 1 | 0.044 | 2.105 | 0.048 | 0.082 |
| 8 | 0.070 | 8.186 | 0.060 | 0.184 |
| 32 | 0.089 | 超过 15 | 0.073 | 0.631 |
| 64 | 未执行 | 未执行 | 0.117 | 1.285 |

[超时记录](evidence/ga-dev/windows-sustained.jsonl)中 32 个结果均已写回。超时时 16 个控制器仍存活，64 个已观测后代全部退出。脚本按失败处理并等待清理，最终无须强制终止控制器。[复测记录](evidence/ga-dev/windows-recheck.jsonl)不能抵消该失败。两次观测之间主机负载和时间不同。

## 最小对照

在相同主机用 Windows x64 目标的 Zig 0.16.0 编译简单 C 程序、K 0.4.1 生成的简单程序和 Knix。三者各执行三次，轮换顺序。前两者打印一行并返回 42，第三个只查询版本。测试期间另有成对短任务在运行。

| 程序 | 开始至首行的中位数 | 首行至管道回收与进程退出的中位数 |
|---|---:|---:|
| C | 44.8 ms | 2377.0 ms |
| K | 44.5 ms | 3013.8 ms |
| knix version | 46.4 ms | 2983.4 ms |

[原始计时](evidence/ga-dev/windows-exit.jsonl)表明，在没有 ELF 加载和来宾执行的进程中也观察到了相似延迟。上述实验无法区分宿主状态、构建工具链、运行库和进程退出路径的贡献。不能推断这就是全部并发失败的原因。

## 复现

在安装了 Zig 0.16.0 的构建机执行以下命令。

```sh
K=$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)
mkdir -p build/exit
"$K" -o build/exit/minimal.c --standalone --offline tests/benchmark/exit_minimal.k
zig cc -target x86_64-windows-gnu -O2 -s build/exit/minimal.c -lws2_32 -lbcrypt -o build/exit/minimal.exe
zig cc -target x86_64-windows-gnu -O2 -s tests/benchmark/exit_control.c -lws2_32 -lbcrypt -o build/exit/control.exe
```

将控制程序放入 Windows 测试目录，在代码树根目录执行。

```powershell
python tests/benchmark/windows_exit.py build/exit/control.exe build/exit/minimal.exe candidate/knix.exe evidence/exit.jsonl
python tests/concurrency.py concurrent.elf --knix candidate/knix.exe --report evidence/concurrency.jsonl
```

后续复测应控制后台负载，分别记录空闲及持续启动后的进程耗时、放行后的写回和退出耗时，核实进程与工作区回收。验收保持 15 秒退出门槛。任何超时或漏写保留为失败记录。

## 第二次持续负载配对复验

[逐项日志](evidence/ga-dev/windows-launch.events.jsonl)包含两个控制器的摘要。每版短任务 106 次，剔除前 5 次预热，分别统计 101 个有效样本。下表时间包含启动、运行、退出及管道回收。

| 版本 | P50 秒 | P95 秒 | P99 秒 |
|---|---:|---:|---:|
| 1bcf175 | 2.457 | 2.848 | 4.717 |
| 开发版 | 2.450 | 2.801 | 2.932 |

两版 1 和 8 并发完成。旧版 32 并发在放行后约 75 毫秒写回完成，15 秒退出期限届满时仍有 16 个控制器，无存活后代。从启动至全部退出共 25.51 秒，无强制回收。开发版 32 并发及两版 64 并发未在本次配对中执行。上表只描述已完成的短任务，无法推导并发性能改善。

执行 `python3 tests/benchmark/audit_events.py docs/evidence/ga-dev/windows-launch.events.jsonl` 会输出 FAIL 并返回 1，符合此次实测。当前尚未解除 Windows 放行阻断。

## 内核进程时间与管道对照

2026-12-12 在相同 Windows 11 宿主执行[独立计时](../tests/benchmark/windows_timing.py)。每个程序执行三轮，每轮交替使用默认控制台设置与 CREATE_NO_WINDOW，标准输入为空设备，两个线程分别读取输出和错误管道。主线程独立等待进程句柄，随后用 GetProcessTimes 获取进程创建和退出时间之差。每列为[六次观测](evidence/ga-dev/windows-kernel-times.jsonl)的中位数，单位毫秒。首行、管道 EOF 和句柄信号均自调用 Popen 前计时。最后一列按单次差值计算。

| 程序 | 首行 | 标准输出 EOF | 句柄信号 | 内核寿命 | 首行至句柄信号 |
|---|---:|---:|---:|---:|---:|
| C，Zig | 64.49 | 2104.33 | 2104.83 | 2100.72 | 2027.53 |
| C，MSVC | 59.39 | 2089.76 | 2090.34 | 2086.03 | 2026.10 |
| K，Zig | 61.95 | 2083.53 | 2084.07 | 2079.66 | 2020.92 |
| 开发包 knix version | 78.79 | 2089.99 | 2090.98 | 2086.39 | 2014.11 |
| cmd /d /c echo | 85.56 | 90.31 | 91.36 | 87.45 | 5.43 |
| Python -I -S | 74.37 | 79.15 | 80.04 | 75.85 | 5.78 |

最小 C 程序用同一份源文件编译。两种编译器都复现了延迟。进程内核寿命同样超过两秒，单靠 Python 读取管道或调度等待无法解释。控制台模式切换未消除延迟。六个程序的来源、依赖和执行路径有差异，无法据此归因到特定系统服务。实验只覆盖串行启动和退出，32 并发仍需单独复验。

在 x64 Native Tools 命令提示符中运行以下命令。C 和 K 的 Zig 对照文件沿用上节方法。

```bat
cl /nologo /O2 /MT tests\benchmark\exit_control.c /Fe:build\exit\control-msvc.exe
python tests\benchmark\windows_timing.py build\exit\control.exe build\exit\minimal.exe candidate\knix.exe evidence\timing.jsonl --msvc build\exit\control-msvc.exe --rounds 3
```

## Hyper-V 来宾复验

在专用 Windows 10 Pro 19042 来宾中复测，2 个虚拟 CPU、4 GiB 内存，无网络连接，未暴露嵌套虚拟化。核对[来宾配置和程序摘要](evidence/ga-dev/windows-hyperv/host.json)后执行同一组计时。两边 C、K、MSVC 和 Knix 程序摘要一致。来宾中的 cmd 来自不同版本的 Windows。

[来宾计时](evidence/ga-dev/windows-hyperv/timing.jsonl)显示，从首行到句柄信号的中位数分别为 C 1.10、K 0.89、MSVC 0.88、Knix 1.09 毫秒。差异随运行环境改变。操作系统版本、资源、后台工作和启动方式均有差别，不能将变化单独归因于虚拟化开关。

[配对测试](evidence/ga-dev/windows-hyperv/launch.events.jsonl)通过 212 次短任务和 24 批并发，所有批次放行至退出最长 0.663 秒。[性能报告](evidence/ga-dev/windows-hyperv/launch.json)中旧版与开发版的 P99 分别为 78.92 和 91.82 毫秒，64 并发吞吐中位数分别为 19.01 和 16.60 任务每秒。开发版尾延迟上升约 16.3%，吞吐下降约 12.7%，需在相同环境追加测量。单组数据不能证明性能达标。另完成 20 项 ELF 入口边界、[三轮生命周期](evidence/ga-dev/windows-hyperv/lifecycle.jsonl)、[控制器异常终止回收](evidence/ga-dev/windows-hyperv/controller.json)、策略与回滚测试。测试结束后虚拟机已关机。

离线复核命令为 `python3 tests/benchmark/audit_windows.py docs/evidence/ga-dev`。脚本核对原始事件和汇总中的每个有效样本、程序身份、来宾设置、回收与生命周期。历史宿主配对记录返回 FAIL，来宾返回 PASS；合并命令返回 1，保留宿主失败。

## 最小并发对照

在 Windows 11 宿主上编译仅通过标准输入输出同步的 C 程序。所有进程都报告 ready 后，父进程按顺序发送一个字符，子进程输出 released 并退出。与 Python 进程对照，各运行 1、8 和 32 并发。使用相同的整批 15 秒退出期限。

```bat
cl /nologo /O2 /MT tests\benchmark\exit_barrier.c /Fe:build\exit\barrier-msvc.exe
python tests\benchmark\exit_barrier.py build\exit\barrier-msvc.exe evidence\barrier.jsonl
```

[记录](evidence/ga-dev/windows-barrier.jsonl)中 samples 的两列为自开始放行到收到输出及检测到退出的秒数。32 个 C 程序在约 6 毫秒内均已报告放行，3 个进程在约 2 至 3 秒才完成退出。8 并发时有 4 个进程在约 4 至 5 秒退出。各批均未超过 15 秒。说明简单程序在该宿主上也有退出延迟，尚未在最小样例中重现整批超时。

## 宿主再次完整配对

在同一 Windows 11 宿主再次运行，使用随测试套件提供的 Python 和 psutil 7.2.2。[逐项事件](evidence/ga-dev/windows-host-revisit.events.jsonl)覆盖 212 次启动和 24 批并发。[汇总](evidence/ga-dev/windows-host-revisit.json)中的控制器、样例、并发负载摘要与 Hyper-V 来宾记录一致。本轮全部在原期限内完成，从放行至控制器退出最长 1.288 秒。

| 版本 | P50 毫秒 | P95 毫秒 | P99 毫秒 | 64 并发任务/秒 |
|---|---:|---:|---:|---:|
| 1bcf175 | 413.52 | 659.42 | 669.51 | 10.41 |
| 开发版 | 411.48 | 667.74 | 837.61 | 11.16 |

两轮宿主的绝对延迟差异很大，第二轮开发版 P99 比旧版高约 25%。审计脚本同时核对原宿主失败、宿主复测成功与来宾成功，禁止合并样本或用后续成功覆盖原失败。当前仍需解释间歇性延迟，在稳定环境多轮复测并对照正式 SLO。

## 同一批控制器的分阶段观测

2026-12-12 在 Windows 11 宿主及隔离的 Windows 10 Hyper-V 来宾上用同一套程序复测。每个进程拥有独立的 32 字节随机输入和工作区。文件写回时间取读取到正确结果的时刻。控制器输出时间取观察线程读完 32 字节的时刻，随后等待进程句柄。三项时间均从全部 go 标记创建完毕时起算。每批仍共用 15 秒期限，清理期间继续记录迟到的退出。线程调度会影响观测时间。

在 windows_user_mode.k 的 run 中，knix_windows_admission::run 返回且状态检查通过后才调用 relay_output。收到完整结果说明控制器已执行到这个位置。下面列出两版 32 并发的最晚观测值，单位为秒。来宾数据取三批最大值。

| 环境和控制器 | 文件写回 | 收到输出 | 检测到退出 | 15 秒后才退出 |
|---|---:|---:|---:|---:|
| [宿主 1bcf175](evidence/ga-dev/windows-phases/phases-rc.jsonl) | 0.077 | 0.619 | 22.733 | 16/32 |
| [宿主 开发版](evidence/ga-dev/windows-phases/phases-dev.jsonl) | 0.082 | 0.625 | 20.508 | 11/32 |
| [来宾 1bcf175](evidence/ga-dev/windows-phases/guest-rc.jsonl) | 0.233 | 0.293 | 0.349 | 0/96 |
| [来宾 开发版](evidence/ga-dev/windows-phases/guest-dev.jsonl) | 0.336 | 0.431 | 0.444 | 0/96 |

宿主两版在首轮 32 并发超时后停止，均未执行 64 并发。超时检查时已无存活后代，最终都未强制清理。来宾两版各完成 3 轮 1、8、32、64 并发，共 24 批、630 个实例，最长整批耗时从放行到完成回收与数据核对为 0.843 秒。仪器化运行每个进程增加一个读取线程，保留原始无仪器化并发测试独立验收。

### 无来宾的并发对照

[宿主](evidence/ga-dev/windows-phases/burst.jsonl)与[来宾](evidence/ga-dev/windows-phases/guest-burst.jsonl)分别同步启动 1、8、32 个程序。以下为 32 并发时从收到首行到观察到进程句柄信号的最长时间。此处统计每个进程的时间，使用 30 秒保护超时。上述实际工作负载依旧按 15 秒整批验收。

| 程序 | 宿主最长毫秒 | 宿主超过 15 秒 | 来宾最长毫秒 |
|---|---:|---:|---:|
| 最小 C 程序 | 15092.6 | 2/32 | 10.7 |
| knix version | 17083.0 | 5/32 | 50.4 |
| Python | 132.4 | 0/32 | 187.8 |

两台系统的三组程序摘要相同。最小 C 程序只输出一行、刷新并退出。宿主 C 与 knix version 分别观测到最长 15.223 和 17.224 秒的内核进程寿命，进程 CPU 时间均不超过 16 毫秒。另一次[屏障控制实验](evidence/ga-dev/windows-phases/barrier-current.jsonl)中 32 个 MSVC 程序在放行后 3.046 秒内退出。启动顺序和宿主状态会影响观测，尚不能确定具体等待原因。现有结果表明，出现长延迟无须执行 ELF 或写回工作区。下一步在相同 Windows 构建和背景负载下复测，收集测试进程在输出至退出之间的线程状态。保留 Windows 发布阻断。

```powershell
python tests/benchmark/windows_phases.py candidate/knix.exe concurrent.elf phases-dev.jsonl
python tests/benchmark/windows_phases.py suite/knix.exe concurrent.elf phases-rc.jsonl
python tests/benchmark/windows_burst.py build/exit/control.exe candidate/knix.exe burst.jsonl
```

使用 `python3 tests/benchmark/audit_phases.py docs/evidence/ga-dev` 复核归档。当前宿主两轮失败，命令按设计返回 1。来宾通过不能覆盖宿主结果。

## SSH 启动路径对照

同一台 4090 宿主、同一 Windows 11 构建、同一目录、同一 Python 3.12 和 psutil 7.2.2。直接 SSH 的 Python 父进程为 cmd.exe，上一级为 sshd.exe。另一组在同一入口增加非交互 PowerShell，使用相同的绝对程序路径及参数。下表按实际运行顺序记录完整工作负载。所有超时继续计为失败。

| 启动方式 | 版本 | 32 并发最晚进程退出（秒） | 全矩阵 |
|---|---|---:|---|
| [直接 SSH](evidence/ga-dev/windows-phases/phases-dev.jsonl) | 开发版 | 20.508 | 第 1 轮失败 |
| [直接 SSH](evidence/ga-dev/windows-phases/phases-rc.jsonl) | 旧版 | 22.733 | 第 1 轮失败 |
| [PowerShell](evidence/ga-dev/windows-phases/ps-dev.jsonl) | 开发版 | 0.622 | 3 轮通过 |
| [直接 SSH 复验](evidence/ga-dev/windows-phases/cmd-dev-repeat.jsonl) | 开发版 | 22.687 | 第 1 轮失败 |
| [PowerShell 复验](evidence/ga-dev/windows-phases/ps-rc.jsonl) | 旧版 | 0.636 | 3 轮通过 |

两次 PowerShell 全矩阵各 315 个实例，包含 64 并发，最长整批耗时分别为 1.317 和 1.240 秒。个别较早放行的任务在最后一个 go 标记落盘前已经返回结果。审计保留相对时刻的负值，下界为首个任务开始放行的时刻。对旧的成功记录，使用 elapsed 减去 ready_seconds 和 exit_seconds 还原放行窗口。后续观测直接保存 release_seconds。

[直接 SSH 第一组](evidence/ga-dev/windows-phases/phase-threads.jsonl)、[PowerShell 第一组](evidence/ga-dev/windows-phases/phase-recheck.jsonl)、[直接 SSH 第二组](evidence/ga-dev/windows-phases/phase-cmd.jsonl)、[PowerShell 第二组](evidence/ga-dev/windows-phases/phase-ps.jsonl)交替运行同一线程计数脚本，每组各 3 个 C 和 3 个版本查询进程。直接 SSH 的 12 次首行到退出观测为 2.013 至 2.964 秒，在句柄尚未触发时的 61 个样本均只有一条线程。PowerShell 路径的 12 次为 2.93 至 4.41 毫秒，均早于第一次采样。另用 PowerShell 直接启动对照进程时，[200 毫秒采样](evidence/ga-dev/windows-phases/wait.jsonl)和[20 毫秒采样](evidence/ga-dev/windows-phases/wait-20.jsonl)均未取得有效等待原因。

复测时从同一 SSH 入口执行以下两种命令，使用彼此独立的新报告路径。示例中的 LAB 指向测试根目录。

```bat
cd /d "%LAB%" && python\python.exe phases\benchmark\windows_threads.py perf\control.exe candidate\knix.exe direct.jsonl
powershell.exe -NoProfile -NonInteractive -Command "Set-Location $env:LAB; .\python\python.exe phases\benchmark\windows_threads.py perf\control.exe candidate\knix.exe powershell.jsonl"
```

当前结果把差异缩小到启动上下文。父进程、继承的标准句柄和环境仍可能一起变化，不能据此单独认定某个程序为根因。应同时保留两条启动路径的回归测试。不能通过换用快路径或延长期限放行。

### 直接 SSH 的等待状态

在上述直接 SSH 命令中给 windows_threads.py 添加 --observe。测试脚本预先创建一个观察进程，在读到首行后告知它本次测试程序的 PID。观察进程只读取该程序的线程状态。最初使用进程句柄等待的两次尝试没有取得有效样本，改用周期性刷新后，在[六次对照](evidence/ga-dev/windows-phases/observed.jsonl)中获得 85 个样本。最小 C 程序和版本查询各 3 次，每次只有一条线程，所有采样均为 Wait，原因为 Executive。从首行到观察到退出为 2.018 至 2.295 秒。

Executive 是宽泛的等待分类，不能识别具体等待对象或组件。线程采样只覆盖串行的短程序，不能据此推断每个 32 并发任务都有相同原因。后续应分离父进程、标准句柄重定向和环境差异，保留对照及原始超时。

## 固定环境与启动层次

使用 [windows_context.py](../tests/benchmark/windows_context.py) 在同一台宿主执行 8 组共 64 次短程序。每组按 C、版本查询交叉顺序执行继承环境、固定环境、固定环境且将子进程标准错误重定向到文件、再次继承环境。子程序标准输入均为空设备，标准输出为管道。归档仅保留工作目录和固定环境的摘要。每组的控制器、C 程序、Python、工作目录和固定环境摘要相同。

| 启动条件 | 首行至退出中位数（毫秒） |
|---|---:|
| [SSH 默认命令行](evidence/ga-dev/windows-phases/context-direct.jsonl) | 2020.01 |
| [SSH 加 PowerShell 编码命令](evidence/ga-dev/windows-phases/context-ps.jsonl) | 3.27 |
| [SSH 默认命令行，将 Python 的输入接空设备、输出和错误写文件](evidence/ga-dev/windows-phases/context-files.jsonl) | 2025.35 |
| [SSH 加一层 cmd](evidence/ga-dev/windows-phases/context-nested.jsonl) | 3.10 |
| [SSH 加 PowerShell 普通命令](evidence/ga-dev/windows-phases/context-plain.jsonl) | 3.13 |

在同一个 SSH 命令内依次执行[直接启动](evidence/ga-dev/windows-phases/context-first.jsonl)、[嵌套 cmd](evidence/ga-dev/windows-phases/context-inner.jsonl)和[再次直接启动](evidence/ga-dev/windows-phases/context-last.jsonl)，中位数为 2023.81、3.49、2025.93 毫秒。三组 Python 的直接父进程名称均为 cmd.exe，三个标准句柄均为管道。可在备好测试文件的远程目录内，将下面三句用 `&&` 串成同一条 SSH 命令复测。

```bat
python\python.exe phases\benchmark\windows_context.py perf\control.exe candidate\knix.exe context-first.jsonl
cmd.exe /d /c "python\python.exe phases\benchmark\windows_context.py perf\control.exe candidate\knix.exe context-inner.jsonl"
python\python.exe phases\benchmark\windows_context.py perf\control.exe candidate\knix.exe context-last.jsonl
```

[嵌套 cmd 的实际开发版负载](evidence/ga-dev/windows-phases/nested-dev.jsonl)完成 3 轮 12 批、315 个实例。64 并发整批最慢 1.238 秒。已有证据说明，单独固定测试程序环境或更换标准流未消除慢路径。加入额外的命令解释器后出现快路径，尚未隔离具体等待对象。原始 SSH 路径的超时仍保留为失败，不能用额外启动层代替修复。复核命令仍为 `python3 tests/benchmark/audit_phases.py docs/evidence/ga-dev`。

## 同一 SSH 会话内的同步启动

2026-12-12 使用 [windows_depth.py](../tests/benchmark/windows_depth.py) 在 4090 宿主上让外层 Python 和它启动的常驻 Python 子进程按同一计时器约定启动时间。两边各运行 3 次最小 C 程序和 3 次开发版版本查询，使用同样的环境、目录、Python 和测试二进制，测试进程均将标准输入接到空设备，输出和错误分别走管道。下表单位为毫秒，启动偏差按调用测试函数前的时间计算，其余列为首行至进程退出的中位数。

| SSH 内启动方式 | 最大启动偏差 | 外层 C | 内层 C | 外层 Knix | 内层 Knix |
|---|---:|---:|---:|---:|---:|
| [直接运行 Python](evidence/ga-dev/windows-phases/depth.jsonl) | 0.073 | 2017.56 | 6.05 | 2023.11 | 4.36 |
| [先启动一层 cmd](evidence/ga-dev/windows-phases/depth-nested.jsonl) | 0.038 | 6.83 | 5.91 | 4.67 | 4.16 |

直接启动时，快慢路径同时存在。宿主在两个测试时段的整体负载差异不足以解释这一现象。额外的 Python 和 cmd 均可观察到快路径。父进程身份、祖先进程链和父进程自身的标准句柄仍有差别。每组仅有 3 对同类样本，无法据此识别具体等待对象。

[Python 子进程内的真实负载](evidence/ga-dev/windows-phases/depth-work.jsonl)按 1、8、32、64 并发执行三轮，共 315 个实例通过，64 并发从放行到退出最长 1.278 秒。直接 SSH 路径的历史失败仍阻止 Windows 放行。复核脚本对这组实验要求配对启动偏差不超过 10 毫秒，该限制仅用于检查对照实验的同步程度。复验可在测试目录执行下列命令，前两句用 `&&` 串入同一 SSH 命令。

```bat
python\python.exe phases\benchmark\windows_depth.py perf\control.exe candidate\knix.exe depth.jsonl
cmd.exe /d /c "python\python.exe phases\benchmark\windows_depth.py perf\control.exe candidate\knix.exe depth-nested.jsonl"
python\python.exe -c "import subprocess,sys;sys.exit(subprocess.call(sys.argv[1:]))" python\python.exe phases\benchmark\windows_phases.py candidate\knix.exe concurrent.elf depth-work.jsonl
```

## 等待链与延迟放行

2026-12-12 在 4090 宿主直接 SSH 路径上，使用 [Windows 等待链采样脚本](../tests/benchmark/windows_chain.py)查询本次测试创建的进程。已知对照让 Python 主线程通过 WaitForSingleObject 等待另一个线程，3 次采样都得到阻塞线程、线程等待对象、阻塞线程三个节点。最小 C 程序和 Knix 版本查询各执行 3 次，首行后约 0.1、0.6 和 1.2 秒发起查询。[18 个样本](evidence/ga-dev/windows-phases/chain.jsonl)都只返回类型 8、状态 3 的阻塞线程节点。此处使用 GetThreadWaitChain 的默认标志，未取得后续对象，无法推断具体内核等待原因。归档仅保留节点类型、状态和计时。

另用 [windows_phases.py](../tests/benchmark/windows_phases.py) 让真实来宾读完随机输入并写出 ready 标记后，分别增加 0、1、3 秒等待。三轮交错执行，每轮改变顺序。额外等待计入 ready_seconds，写回、控制器输出和退出仍从放行时刻计时，退出期限仍为 15 秒。[9 个实例](evidence/ga-dev/windows-phases/hold.jsonl)的工作区结果、输出和退出码均正确。表中为每组三次的中位数，单位毫秒。

| 计划等待秒数 | 实际额外等待 | 放行至写回 | 放行至退出 | 收齐输出至退出 |
|---|---:|---:|---:|---:|
| 0 | 0.00 | 53.05 | 2112.03 | 2032.48 |
| 1 | 1000.39 | 43.03 | 2092.76 | 2018.67 |
| 3 | 3000.46 | 20.36 | 2066.43 | 2016.64 |

即使来宾就绪后等待 3 秒，输出后仍有约 2 秒延迟。单纯从进程启动开始计时的两秒最短寿命无法解释该现象。此实验只覆盖单实例。等待链采样来自短程序，尚未确定并发实例是否等待同一对象。

```bat
python\python.exe phases\benchmark\windows_chain.py perf\control.exe candidate\knix.exe chain.jsonl
python\python.exe phases\benchmark\windows_phases.py candidate\knix.exe concurrent.elf hold.jsonl --hold-study
```

## 真实并发控制器的等待链

2026-12-12 在同一 Windows 11 x64 宿主直接通过 SSH 运行[逐控制器采样](../tests/benchmark/windows_phases.py)。每个读取线程收齐 32 字节结果后另行调度观察任务，计划在收齐后 0.75 秒和 15.1 秒查询尚未退出的控制器。采样起止时间均相对该实例的结果到达时刻。进程句柄等待与采样并行。进程退出后读取 GetProcessTimes 的进程寿命、内核及用户 CPU 时间。保持每批共用的 15 秒期限。观察任务会增加宿主负载，实际采样时刻可晚于计划。

[直接启动日志](evidence/ga-dev/windows-phases/trace.jsonl)显示 1 和 8 并发通过。32 并发在放行后 0.078 秒内完成写回，0.591 秒内送达全部输出。15 秒时仍有 16 个控制器，64 个已观测后代均已退出。最终全部控制器正常返回 42，未强制回收。该批仍判为失败，未继续 64 并发。

- 10 个控制器在 0.603 秒内退出。其余 22 个在第一次采样时都只有一个线程，等待链仅返回阻塞线程节点。第二次采样得到 13 个同样的阻塞记录，另有 1 个在观察期间退出，未取得节点。第二次采样晚于全批截止时间，不能由此还原截止瞬间的全部线程状态。
- 32 个控制器中最长进程寿命 30.644 秒，单个控制器累计 CPU 时间最高 62.5 毫秒。寿命包含启动至放行的时间。采样无法识别具体等待对象，CPU 时间未计入后代和其他进程。

为描述退出节奏，取放行后超过 1 秒才退出的控制器，按退出时间排序，计算第 i+2 个与第 i 个退出时刻之差的中位数。1 秒仅用于分组。各组都保留了 15 秒内退出的慢实例。

| 32 并发记录 | 超过 1 秒的数量 | 首个至末个退出时刻（秒） | 间隔中位数（秒） |
|---|---:|---:|---:|
| [旧版](evidence/ga-dev/windows-phases/phases-rc.jsonl) | 22 | 12.284 至 22.733 | 1.009 |
| [开发版](evidence/ga-dev/windows-phases/phases-dev.jsonl) | 19 | 11.411 至 20.508 | 1.011 |
| [开发版复测](evidence/ga-dev/windows-phases/cmd-dev-repeat.jsonl) | 22 | 12.215 至 22.687 | 1.008 |
| [开发版启用采样](evidence/ga-dev/windows-phases/trace.jsonl) | 22 | 12.219 至 22.646 | 1.010 |

相似节奏也出现在未启用等待链采样的批次。仅凭节奏不能确定有几个服务线程或哪个组件发生排队。复核命令为 `python3 tests/benchmark/audit_phases.py docs/evidence/ga-dev`，保留超时记录时预期返回 1。

```bat
python\python.exe phases\benchmark\windows_phases.py candidate\knix.exe concurrent.elf trace.jsonl --trace-exit
```

在相同 SSH 入口加一层 cmd，使用相同脚本、采样参数和二进制复测。[12 批 315 个实例](evidence/ga-dev/windows-phases/trace-nested.jsonl)均通过，64 并发从放行到全批退出最长 1.251 秒。各批收齐输出至退出的中位数均小于 16 毫秒，所有实例均在首次取得等待链之前退出。此结果仅用于交叉核对启动路径差异。

```bat
cmd.exe /d /c "python\python.exe phases\benchmark\windows_phases.py candidate\knix.exe concurrent.elf trace-nested.jsonl --trace-exit"
```

## 放行前已有线程的结束时刻

2026-12-12 在 4090 宿主用相同的开发包和并发工作负载执行两次直接 SSH 测试及两次嵌套 cmd 对照。每组均按 1、8、32、64 并发运行三轮，遇到超时停止后续批次。直接 SSH 两次都在第一轮 32 并发时失败。两次嵌套 cmd 各通过 315 个实例。没有修改运行时、退出期限或系统配置。

[测试程序](../tests/benchmark/windows_last_thread.py)在来宾就绪后、放行前只为本批控制器取得线程查询与等待句柄，验证线程所属进程并按创建时间排序。第一组仅保留最早创建的线程，第二组保留全部已枚举线程。当前脚本执行第二组协议。读到完整的 32 字节输出后，先等最早线程，再等进程。两次等待按顺序进行，测得的间隔包括观察者调度。另用 GetThreadTimes 与 GetProcessTimes 读取内核记录的退出时刻，两者之差独立于采样顺序。

| 直接 SSH，32 并发 | 写回完成（秒） | 收齐输出（秒） | 最晚进程退出（秒） | 截止时仍存活的控制器 |
|---|---:|---:|---:|---:|
| [保留最早线程](evidence/ga-dev/windows-phases/thread-direct.jsonl) | 0.075 | 0.585 | 22.676 | 16 |
| [保留全部已枚举线程](evidence/ga-dev/windows-phases/thread-all-direct.jsonl) | 0.071 | 0.623 | 22.782 | 16 |

两次直接启动的 32 个实例中各有 22 个在收齐输出后超过一秒才观察到最早线程结束。每个实例的最早线程与进程退出码均为 42，内核记录的两者退出时刻相同。两批超时时均无存活后代，随后全部退出，无强制回收。[首次嵌套对照](evidence/ga-dev/windows-phases/thread-nested.jsonl)最长的输出至线程结束观测间隔为 34.35 毫秒以内。

第二组直接启动的 16 个逾期实例中，最早创建的线程以外，放行前已枚举的其他线程最晚结束时刻比进程退出早 14.846 至 22.157 秒。[第二组嵌套对照](evidence/ga-dev/windows-phases/thread-all-nested.jsonl)三批 32 并发共 96 个实例，相同间隔最长 3.72 毫秒。可排除这些已观察到的其他线程持续运行至超时的解释。放行后创建的线程未纳入快照，现有数据不能确定最早线程的具体等待对象。下一步需在相同负载下将退出前的程序阶段与宿主等待事件对齐。

在远程测试目录中执行以下命令，首次失败后仍应单独运行第二条对照。复核归档使用 `python3 tests/benchmark/audit_phases.py docs/evidence/ga-dev`，因直接 SSH 失败而返回 1。

```bat
python\python.exe tests\benchmark\windows_last_thread.py candidate\knix.exe concurrent.elf thread-all-direct.jsonl
cmd.exe /d /c "python\python.exe tests\benchmark\windows_last_thread.py candidate\knix.exe concurrent.elf thread-all-nested.jsonl"
```

## 运行时刷新后的退出标记

2026-12-12 在 4090 宿主复验。开发版控制器的 run 返回后进入 k_runtime_exit 和 k_end。为定位刷新是否占用剩余时间，使用[独立构建脚本](../tests/benchmark/build_exit_probe.py)在生成的 C 文件副本中插入诊断代码。成功用例返回 42 时，在 fflush(NULL) 完成后、调用 _Exit 前取一次 GetSystemTimePreciseAsFileTime，通过标准错误写出 8 字节 FILETIME。原始 C 和两份汇编文件用相同 Zig 0.16.0 参数重编译，所得文件和开发包内的 knix.exe 逐字节一致。[诊断构建记录](evidence/ga-dev/windows-phases/marker-build.json)单列修改前后的摘要。诊断程序未进入交付包，不能沿用原控制器的形式化证明。

[观测程序](../tests/benchmark/windows_last_thread.py)按原条件核对 32 字节结果，再单独收取退出标记。少于 8 字节或还有其他错误输出都会失败。收取时刻使用父进程单调时钟。标记与退出的间隔使用系统时间戳和 GetProcessTimes 的差值计算。日志仅保留相对时长。跨时钟不直接相减。

- [直接启动](evidence/ga-dev/windows-phases/marker-direct.jsonl)的 32 并发在放行后 0.092 秒内完成写回，0.604 秒内收齐结果和所有标记。15 秒时仍有 16 个控制器，后代全部退出。16 个逾期实例从标记至退出用时 14.840 至 22.145 秒。最后一个控制器在放行后 22.748 秒退出。
- [嵌套 cmd 对照](evidence/ga-dev/windows-phases/marker-nested.jsonl)三轮共 315 个实例全部通过。标记至退出最长 25.100 毫秒。

直接启动的这批超时发生在刷新完成之后。标记至进程结束的区间仍包含标记写入、C 运行库退出和操作系统清理。现有数据不能据此将延迟归因于某个宿主组件。后续需要在相同工作负载下取得这一区间的等待事件并与主线程结束时刻比对。原 Windows 放行限制保持有效。

在构建机运行以下命令，使用未经修改的 Windows 构建目录及对应的联合报告。

```sh
python3 tests/benchmark/build_exit_probe.py build/windows-user-mode build/exit-probe build/verified/release-proofs.json
```

把诊断目录的 knix.exe 单独放到远端 probe 目录，分别运行以下命令。分析脚本位于 tests/benchmark/audit_phases.py，复验用例位于 tests/benchmark/test_windows_evidence.py。

```bat
python\python.exe tests\benchmark\windows_last_thread.py probe\knix.exe concurrent.elf --exit-marker marker-direct.jsonl
cmd.exe /d /c "python\python.exe tests\benchmark\windows_last_thread.py probe\knix.exe concurrent.elf --exit-marker marker-nested.jsonl"
```

## 并发退出标记后的线程状态

2026-12-12 在 4090 上沿用前一节的诊断控制器，增加[只读观察进程](../tests/benchmark/windows_marker_state.ps1)。在放行前保留测试进程及其线程句柄。每个控制器的父进程读完 8 字节标记后，另一个观察线程分别等待至少 0.75、5、15.1 秒再请求快照，若最早线程已经结束则停止。请求按顺序处理，实际采样区间以相对于读完标记的单调时钟记录。只接受同一线程句柄在请求前后均未结束的快照。日志不存储进程和线程编号。判断是否超过整批 15 秒的依据仍是放行时间。

[直接 SSH](evidence/ga-dev/windows-phases/states-direct.jsonl) 在 32 并发时写回用时 0.074 秒以内，全部标记在 0.588 秒内到达。15 秒时仍有 16 个控制器，没有存活后代，最晚在 22.679 秒内退出，未强制清理。三次采样分别获得 22、22、14 个有效快照，均只观察到一条线程，状态为 Wait，原因为 Executive。全部 16 个逾期控制器均有采样，其中 14 个有截止后快照，另外两个只在截止前取得快照。该分类不能区分具体的内核等待对象，也不能证明两个快照之间始终在等待。

[嵌套 cmd 对照](evidence/ga-dev/windows-phases/states-nested.jsonl)完成三轮 1、8、32、64 并发，共 315 个实例。标记至退出最长 23.260 毫秒以内，均早于首次采样，未获得存活快照。该结果不抵消直接 SSH 超时。[离线审计](../tests/benchmark/audit_phases.py)检查各快照在读完标记与线程结束之间，整组仍返回失败。后续定位需关联宿主在该区间的具体等待事件。

在同一远端测试目录使用以下命令，分别记录原始返回码，直接启动失败后仍需执行对照。

```bat
python\python.exe tests\benchmark\windows_last_thread.py probe\knix.exe concurrent.elf --exit-marker --sample-states states-direct.jsonl
cmd.exe /d /c "python\python.exe tests\benchmark\windows_last_thread.py probe\knix.exe concurrent.elf --exit-marker --sample-states states-nested.jsonl"
```

## 同一进程的退出入口与分离回调

2026-12-12 在 4090 宿主上，从修复版联合报告核对过的 Windows 生成代码构建[双时间戳诊断版](evidence/ga-dev/windows-phases/paired-build.json)。仅在返回 42 时于调用 `_Exit` 前写出第一个 FILETIME，主程序的 TLS 回调收到 DLL_PROCESS_DETACH 时写出第二个。两次均使用 GetSystemTimePreciseAsFileTime。差值包含第一次写入耗时。第二个时间戳到 GetProcessTimes 退出时刻的差值包含第二次写入。父进程的单调时钟只用于整批期限和收取时刻。两次标记均来自同一个实例，拒绝缺失、多余或倒序的标记。

- [最初直接 SSH](evidence/ga-dev/windows-phases/paired-initial.jsonl) 在 32 并发时 0.611 秒内收齐首标记。16 个实例超过 15 秒期限，这些实例的两次标记间隔为 14.639 至 21.840 秒。整批第二次标记至退出最长 225.8 微秒。
- 最初嵌套对照因进程结束后立即查询同伴线程句柄仍未收到信号而失败。后续观察器在 WAIT_TIMEOUT 时追加至多 1 秒等待并记录延迟，仍校验内核线程退出时间和整批 15 秒期限。[嵌套 cmd](evidence/ga-dev/windows-phases/paired-nested.jsonl) 三轮 315 个实例通过，3 个线程需要追加等待，最长观测延迟 0.198 毫秒以内。两次标记间隔最长 57.748 毫秒以内。
- [与对照同时运行的直接 SSH](evidence/ga-dev/windows-phases/paired-overlap.jsonl) 在 32 并发时于 5.036 秒内完成控制器检查，随后在等待后代阶段失败，清理时存活计数为零。保留失败，不能推断等待时具体哪个后代仍然存活。
- [对照结束后单独直接 SSH](evidence/ga-dev/windows-phases/paired-direct.jsonl) 在 8 并发就有 1 个实例逾期，批内最晚退出为 15.094 秒左右，该实例两次标记相距 14.904 秒左右。按首次失败停止，未执行更高并发。

主要等待位于退出入口标记与主程序分离回调之间。尚未识别该区间内的具体等待对象。8 并发也不能作为安全上限。诊断程序与发布包分开，Windows 放行仍受阻。

使用与联合报告一致的 Windows 构建目录（含两份汇编源）构建。将单独输出的诊断程序和测试依赖放到专用远端目录，再分别执行两条 Windows 命令。每次使用新报告路径。

```sh
python3 tests/benchmark/build_exit_probe.py build/windows-user-mode build/paired-probe docs/evidence/ga-dev/writev/release-proofs.json --detach
```

```bat
python\python.exe tests\benchmark\windows_last_thread.py paired-probe\knix.exe concurrent.elf --paired direct.jsonl
cmd.exe /d /c "python\python.exe tests\benchmark\windows_last_thread.py paired-probe\knix.exe concurrent.elf --paired nested.jsonl"
```

## 最小程序的两个进程退出入口

2026-12-12 在 4090 宿主使用 Zig 0.16.0 构建[同一个 C 程序](../tests/benchmark/exit_api.c)。程序写出相同的 8 字节，分别调用 `_Exit(42)` 和 `ExitProcess(42)`，按前者、后者、后者、前者的顺序重复三轮。[测试脚本](../tests/benchmark/windows_exit_api.py)检查返回码、输出和两个 FILETIME。下表为入口前至主程序分离回调的中位数，每格 6 次，单位为毫秒。

| 启动环境 | _Exit | ExitProcess |
|---|---:|---:|
| [直接 SSH](evidence/ga-dev/windows-phases/api-direct.jsonl) | 2934.297 | 2016.200 |
| [嵌套 cmd](evidence/ga-dev/windows-phases/api-nested.jsonl) | 1.010 | 0.050 |

直接 SSH 下 6 次 ExitProcess 调用的测量区间均超过两秒。替换退出入口不足以消除延迟。区间还包括首次标记写入，无法从这组实验推断具体系统组件或解释所有并发超时。未改动交付版退出逻辑。

在独立目录中放入上述两份源文件，编译后分别运行两种启动方式。报告路径必须未使用。

```sh
zig cc -target x86_64-windows-gnu -O2 -s exit_api.c -o exit_api.exe
```

```bat
python.exe windows_exit_api.py direct.jsonl
cmd.exe /d /c "python.exe windows_exit_api.py nested.jsonl"
```

## 完整并发矩阵

2026-12-12 在 Windows 11 22631 对同一开发包做三轮 1、8、32、64 并发复验。默认验收仍在首次失败时停止。新增的 `--study-all` 仅用于诊断，保留每次失败和非零退出码。仅在退出超时且所有进程自行结束、无残留子进程、输出和输入文件及工作区逐一复核成功时才继续。写回失败、强制清理或无法核对的结果都会停止测试。两条启动路径分别记录，不合并样本。

| 直接启动并发数 | 任务数 | 超时控制器 | 最慢写回（秒） | 最慢输出转发（秒） | 最慢退出（秒） |
|---:|---:|---:|---:|---:|---:|
| 1 | 3 | 0 | 0.054 | 0.082 | 2.111 |
| 8 | 24 | 0 | 0.068 | 0.185 | 8.252 |
| 32 | 96 | 48 | 0.083 | 0.687 | 22.776 |
| 64 | 192 | 45 | 0.104 | 1.246 | 23.026 |

[直接启动原始结果](evidence/ga-dev/ga-check/windows-x64/all-direct.jsonl)中 315 个任务均在 15 秒内完成转发，93 个控制器逾期退出。32 和 64 并发各有 3 批失败。时间从最后一个放行文件创建完成时开始计算。观测点为测试端收到完整输出及进程等待结束，无法据此确定具体系统组件。[嵌套启动对照](evidence/ga-dev/ga-check/windows-x64/all-nested.jsonl)三轮共 315 个任务均通过，最慢单个控制器退出为 1.296 秒，整批核对结束最慢为 1.331 秒。[联合复算结果](evidence/ga-dev/ga-check/windows-x64/matrix.json)为 FAIL，继续维持 Windows 发布暂停。

使用同一个工作目录和两条独立 SSH 命令执行下列 Windows 命令。报告路径须未使用，目录中放置对应包的 dependencies.json。离线复算时，FIXTURE_SHA256 取自独立确认的 concurrent.elf 摘要。任一启动方式出现失败，复算命令即返回非零。

```bat
python tests\benchmark\windows_phases.py knix.exe concurrent.elf all-direct.jsonl --study-all
cmd.exe /d /c "python tests\benchmark\windows_phases.py knix.exe concurrent.elf all-nested.jsonl --study-all"
```

```sh
python3 tests/benchmark/windows_matrix.py "$REPORT_DIR" --fixture-sha256 "$FIXTURE_SHA256"
```

## 分离回调时一次写出测量值

2026-12-13 在 4090 的 Windows 11 22631 上核对了首次诊断写入对计时的影响。[独立诊断构建](evidence/ga-dev/windows-phases/deferred-build.json)从联合报告核对过的控制器生成。返回 42 时，调用 `_Exit` 前仅在内存记录 FILETIME、QueryPerformanceCounter 和当前线程的内核与用户 CPU 时间。主程序分离回调确认仍是同一线程后再次读取计数器，最后一次写出 72 字节。线程 ID 不随记录输出。此处的 marker_after_relay 是父进程收到合并记录首段的时间差，不能用来推断首次取时的时刻。

两个启动方式都使用[Windows 并发矩阵](evidence/ga-dev/ga-check/windows-x64/matrix.json)的 concurrent.elf（摘要前缀 3d226dda）。[样例清单](evidence/ga-dev/ga-check/fixtures.json)中早期分离回调实验的样例摘要前缀为 a60e5893，两个实验分别计量。

| 启动方式 | 实例数 | 超出 15 秒 | 最长退出入口到分离回调 | 最晚退出 |
|---|---:|---:|---:|---:|
| [直接 SSH](evidence/ga-dev/windows-phases/deferred-direct.jsonl) | 41 | 16 | 21.9023 秒 | 22.5243 秒 |
| [嵌套 cmd](evidence/ga-dev/windows-phases/deferred-nested.jsonl) | 315 | 0 | 18.613 毫秒 | 1.1994 秒以内 |

直接启动在第一轮 32 并发失败后停止。该批写回和输出转发分别在 0.075 和 0.622 秒内完成。逾期实例的单调计时区间为 14.7596 至 21.9023 秒，分离回调取时到进程退出最长 188.5 微秒。没有残留后代或强制回收。两种启动方式下，单调计时和 FILETIME 区间最大相差约 0.7 和 2.3 微秒。复核脚本将超过 1 毫秒的时钟差异标记为需复查，此值仅用于诊断。直接启动的 32 并发批次，区间内线程 CPU 记账增量均为零。受系统记账粒度限制，无法从零增量推断线程完全未运行。

这批延迟发生在唯一一次诊断写入之前。具体等待对象仍未定位。下一步需将测试进程的宿主等待事件与该时间区间对齐。交付程序、15 秒期限和 Windows 暂停放行的决定保持不变。

使用独立输出目录构建，将诊断版 knix.exe、测试脚本及 Windows 矩阵样例复制到测试机。以下两次运行使用独立的 SSH 命令，分别保留返回码。直接启动超时返回 1 后继续执行对照。

```sh
python3 tests/benchmark/build_exit_probe.py build/windows-user-mode build/deferred docs/evidence/ga-dev/writev/release-proofs.json --deferred
```

```bat
python tests\benchmark\windows_last_thread.py deferred\knix.exe concurrent.elf --deferred direct.jsonl
cmd.exe /d /c "python tests\benchmark\windows_last_thread.py deferred\knix.exe concurrent.elf --deferred nested.jsonl"
```

运行 `python3 tests/benchmark/audit_phases.py docs/evidence/ga-dev` 可复算两条路径。包含超时的归档应返回 1。

## 干净检出后的交付包复测

2026-12-13 在 4090 的 Windows 11 22631 上复测 `222c371c9809` 演练包，使用同一并发样例和上述完整三轮协议。直接启动返回 1，嵌套启动返回 0，[联合复算](evidence/ga-dev/ga-check/clean-1213/windows-x64/matrix.json)返回 1。未调整 15 秒期限。

| 并发 | 直接启动逾期数 / 总数 | 最慢写回（秒） | 最慢转发（秒） | 最慢退出（秒） |
|---:|---:|---:|---:|---:|
| 1 | 0 / 3 | 0.061 | 0.091 | 2.121 |
| 8 | 0 / 24 | 0.065 | 0.215 | 8.288 |
| 32 | 38 / 96 | 0.093 | 0.656 | 21.703 |
| 64 | 40 / 192 | 0.109 | 1.310 | 21.980 |

[直接启动](evidence/ga-dev/ga-check/clean-1213/windows-x64/all-direct.jsonl)全部在期限内转发输出，六个高并发批次均出现逾期退出。[嵌套对照](evidence/ga-dev/ga-check/clean-1213/windows-x64/all-nested.jsonl)的 315 个实例全部按时退出，最慢 1.200 秒。两轮演练使用不同包，环境负载未固定，不能据此认定性能改善。Windows 继续暂停放行。

## 短命令与单个来宾并行

在同一台 4090 上用同一演练包，检查不执行来宾的命令是否也有退出延迟。每批先让一个真实来宾就绪，再启动零个或 16 个独立短命令。收到全部短命令的预期输出后放行来宾。三种条件轮换顺序，各做三轮。每批仍对来宾检查写回、输出、退出与清理，期限 15 秒。短命令另有 60 秒观测上限。

[直接启动记录](evidence/ga-dev/ga-check/clean-1213/windows-x64/overlap-direct.jsonl)与[嵌套记录](evidence/ga-dev/ga-check/clean-1213/windows-x64/overlap-nested.jsonl)共含 18 个按时完成的来宾和 192 个退出码为零的短命令。下表为[复算结果](evidence/ga-dev/ga-check/clean-1213/windows-x64/overlap.json)。来宾耗时从输出转发算至观测到退出，短命令耗时从读到输出算至观测到退出。

| 启动方式 | 同批短命令 | 来宾耗时中位数（毫秒） | 短命令超过 15 秒 | 短命令最长耗时（秒） |
|---|---|---:|---:|---:|
| 直接 | 无 | 2015.11 | — | — |
| 直接 | Python | 2023.16 | 0/48 | 0.086 |
| 直接 | knix version | 7.90 | 11/48 | 17.123 |
| 嵌套 | 无 | 4.43 | — | — |
| 嵌套 | Python | 4.65 | 0/48 | 0.089 |
| 嵌套 | knix version | 5.36 | 0/48 | 0.071 |

直接启动时，同一组 11 个 version 进程在 Windows 记录的进程寿命上也超过 15 秒。三轮来宾转发输出时，分别还有 10、11、11 个 version 进程未被观测到退出。短命令自身无需执行来宾或写回工作区即可出现长延迟。每批仍有一个真实来宾，观测时刻也受采集线程调度影响，无法由此确定等待原因或认定并行启动能改善性能。

在两次独立的 Windows SSH 会话里分别运行下列命令，输出文件须不存在。

~~~bat
python tests\benchmark\windows_overlap.py knix.exe concurrent.elf overlap-direct.jsonl
cmd.exe /d /c "python tests\benchmark\windows_overlap.py knix.exe concurrent.elf overlap-nested.jsonl"
~~~

在复核端将 DIR 指向两份记录及依赖清单所在目录，用独立保存的 concurrent.elf 摘要复算。

~~~sh
python3 tests/benchmark/audit_overlap.py "$DIR" --inventory "$DIR/dependencies.json" --fixture-sha256 "$FIXTURE_SHA256"
~~~

DIAGNOSTIC_ONLY 的 guest_status 只判断单来宾批次。完整并发矩阵仍有 78/315 个实例逾期，Windows 保持 HOLD。

## 现场等待事件与退出区间对齐

先在测试机的专用工作目录准备同一份 deferred 诊断版与 concurrent.elf。使用新文件名。以下命令只记录测试自身的进程与线程时间，不开启系统跟踪。

```bat
python tests\benchmark\windows_last_thread.py deferred\knix.exe concurrent.elf local.jsonl --deferred --local-timeline
python tests\benchmark\audit_windows_timeline.py local.jsonl deferred\knix.exe concurrent.elf summary.json
```

local.jsonl 只在现场保留。每个样本的 local_timeline 包含测试进程 PID、就绪时最早创建的线程 TID、进程与线程首尾 FILETIME、退出入口与分离回调的 FILETIME、对应的 QPC 起止计数。工具复核同一进程的存活区间、时钟差值、程序和样例摘要，以及原 15 秒期限。原测试失败时，复核命令在写出摘要后也返回 1。

若现场已获准采集同一轮的等待事件，在现场只筛选上述测试线程的等待区间。每行 JSON 仅含整数 pid、tid、process_start、start、end。后三项依次是进程创建时刻、等待开始和结束时刻，统一用 Windows FILETIME 的 100 纳秒计数。使用同一时基，不能把原始 QPC 计数直接作为 FILETIME。不要提交整机跟踪文件。

```bat
python tests\benchmark\audit_windows_timeline.py local.jsonl deferred\knix.exe concurrent.elf aligned.json --waits waits.jsonl
```

按进程创建时刻、PID 和 TID 联合匹配。拒绝未知线程、区间重叠、超出线程寿命或含额外字段的事件。每条记录仅累计与退出入口到分离回调区间相交的时长。只导出批次、样本顺序、是否逾期、相对时长、事件数量及程序摘要。没有对应事件的样本将 observed_wait_us 记为 null。已观测时长无法证明等待事件采集完整，也不能单独确定等待原因。

2026-12-13 在 4090 直接 SSH 路径上[复验](evidence/ga-dev/windows-phases/timeline-direct.json)。1 和 8 并发通过，32 并发的 16 个实例逾期，按原协议停止。全部 41 条样本的时钟与身份字段在现场完成一致性核对。逾期样本的入口至回调区间为 14.659 至 22.067 秒。未采集系统跟踪，尚无现场等待事件。仓库只保留脱敏汇总，完整复核需在现场使用原始记录。合成区间测试覆盖标识复用、乱序、交集计算、区间重叠及越界。

## 退出阻塞模块与命名管道归因

2026-12-13 在 4090 的 Windows 11 22631 上使用 [归因观测脚本](../tests/benchmark/windows_exit_attribution.py) 对 `clean-1213` 演练包控制器 `9dea9487fe95`（[直接清单](evidence/ga-dev/ga-check/clean-1213/windows-x64/dependencies.json)）及最小 C 对照 [exit_barrier.c](../tests/benchmark/exit_barrier.c)（Zig 0.16.0 交叉编译，摘要前缀 `08612a1e`）执行独立对照。每条路径均先在就绪屏障记录非 System32 模块的脱敏标识（沿用 [模块快照](delivery.zh-CN.md#windows-控制器模块快照) 的 `external-<小写文件名 SHA-256>` 与磁盘文件 SHA-256），放行后对滞留进程采样单线程用户态调用栈，并对位于 `ntdll.dll!NtReadFile` 的句柄做非阻塞类型查询（`GetFileType` 与 `NtQueryObject(ObjectTypeInformation)`）。归档不包含宿主路径、厂商名、模块原始名、进程号或线程号。

| 启动方式 | 对象 | `external-6b3e074c...` 注入 | `external-4c872c13...` 注入 | 结果与耗时 | 阻塞栈与句柄归因 |
|---|---|---:|---:|---|---|
| [直接 SSH](evidence/ga-dev/windows-phases/attribution-direct.jsonl) | 最小 C 对照（3 次） | 3 / 3 | 0 / 3 | 首行后中位数 2013.672 ms，3/3 超 1 秒 | 3 / 3 停在 `LdrShutdownProcess -> external-6b3e074c... -> ReadFile -> NtReadFile`，句柄均为 `PIPE`/`File` |
| [直接 SSH](evidence/ga-dev/windows-phases/attribution-direct.jsonl) | `knix.exe` 32 并发 | 32 / 32 | 32 / 32 | **FAIL**（写回 ≤0.070 s、转发 ≤0.593 s、退出最晚 22.730 s，16/32 逾期） | 22/32 慢实例与全部 16/16 逾期实例均停在 `LdrShutdownProcess -> external-6b3e074c... -> ReadFile -> NtReadFile`，句柄 22/22 为 `PIPE`/`File` |
| [嵌套 cmd](evidence/ga-dev/windows-phases/attribution-nested.jsonl) | 最小 C 对照（3 次） | 0 / 3 | 0 / 3 | 首行后中位数 3.560 ms，0/3 超 1 秒 | 无慢退出 |
| [嵌套 cmd](evidence/ga-dev/windows-phases/attribution-nested.jsonl) | `knix.exe` 32 并发 | 0 / 32 | 32 / 32 | **PASS**（写回 ≤0.084 s、转发 ≤0.611 s、退出最晚 0.619 s，0/32 逾期） | 无慢退出 |

[离线复算摘要](evidence/ga-dev/windows-phases/attribution.json)核对上述两个外部模块的磁盘文件 SHA-256，与 [host-windows-x64.json](evidence/ga-dev/provenance/host-windows-x64.json) 中的 `review_external` 两项逐字节一致：

- `external-6b3e074c3ffd2c24d69d79d1b0be1a19f02c2caa287fd63cdeb25f61e08a7c23`（文件 SHA-256 `02cb0b52f94d...`）在直接 SSH 的最小 C 与 32 并发控制器中均被注入，在 `ExitProcess -> RtlExitUserProcess -> LdrShutdownProcess` 卸载回调期间同步执行 `ReadFile -> NtReadFile` 阻塞在管道句柄上；在嵌套 `cmd.exe /d /c` 路径下未注入（0/3、0/32），延迟消失。
- `external-4c872c134c1e27592ac86bf9d11e1d48633558e119fef2aff2bec1d66bf5cea1`（文件 SHA-256 `f8040e46a016...`）在直接和嵌套两组的 32 个控制器中均已加载，嵌套组全部按时退出（≤0.619 s），且从未出现在阻塞栈中，可排除为主因。

该结果证明 4090 直接 SSH 的 15 秒退出超时源于宿主注入的外部模块在进程卸载阶段的同步管道读取，而非 Knix 来宾执行或写回逻辑。Knix 不得通过修改退出路径规避宿主安全组件，也不得降低 15 秒门槛或用嵌套路径覆盖失败。联合复算维持 `FAIL` 并返回 1，Windows 仍保持 HOLD，后续需在未注入该外部模块的洁净物理机或经批准的宿主配置上完成独立验收。

```bat
python tests\benchmark\windows_exit_attribution.py clean1213\windows-user-mode\knix.exe barrier.exe concurrent.elf dependencies.json attribution-direct.jsonl
cmd.exe /d /c "python tests\benchmark\windows_exit_attribution.py clean1213\windows-user-mode\knix.exe barrier.exe concurrent.elf dependencies.json attribution-nested.jsonl"
```

```sh
python3 tests/benchmark/audit_windows_attribution.py attribution-direct.jsonl attribution-nested.jsonl \
  --inventory docs/evidence/ga-dev/ga-check/clean-1213/windows-x64/dependencies.json \
  --fixture-sha256 "$FIXTURE_SHA256" --host-snapshot docs/evidence/ga-dev/provenance/host-windows-x64.json
```
