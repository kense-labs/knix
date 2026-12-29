# Knix

[English](README.md)

Knix 是使用 K 语言独立实现的库操作系统，可在 **Linux（x86-64 / AArch64）**、**macOS Apple Silicon（AArch64，Seatbelt + AArch64 SFI）** 与 **Windows x64（AppContainer + Win32 用户态 API）** 宿主上零硬件虚拟化原生运行标准 Linux ELF 程序。Windows 11 和 Windows Server 2025 上均已验证动态链接样例、显式授权的 glibc 解释器和线程局部存储。Knix 直接在宿主上构建、运行和测试。

实验性的 Intel Mac 后端已支持目录读写授权、来宾进程、协作式线程和回环服务。新版的 x86-64 回归在 Apple Silicon 上通过 Rosetta 运行，Intel Mac 实机仍待复测。详见[测试记录与复跑方法](docs/native-x64-validation.zh-CN.md)。

## 测试候选版

Linux 上多个控制器访问同一 SQLite 数据库时，使用 `--rw-exclusive HOST_DIRECTORY` 保护工作区。普通 `--rw` 不提供跨控制器的数据库写锁。请先阅读[独占范围与限制](docs/operator-policy.zh-CN.md#工作区独占)。

[安装说明](docs/candidate.md) 包含校验、示例与回退步骤。[验收记录](docs/qualification.md) 列出真机和独立审查要求。[开发计划](docs/development-plan.zh-CN.md) 跟踪各阶段任务。[企业 GA 计划](docs/enterprise-ga.zh-CN.md)与[形式化验证说明](docs/formal-verification.zh-CN.md)列出后续门槛和证明边界。最近一轮[工程验收记录](docs/ga-results.zh-CN.md)包含裸机结果、已知问题和复算命令。
自动测试覆盖 Linux x86-64、Linux ARM64、macOS ARM64 与 Windows x64 来宾执行及 ELF 检查（含 `tests/darwin_*.py`、`tests/security_proof/check.sh`、`tests/formal/verify_tla.sh` 与 `tests/verify_sanitizers.sh`）。默认执行模式为 `--net offline`（零网络访问），可按需显式授予 `--net loopback`、`--net pod:<route>` 或带 `--block-private` 防护的 `--net online`。Windows 管道测试使用固定版本的 Ubuntu Bash、cat 和 tr；Windows 11 物理机高并发退出仍保持 HOLD（见[工程验收记录](docs/ga-results.zh-CN.md)）。独立隔离审查完成前，请仅用于可信测试负载。

开发包支持 `knix version --json`、`knix doctor --json` 和 `knix inspect --json ELF`。可选的 [knixctl.py](docs/operator-policy.zh-CN.md) 可校验授权策略、比较变更并生成脱敏执行报告。

## 核心架构

[![Knix 核心架构](docs/diagrams/svg/zh/core-architecture.svg)](docs/diagrams/svg/zh/core-architecture.svg)

ELF 与 ABI 适配层生成加载计划和初始栈，并转换 Linux 系统调用。K 控制器协调三个限界上下文。来宾执行管理线程、信号、futex 和内存映射。虚拟资源管理文件描述符、目录解析、设备节点和共享游标。隔离策略管理启动授权和资源限制。

Windows x64 运行器、原生 Linux 控制器和引导程序、macOS ELF 检查器以及 OP-TEE 执行逻辑均使用 K 编写。Linux 控制器调用 libc 创建工作进程，并与引导程序共用由 K 生成的系统调用入口。macOS 检查器通过 K 生成的适配层调用 libSystem。SEV-SNP 离线验证器在 Linux 和 macOS 原生构建中复用相同的 K 文件读取器。POSIX 文件读取器也使用 K 实现，原生入口和 OP-TEE SDK 声明由 K 生成。构建过程编译生成的 C，并通过宿主和固件的 SDK 头文件校验 ABI 布局。

Linux 上，K 控制器检查宿主页大小，并通过 Linux 内核读取常规 ELF 文件和已授权文件。K 写入并密封启动快照，启动隔离工作进程并调度来宾线程。K 构造来宾寄存器和信号状态的 ptrace 请求，并核对获准的内存、信号和线程操作的系统调用停止事件。独立的 K 引导程序校验密封快照，并设置工作进程的内存映射和资源限制。交接时，K 释放自身运行时、关闭备用信号栈并安装 seccomp 过滤器。K 控制器验证原生断点后设置来宾寄存器。K 通过共用的 Linux 系统调用入口配置继承的文件描述符、读取宿主的单调时钟并转发来宾输出。工作进程受宿主内核跟踪，来宾指令直接在宿主 CPU 上执行。

**Windows x64** 上，K 代理启动由 Job Object 管理的 AppContainer 工作进程，并传入 ELF 和已授权文件的只读快照。原生线程从只读可执行页运行已校验的代码。Windows 异常将尚未准备的代码、系统调用、来宾内存访问和需要校验的跳转交给 K 处理。K 在发布指令前完成校验，并保留原始 ELF 字节供来宾读取。K 在原生线程上调度最多 8 个来宾进程，每个进程最多 32 个线程。`fork` 创建独立的地址空间，并继承对已打开文件、管道和终端端点的引用。父子来宾共享匿名共享映射中的数据，同一共享 futex 可通过不同虚拟地址等待和唤醒。`wait4` 收集子进程状态。管道或终端读写阻塞时，其他来宾进程和线程可以继续运行。来宾程序通过 `/dev/ptmx` 和 `/dev/pts` 打开伪终端，取得控制终端并设置前台进程组。终端读写与窗口尺寸变化可以唤醒阻塞的系统调用，或向前台进程组发送信号。来宾程序可用 `poll`、`select` 和 `epoll` 同时等待多个描述符。Ubuntu Bash 已在来宾伪终端中通过默认 Readline 编辑并执行命令。使用 `--tty` 时，代理连接宿主终端和来宾 PTY，实时转发输入、输出和窗口尺寸变化。来宾会话和进程组支持发送信号以及停止和继续作业。

`vfork` 子进程与父进程共享地址空间，调用线程在子进程退出或成功执行 `execve` 前暂停。来宾可通过 `execve` 将当前映像替换为已授权的 ELF。工作进程先清理来宾会话，再通过本地 IPC 发送回复。代理校验并转发来宾输出。解释器和只读来宾文件使用同一张快照表。使用 `--rw HOST_DIRECTORY` 可把宿主目录作为可写工作区挂载到 `/work`。宿主句柄由代理持有，文件与目录变更在授权范围内执行。每个进程有自己的工作目录，相对路径可跨快照目录、`/dev` 和 `/work` 解析。子进程继承工作目录，`execve` 保留该目录。来宾提供 `/dev/null`、`/dev/zero`、`/dev/full`、`/dev/random` 和 `/dev/urandom`。NTFS 工作区支持持久化 Linux 符号链接和硬链接。来宾在自己的命名空间解析符号链接，硬链接的多个名字共享文件内容与元数据。Linux 程序可用 `statx` 查询文件元数据，并用 `faccessat2` 检查访问权限。`statfs` 和 `fstatfs` 可查询 `/work` 的容量及只读快照的文件系统信息。Ubuntu `df` 可读取 `/proc/self/mountinfo` 并报告工作区容量和使用率。在 NTFS 工作区中，`chmod` 和 `chown` 将来宾权限与所有者信息保存在文件或目录上。新建条目应用进程的 umask，并在父目录设置了 setgid 时继承其组。代理同时执行来宾权限检查和 Windows 访问控制。来宾程序可通过 `utimensat` 更新工作区文件的访问和修改时间。在 NTFS 上，显式设置的来宾访问时间可跨启动保存，实际读取按 Linux 的 relatime 规则更新。Ubuntu `touch -r` 可在来宾内复制两种时间。NTFS 工作区支持持久化 Linux `user.*` 扩展属性，来宾 root 还可访问 `trusted.*`。同一文件的硬链接共享这些属性，属性可跨启动保存。工作区文件支持私有和共享数据映射。共享映射的别名及派生来宾使用同一份缓存页，可通过 `msync` 和代理写回机制将修改持久化到宿主。来宾指令直接在宿主 CPU 上执行，可执行映射须来自已授权快照中通过校验的 ELF 代码段。[Windows 执行设计](docs/design.md#windows-user-mode-execution-target)

来宾可通过 `FUTEX_REQUEUE` 和 `FUTEX_CMP_REQUEUE` 将等待者迁移到另一个 futex，并保留原有的超时和位掩码。`FUTEX_WAKE_OP` 原子更新 futex 字，并根据更新前的值决定唤醒哪些等待者。`futex_waitv` 可用同一个绝对截止时间等待至多 128 个 32 位 futex 字，返回被唤醒项的索引。独立的 `futex_wait`、`futex_wake` 和 `futex_requeue` 与原有 futex 操作共用等待队列。调度器沿有竞争的 PI 锁传递优先级，也支持来宾进程通过共享 futex 继承优先级。`FUTEX_WAIT_REQUEUE_PI` 和 `FUTEX_CMP_REQUEUE_PI` 将条件等待者迁移到 PI 互斥锁，并保留原有的截止时间。

Windows 和 Linux 来宾可通过 `--rlimit-rtprio N` 获得 `SCHED_FIFO` 和 `SCHED_RR` 的优先级上限，并通过 `sched_rr_get_interval` 查询时间片。`--rlimit-nice N` 授权来宾提高普通线程优先级。来宾程序设置相应的软限额后即可使用这些授权。Windows 来宾也可使用 `--uid 0` 直接设置优先级。

`--sched-deadline` 授权来宾线程使用 `SCHED_DEADLINE` 预留运行时间。K 调度器按单一虚拟 CPU 的配额接纳预留任务，优先运行截止时间最早且仍有预算的线程。线程用完预算后暂停，直到下一周期补充。设置 `SCHED_FLAG_RECLAIM` 的线程可使用闲置的截止时间带宽。 截止时间线程等待 PI futex 时，会将优先级沿等待链传递给持锁线程。交锁时，多个截止时间等待者按绝对截止时间排序。Windows 和 Linux 来宾通过 CPU 亲和性接口和 `getcpu` 访问单一虚拟 CPU。来宾线程可以选择 `SCHED_OTHER`、`SCHED_BATCH` 或 `SCHED_IDLE`，也可通过 `getpriority` 和 `setpriority` 访问 nice 值。`sched_getattr` 和 `sched_setattr` 还支持查询和设置 `SCHED_OTHER` 与 `SCHED_BATCH` 的请求时间片。

Ubuntu Bash 可通过 `ulimit` 查询或降低来宾进程的文件描述符、栈和文件大小限制。子进程继承这些限制。描述符限制控制后续分配，栈限制作用于下一次映像加载，文件大小限制约束可写工作区中的写入和截断。核心转储大小固定为零。

Ubuntu Bash 的 `times` 和 `time` 使用来宾 CPU 用量统计。来宾可查询整个进程、调用线程及已回收子进程的 CPU 时间。GNU `sleep` 只暂停调用线程，其他来宾任务仍可运行。GNU `timeout` 通过来宾定时器和信号执行期限，支持小数秒。来宾程序可用 `sigwaitinfo` 和 `sigtimedwait` 同步取出指定的待处理信号，也可用 `sigqueue` 向其他来宾进程发送带值的信号。

来宾可用 `pidfd_open` 打开进程或线程描述符，也可通过 `CLONE_PIDFD` 在创建时取得描述符，用于监视退出或发送信号。`pidfd_getfd` 可在同一次启动中经权限检查后共享进程的打开文件。`waitid` 可查询子进程状态并保留退出记录供后续回收。

来宾可用 `signalfd` 或 `signalfd4` 创建信号描述符，以阻塞或非阻塞方式读取待处理信号及其携带的数据，也可通过 `poll`、`select` 和 `epoll` 等待信号。
来宾可用 `eventfd` 或 `eventfd2` 通过共享计数器通知其他线程或进程，并使用相同的等待接口监视计数器。
来宾也可用 `timerfd` 等待单次或周期定时器，并读取累计到期次数。

来宾线程可用 `sigaltstack` 注册备用信号栈，供以 `SA_ONSTACK` 安装的信号处理器使用。来宾处理器可通过信号上下文检查并恢复受支持的 x86-64 指令和内存故障。

可选的 TrustZone 集成面向兼容的实体开发板。OP-TEE 准入可信应用及其运行时入口均由 K 构建。执行模式中，K 从有长度限制的安全快照装载 ELF，管理来宾上下文，核对私有页映射地址，校验缓冲区范围，并分派来宾系统调用。K 实现的离线验证器通过 OpenSSL 验证外部提供的 SEV-SNP 报告，并按准入策略检查启动度量和可信计算基（TCB）。[领域模型](docs/design.md)

## 快速开始

首次构建先联网准备锁定的依赖，后续构建使用离线缓存。

```sh
K="$(sh scripts/toolchain.sh)"
make deps K="$K"
make check K="$K"
./build/knix inspect /path/to/program
./build/knix run -- /path/to/program
./build/knix run --ro /input /path/to/data -- /path/to/reader /input
```

macOS 和 Linux 均支持 ELF 检查。已验证的 Linux 来宾执行要求宿主与来宾架构一致，使用 4 KiB 内存页，并将构建产物 `knix-bootstrap` 与 `knix` 放在同一目录下。两个 Linux 执行后端均覆盖只读虚拟文件系统、静态 musl、显式授权的 glibc 解释器交接、来宾信号及 pthread 同步。在 `--` 前使用 `--uid UID` 和 `--gid GID` 可选择虚拟启动身份。来宾线程可在运行时变更自身凭据。

在同架构 Linux 宿主上直接运行集成测试。在 Windows x64 上以普通用户态进程运行准入测试。[测试环境](docs/compatibility.md#run-verification)

使用 `make windows-x64 K="$(sh scripts/toolchain.sh)"` 构建 Windows 用户态可执行文件。在 Windows 上，`knix.exe admit ELF` 校验静态映像布局，`knix.exe run -- ELF [ARG ...]` 运行通过准入的代码。在 `--` 前使用 `--ro GUEST_PATH HOST_FILE` 提供文件快照，包括 `PT_INTERP` 指定的映像。在 `--` 前添加 `--rw HOST_DIRECTORY`，来宾即可把 `/work` 下的文件写回该宿主目录。在 `--` 前使用 `--uid UID` 和 `--gid GID` 选择来宾身份，两者默认均为 1000。UID 0 可在授权工作区内修改来宾文件的所有者。加载器、ABI 分派器、代理和 Windows 接口均使用 K 编写。构建时编译 K 工具链生成的 C 代码。[兼容性与验证](docs/compatibility.md#windows-user-mode-target)
