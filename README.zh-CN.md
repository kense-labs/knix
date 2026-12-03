# Knix

[English](README.md)

Knix 是使用 K 语言独立实现的库操作系统，可在 x86-64 和 AArch64 的 Linux 宿主上运行 ELF 程序。Windows x64 的目标是在关闭硬件虚拟化的环境中，通过受限用户态进程运行 Linux ELF 程序。

## 核心架构

[![Knix 核心架构](docs/diagrams/svg/zh/core-architecture.svg)](docs/diagrams/svg/zh/core-architecture.svg)

ELF 与 ABI 适配层生成加载计划和初始栈，并转换 Linux 系统调用。K 控制器协调三个限界上下文。来宾执行管理线程、信号、futex 和内存映射。虚拟资源管理文件描述符、快照目录和共享游标。隔离策略管理启动授权和资源限制。

Linux 通过 ptrace 和 seccomp 控制来宾工作进程。**Windows x64 目标后端**在启动前预处理并验证 ELF 程序、解释器和共享库。由 Job Object 管理的 AppContainer 进程执行获准的来宾代码，并在进程内运行 K 的 Linux ABI 分派器。独立的宿主资源代理监督来宾进程，通过本地 IPC 校验资源授权，并提供获准的只读快照和输入输出流。[Windows 执行设计](docs/design.md#windows-user-mode-execution-target)

可选模式各有独立入口。OP-TEE 在安全世界的私有页中运行 ELF 程序。SEV-SNP 离线验证器验证报告的真实性，并应用由 K 实现的准入策略，检查启动度量和可信计算基（TCB）。[领域模型](docs/design.md)

## 快速开始

```sh
make check K="$(sh scripts/toolchain.sh)"
./build/knix inspect /path/to/program
./build/knix run -- /path/to/program
./build/knix run --ro /input /path/to/data -- /path/to/reader /input
```

macOS 和 Linux 均支持 ELF 检查。已验证的 Linux 来宾执行要求宿主与来宾架构一致，使用 4 KiB 内存页，并将构建产物 `knix-bootstrap` 与 `knix` 放在同一目录下。请在专用虚拟机中验证来宾程序。两个 Linux 执行后端均覆盖只读虚拟文件系统、静态 musl、显式授权的 glibc 解释器交接、来宾信号及 pthread 同步。

Windows 用户态构建提供 `knix admit ELF`。K 编写的代理启动受限 AppContainer 进程，传入只读 ELF 快照并由进程内的 K 代码验证布局。该工作进程执行来宾代码的能力仍待实现。Windows 分区预览用于迁移对照。QEMU TCG 已验证分区映像和 OP-TEE 执行模式，SEV-SNP 报告验证已通过离线测试。[兼容性与验证](docs/compatibility.md)
