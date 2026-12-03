# Knix

[English](README.md)

Knix 是使用 K 语言独立实现的库操作系统，可运行 x86-64 和 AArch64 的 Linux ELF 程序。

## 核心架构

[![Knix 核心架构](docs/diagrams/svg/zh/core-architecture.svg)](docs/diagrams/svg/zh/core-architecture.svg)

ELF 与 ABI 适配层生成加载计划和初始栈，并转换 Linux 系统调用。K 控制器协调三个限界上下文。来宾执行管理线程、信号、futex 和内存映射。虚拟资源管理文件描述符和共享文件偏移量。隔离策略管理启动授权和资源限制。

平台适配器通过 ptrace 和 seccomp 控制 Linux 任务，或通过 Windows Hypervisor Platform（WHP）驱动 x86-64 虚拟化分区。可信环境各有独立入口。OP-TEE 在安全世界的私有页中运行 ELF 程序。SEV-SNP 验证器验证报告的真实性，并应用由 K 实现的准入策略，检查启动度量和可信计算基（TCB）。[领域模型](docs/design.md)

## 快速开始

```sh
make check K="$(sh scripts/toolchain.sh)"
./build/knix inspect /path/to/program
./build/knix run -- /path/to/program
./build/knix run --ro /input /path/to/data -- /path/to/reader /input
```

macOS 和 Linux 均支持 ELF 检查。已验证的 Linux 来宾执行要求宿主与来宾架构一致，使用 4 KiB 内存页，并将构建产物 `knix-bootstrap` 与 `knix` 放在同一目录下。请在专用虚拟机中验证来宾程序。两个 Linux 执行后端均覆盖只读虚拟文件系统、静态 musl、显式授权的 glibc 解释器交接、来宾信号及 pthread 同步。

Windows x64 运行器提供交叉编译预览。QEMU 已验证分区映像和 OP-TEE 执行模式，SEV-SNP 报告验证已通过离线测试。WHP 原生执行和 SEV-SNP 端到端硬件验证仍待完成。[兼容性与验证](docs/compatibility.md)
