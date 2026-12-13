# Knix 生产验收计划

本轮只评估候选提交 `1bcf17568ae4b892afb75743466d03758e853fb0`。[候选记录](rc-1bcf175.json)固定四个包的摘要。运行资格按平台、二进制和宿主配置分别判定。[验收表](qualification.md)保存当前结论。独立评审签署前，所有平台只提供测试版本。

## 从发布承诺推导验收条件

| 要证明的事实 | 执行动作与通过标准 | 无法证明时的处理 |
|---|---|---|
| 用户安装的是受测构建 | 以候选记录核对 ZIP、解包清单和运行文件。Linux 同时核对引导程序。测试结束复核摘要 | 停止使用该组结果，查清构建差异 |
| 隔离在指定宿主成立 | 记录真实机器、内核、页大小、运行身份和虚拟化状态。按设计检查错误架构、缺失授权、文件和网络拒绝及控制器中止回收 | 缺少对应宿主时保留待验证。发现越权或残留进程时停止发布并保留失败输入 |
| 任务正常完成且异常路径可恢复 | 运行严格应用矩阵、Bash 文件流水线、工作区重开和生命周期。区分预期超时 124 与非预期超时。Windows 补充真实控制台输入、历史、调整大小、中断及作业控制 | 不接受跳过、少轮、非预期退出或写回差异。每次复测使用新目录 |
| 资源成本可复核 | 100 轮逐项记录，结合 O26 的两小时驻留报告检查句柄和 RSS。物理机每负载三组各 31 个有效样本，重算中位数和 P95 | 单机数据只描述该配置。不同主机之间不作优化归因 |
| 残余风险有人独立判断 | 独立评审人核对设计、源码、负面用例和原始报告，在候选树外签署含平台范围的结论 | 未签署或有未关闭高严重度问题时保持测试资格。修改隔离代码后重新评审，替换二进制后重新验收 |

## 执行顺序和责任

1. 测试执行人先确认输入与宿主，再做短测、异常回收、重复运行和性能测量。逐项保存执行命令、日期、结果与摘要。工具链和程序缺失时只在隔离工作目录补齐。
2. Linux x86-64 已取得[物理机数据](evidence/1bcf175/linux-x64/)。Linux ARM64 等待同架构 4 KiB 页裸机。按下述命令复测，使用本机架构的 Bash、加载器和库，记录摘要并核对相同工作区输出。固定的 Ubuntu AMD64 文件仅用于 x86-64。
3. Windows 分别记录监控程序是否运行、固件是否启用虚拟化和系统功能安装状态。监控程序运行时，处理器能力字段为假也无法证明固件关闭。监控程序未运行但固件开启时，仅记录无监控程序的运行结果。保留原启动配置，试验结束核对恢复状态。
4. 独立评审人按[设计](design.md)复核每个平台的隔离边界、权限、清理与差异。发现清单包含严重度、责任人、修复提交和回归证据。发布负责人仅对证据完整且签署通过的平台放行。macOS 限定为 ELF 检查，OP-TEE 与 SEV-SNP 继续按实验性范围记录。

## Linux x86-64 复现

在候选源码的空白副本中用普通用户执行。准备工具见[开发计划](development-plan.zh-CN.md)。将单个候选包和校验文件置于 package 目录。此次系统缺少 SQLite 命令行工具，使用 apt download sqlite3 和 dpkg-deb -x 解包至临时目录并将其 usr/bin 加入 PATH。未安装系统包。固定的 K 归档可通过 KNIX_K_ARCHIVE 指定。

```sh
set -eu
sha=1bcf17568ae4b892afb75743466d03758e853fb0
test "$(id -u)" -ne 0
test "$(getconf PAGESIZE)" = 4096
virt=$(systemd-detect-virt || test "$?" = 1)
test "$virt" = none
mkdir evidence
{ date -u; uname -smr; id; getconf PAGESIZE; echo "$virt"; lscpu; } > evidence/environment.txt
echo "25779bfd166cc4099ed969db1194eeab0e8f14179ab0cc12a507d2ce44c33e6a  package/knix-linux-x64-rc-1bcf17568ae4.zip" | sha256sum -c -
python3 tests/package_smoke.py package "$sha" > evidence/smoke.log
python3 -m zipfile -e package/*.zip build
chmod +x build/knix build/knix-bootstrap
sha256sum build/knix build/knix-bootstrap > evidence/binaries.sha256
K=$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)
export K KNIX_STRICT_APPS=1
python3 tests/integration.py > evidence/integration.log 2>&1
cp build/applications.json evidence/
sh tests/linux_o23.sh > evidence/o23.log 2>&1
python3 tests/o24_windows_bash.py build > evidence/bash.log
CC=musl-gcc python3 tests/fixtures/build.py tests/fixtures/o23_lifecycle.k build/lifecycle.elf static
python3 tests/o23_lifecycle.py build/lifecycle.elf --knix build/knix --repeat 100 --report evidence/lifecycle.jsonl
"$K" build tests/benchmark/runner.k --offline -o build/knix-benchmark
CC=musl-gcc python3 tests/fixtures/build.py tests/benchmark/workload.k build/benchmark-workload static
for i in 1 2 3; do
    scratch=$(mktemp -d)
    timeout 240s build/knix-benchmark build/knix build/benchmark-workload "$scratch" bare-metal 31 > "evidence/benchmark-$i.json"
    rm -rf -- "$scratch"
done
sha256sum -c evidence/binaries.sha256
```

本轮用已缓存且逐一核对过 FILES 摘要的 Ubuntu 文件调用同一 pipeline 函数十次。上面的联网命令在运行前从发布方获取这些文件。现场的生命周期测试与集成测试曾并行运行，计时组在两者结束后串行执行。原始归档 SHA-256 为 `145150a8d9dcd7ccc10160eb5e57b507839977961d58f655809a30dda962ef44`。仓库保留原始 JSON 与选录日志，集成日志移除了行尾空格。

## Windows Hyper-V 虚拟机验证

已在 4090 的原默认启动环境创建并测试独立虚拟机，见[测试结果](qualification.md#windows-10-hyper-v-guest)。复测时使用新的差分磁盘。先确认原启动项和监控程序已恢复，检查镜像类型、资源余量和镜像是否被占用。不要在测试启动项内创建虚拟机。来宾通过 [PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct) 接收离线包。宿主核对[嵌套虚拟化设置](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/enable-nested-virtualization)，来宾核对机型和监控程序可见性。

[建机脚本](../scripts/test-hyperv.ps1)适用于已完成首次启动设置、支持第二代虚拟机的独立 Windows VHDX 模板。若本机仅有 ISO 或已注册的虚拟机磁盘，应另行准备专用模板。启动前先核实来宾管理员身份可用。不要把口令写入脚本或报告。

在仓库根目录构建离线包。将候选 CI 的 candidate-windows-2025 和 windows-user-mode-suite 两个产物分别解压到 build/rc-1bcf175 下的同名目录。build/rc-evidence/ubuntu 存放已按 FILES 校验的六个来宾文件。将 Python 3.12.10 的 python-3.12.10-embed-amd64.zip 命名为 python.zip，连同 psutil-7.2.2-cp37-abi3-win_amd64.whl 放在 build/o27-tools 中。打包脚本核对套件的 80 个文件和两份依赖的摘要。生成的离线包只用于本地测试。

```sh
python3 scripts/hyperv_payload.py build/rc-1bcf175 build/rc-evidence/ubuntu build/o27-tools build/o27-tools/knix-hyperv.zip
```

将 ZIP 和对应的 .sha256 文件放在 Windows 宿主的工作目录中。以下命令使用模板路径和新的验收目录，来宾凭据在本机交互输入。

```powershell
$hash = ((Get-Content .\knix-hyperv.zip.sha256) -split ' ')[0]
$params = @{
    Template = $templatePath
    Payload = '.\knix-hyperv.zip'
    Sha256 = $hash
    Directory = $newRunDirectory
}
.\scripts\test-hyperv.ps1 @params -WhatIf
.\scripts\test-hyperv.ps1 @params
python tests/qualification.py docs/rc-1bcf175.json windows-x64 "$newRunDirectory\results" --hyper-v
```

使用新目录和差分磁盘，配置 2 个虚拟处理器、4 GiB 内存，禁用自动启动、自动检查点和虚拟化扩展暴露，不连接虚拟交换机。测试依次覆盖包安装、控制器异常退出回收、AppContainer 准入、动态 Bash、PTY、Readline、10 轮管道、100 轮生命周期和三组 31 样本基准。测试结束关闭新虚拟机并保留差分磁盘用于复核。实际控制台交互仍需单独验证。

来宾使用系统自带的 Windows PowerShell 5.1。基准测试只在本次子进程内指定 RemoteSigned，使用离线包内已校验的本地脚本。

来宾不使用嵌套虚拟化即可运行，是这组测试能够验证的承诺。来宾能看到宿主监控程序，无法用这组测试证明物理机固件关闭虚拟化。两类结果采用不同的报告校验分支。

## Windows x64 真机复现

在包含验收脚本的工作区运行，使用同一次 CI 的 package 目录、suite 目录以及 psutil 7.2.2。probe 只核对输入和采集宿主状态。正式命令拒绝在监控程序运行时开始。控制台复测按[交互步骤](qualification.md#physical-verification)记录操作和观察值。

```powershell
python tests/qualify_windows.py docs/rc-1bcf175.json package suite probe --probe
python tests/qualify_windows.py docs/rc-1bcf175.json package suite results
python tests/o24_windows_bash.py suite --live
python tests/qualification.py docs/rc-1bcf175.json windows-x64 results
```

## 离线复核

```sh
python3 tests/test_qualification.py
python3 tests/qualification.py docs/rc-1bcf175.json windows-x64 docs/evidence/1bcf175/windows-x64-hyperv --hyper-v
python3 tests/qualification.py docs/rc-1bcf175.json linux-x64 docs/evidence/1bcf175/linux-x64
```

脚本检查二进制摘要记录、生命周期顺序与退出码、应用清单、样本数和统计值。宿主归属、控制台行为、评审人独立性和签名仍需结合原始证据人工核对。
