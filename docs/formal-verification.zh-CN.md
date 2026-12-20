# 授权、资源限额和 ELF 装载的形式化验证

开发构建采用 CBMC 6.11.0 检查当前固定工具链（`scripts/toolchain.sh`，`K 0.8.3`；历史 2026-12-12 归档证据由 `K 0.4.1` 生成）生成的 C 函数。验证入口为 [check.sh](../tests/formal/check.sh)、[entry_proof/check.sh](../tests/entry_proof/check.sh)、[security_proof/check.sh](../tests/security_proof/check.sh) 与 TLA+ [verify_tla.sh](../tests/formal/verify_tla.sh)，断言与输入前提见 [contracts.c](../tests/formal/contracts.c)。安装 CBMC 并确保 cc 和 Python 3 可用后，在仓库根目录执行以下命令。

```sh
CBMC=cbmc tests/formal/check.sh
```

[提取器](../tests/formal/extract.py)要求每个选中的函数和结构体恰好匹配一次，保留函数体、整数运算和数组布局。检查模型给整数别名指定位宽，将不可达分支与容量中止映射到失败断言。模型不调用宿主系统服务。CBMC 使用不确定的输入位向量，每组搜索一个违反断言的输入。展开上限为 33，并开启展开充分性断言和无符号溢出检查。段表最多 32 项。

## 已检查的性质

| 入口 | 输入前提与结论 | 合约构建检查数 | 可达样例数 |
|---|---|---:|---:|
| grants | 六个调度与资源授权字段在合法范围内往返一致。所有 64 位输入仅接受规范编码，保留位不能授权，超时和输出上限独立传递 | 17 | 3 |
| streams | stdout 和 stderr 授权为布尔值，所有 64 位描述符严格遵守对应授权 | 2 | 2 |
| credentials | 四种操作、用户与组选择有效。拒绝保持原状态，非特权变更不引入新身份，未选择的身份与补充组保持不变 | 126 | 2 |
| limits | 11 种合法资源编号。软限不超过硬限、硬限不可提高，非法请求原子拒绝，其他资源不变 | 179 | 3 |
| bounds | 范围检查与 128 位加法规格一致，权限仅允许指定组合，排除同时可写可执行 | 6 | 2 |
| rounding | 非空用户区段向下和向上取整到 4096 字节边界，地址与长度分别小于 2⁴⁷ | 13 | 2 |
| segments | 从至多 32 项且已记账不超过 256 MiB 的状态出发，接受后准确追加并记账，排除堆区、栈保护区和已有页。拒绝保留长度、账目和有效项 | 91 | 3 |

段追加检查通过掩码枚举先前各段地址和长度的全部 47 位组合。取整引理证明合法旧段属于该输入集合。模型允许更多旧段组合，未假设旧段之间已互斥。成功追加会验证新段有效性。初始记账是否与旧段总和一致由调用者保证。证明覆盖单次转换，未验证所有调用者都满足前提。

合约构建以 `check.k --debug` 保留独立函数。第二阶段分别从 Linux 与 Windows 正常优化入口提取身份转换、范围、页取整、段追加和十进制参数解析代码。[解析器证明](../tests/formal/decimal.c)令输入为任意 0 到 10 字节，最小值至最大值均在 0 到 259290000 的闭区间，且最小值不超过最大值。检查返回状态和接受的数值是否符合 64 位十进制规格，覆盖上界、上界加一、超过 32 位范围三个场景。超过十字节的字符串未包含在此项证明中。宏展开后逐字节相同才复用证明。优化后消失的独立流授权、限额更新和权限辅助函数和授权打包、解包仅计入合约构建。段追加仍检查最终权限。

每组另用覆盖模式确认指定输入可达，包括第 32 项成功追加和满表拒绝。覆盖点只用于排除指定场景不可达。负面检查在临时副本中强制授予 stdout，要求工具以反例退出并明确命中授权断言。发布源码不受修改。

## 证据和限制

[Linux x86-64](evidence/ga-dev/linux-formal.json) 和 [macOS ARM64](evidence/ga-dev/formal.json) 两次独立运行均记录了七组合约 434 项检查零失败、17 个可达目标，以及优化后控制器 277 项检查零失败和 12 个可达目标。两种控制器提取模型在同一预处理器下摘要相同。两个宿主各自的预处理器输出仅差两个空白行，保留了各自的摘要。检查数包含编译器生成的检查和 CBMC 自动插入的安全检查，并有跨组重复。每次运行在 `build/formal` 输出提取代码、每组日志、可达性结果和预期失败的 negative.log。

可信基础包括规格、提取器、K 前端、CBMC、求解器和声明的整数模型。证明不覆盖编译到机器码的正确性、ELF 全解析、系统调用转发、并发调度、宿主内核、AppContainer、完整隔离或侧信道。独立安全评审仍是企业发布条件。

## ELF 入口的最终判定

在仓库根目录运行下列命令。第一条需要固定的 K 工具链、CBMC 6.11.0 和 Python 3。第二条需要当前宿主的已构建检查器。

```sh
CBMC=cbmc sh tests/entry_proof/check.sh
python3 tests/entry_proof/inspect_entry.py build/knix
```

[提取器](../tests/entry_proof/extract.py)分别读取两个优化控制器的 ELF 规划器。Linux 包含内联循环，Windows 保留独立的 contains_entry 函数。提取从段表为空时的分支开始，保留原始条件、失败返回和成功时的计划赋值。成功路径省略随后的链接信息写回与不可达尾部，校验省略位置仍返回零。验证入口将局部候选计划、允许无入口的布尔值和输出计划作为输入。两份生成代码各自求解。

[断言](../tests/entry_proof/entry.c)允许任意 64 位入口、0 至 32 个段。段起点不低于 65536，长度非零，使用 128 位加法核对末端不超过 2 的 47 次方。以上数值前提来自段追加的已验证性质。无需假设段顺序和互斥。判定应当且仅当段表非空、并且允许无入口或至少有一个可执行段覆盖入口字节时成功。段尾为开区间，页对齐填充不计入。成功时输出入口等于候选值，失败时保留输出计划原有入口。

每个目标检查四个可达场景。前 31 段均不匹配而第 32 段起点匹配、单个可执行段的末端被拒绝、允许无入口且无匹配段时成功、允许无入口但空表仍失败。另在临时模型中把无入口分支改成恒真，要求 CBMC 以反例退出并命中精确判定断言。

这项验证的输入从段收集结束处开始。它不证明 ELF 头、段表的字节解码、无入口特例的调用资格、动态链接器或宿主可执行内存映射。实际检查器另对 x86-64 和 AArch64 两种 ELF 执行 20 个合成样本测试，覆盖一段与满表、首字节与末字节、起点前一字节、段尾填充和缺少执行权限。所有样本仅调用 inspect。

2026-12-12 分别在 [macOS ARM64](evidence/ga-dev/entry-proof.json) 和 [Linux x86-64](evidence/ga-dev/linux-entry-proof.json) 上运行 CBMC 6.11.0。每次 Linux 目标 26 项检查、Windows 目标 35 项检查均零失败。每个目标均达到 4 个覆盖点并检出负向变体。两台验证宿主的脚本、断言和每个目标的 generated.h、decision.h 摘要完全相同。这些检查另行计数，包含 CBMC 自动安全检查。20 个实际检查器用例在 macOS ARM64、Linux x86-64、Linux ARM64 虚拟环境、Windows 11 x64 宿主及 Windows 10 x64 Hyper-V 来宾上各自通过。

## Linux 工作区锁

使用 `CBMC=cbmc python3 tests/workspace_proof/verify.py build/knix.c` 检查原生 Linux 构建生成的控制器代码，或在运行 tests/formal/check.sh 后指定 build/formal/linux/controller.c。验证器提取已选中工作区描述符后的内联锁操作、架构编号选择和系统调用包装函数。以非负文件描述符、布尔独占标志、任意机器编号和任意系统调用返回值为输入。内核调用由记录参数并返回指定值的模型代替。

[macOS ARM64](evidence/ga-dev/workspace/macos-proof-v2.json) 与 [Linux x86-64](evidence/ga-dev/workspace/linux-x64/workspace-proof-v2.json) 的模型和验证代码摘要一致，每次 9 项检查通过、4 个场景可达。验证覆盖支持架构调用次数及编号、传递的描述符、非阻塞共享或排他模式、仅调用成功时允许继续。提取器核对拒绝消息和返回变量，从生成代码读取拒绝值，省略日志和清理过程。模型断言拒绝时返回 126。将排他改为共享、将拒绝码改为 125 的两个临时变体分别触发反例。证明以已选定的描述符和模式为前提，未覆盖参数解析、目录选择、内核实际锁语义、描述符释放或不同目录的数据重叠。

## 复核证明输入与开发构建

在 Linux x86-64 构建机上保留原生构建、两套 CBMC 任务的生成文件和日志。使用同一版本的 K 和 CBMC，在项目根目录执行以下步骤。最后一步读取合并后的四目标重建清单。

```sh
export K="$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)"
export CBMC=cbmc
make check K="$K"
sh tests/formal/check.sh
sh tests/entry_proof/check.sh
python3 tests/proof_bundle.py docs/evidence/ga-dev/workspace/rebuild.json \
  --target linux-x64 --report build/proof-bundle.json
```

[复核脚本](../tests/proof_bundle.py)先检查源码清单、K 编译器和两个 Linux 可执行文件的 SHA-256。独立记录调试入口依赖的 tests/contracts.k 摘要。脚本在临时目录从源码重新生成调试、Linux 和 Windows 三份 C 文件。仅调试文件的 #line 指令移除绝对源码目录前缀。优化文件逐字节比较，Linux 目标还须与构建 knix 时使用的 C 文件相同。

随后重新提取模型，核对预处理结果，并从保留的日志重新生成两份报告，要求与原报告逐字节一致。工作区锁分项直接重跑。该步骤用于检出构建与证明输入混用，仍需信任构建机、工具与原始日志。正式版本须重新运行全部证明，另行签署来源记录。

2026-12-12 在 x86-64 Linux 裸机对独占模式开发构建重跑了全部上述分项。[汇总报告](evidence/ga-dev/workspace/linux-x64/proof-bundle.json)关联了[重建清单](evidence/ga-dev/workspace/rebuild.json)中的 324 项输入。合约、优化模型及入口报告与此前同宿主的两份报告一致。工作区锁使用了加强拒绝码检查后的模型。共 781 项检查零失败、41 个指定覆盖点可达，另有 5 个负向变体得到预期反例。计数包含自动安全检查，两个目标的相同优化模型只计一次。

## 挂载表扫描与锁选择

[扩展报告](evidence/ga-dev/workspace/linux-x64/proof-bundle-v2.json)保留上节结果，另含[挂载选择证明](../tests/workspace_proof/selection.c)。[Linux 裸机](evidence/ga-dev/workspace/linux-x64/selection.json)与 [macOS](evidence/ga-dev/workspace/macos-selection.json)的 Linux 目标生成代码、模型和断言摘要一致。新增 38 项检查零失败，5 个覆盖点可达。将根目录描述符固定为下标 0 的负向变体触发反例。按每个分项只计一次汇总，现有 819 项检查、46 个覆盖点及 6 个负向变体。其中包含自动安全检查和不同分项对相同性质的交叉检查。

```sh
CBMC=cbmc python3 tests/workspace_proof/selection.py build/knix.c
python3 tests/workspace_mounts.py build/knix build/example.elf build/workspace-mounts.json
```

[提取脚本](../tests/workspace_proof/selection.py)先运行描述符锁证明，再保留生成代码中检查工作区路径长度、挂载表循环、只读判断、下标操作及锁调用。模型省略编译器栈管理、日志及资源清理。记录投影只保留长度、只读位和根描述符。假设表长为 0 到 16，有效根描述符非负，路径长度非负，独占参数为布尔值。CBMC 展开 17 次并验证展开充分性。

规格用反向扫描独立计算首个可写位置。未请求工作区时跳过锁，无可写项时请求被拒绝。支持的架构只对首个可写根目录调用一次，保留共享或独占模式。调用失败或架构不支持时返回 126。覆盖点包含末位可写、满表只读、空表、未请求工作区、非首位锁冲突。证明起点在挂载表构造之后，仍未覆盖路径解析、表构造、内核锁实现和释放。

实际命令行在 [Linux x86-64 裸机](evidence/ga-dev/workspace/linux-x64/mounts.json)和 [Linux ARM64 虚拟环境](evidence/ga-dev/workspace/linux-arm64/mounts.json)各执行 99 次。宿主对所有只读目录持排他锁，按 0 至 15 个只读挂载逐步增加，让工作区依次落在 16 个槽位。每档核对无工作区启动、宿主排他时两种拒绝、宿主共享时普通写入和独占拒绝、释放后独占写入。第 17 档满表只读时无工作区启动成功，追加两种写授权均在挂载阶段被拒绝。


## 离线撤回的代号规则

[提取器](../tests/delivery_proof/verify.py)解析 scripts/delivery_state.py 中的 permitted 函数，限定语法为两个代号的比较、布尔运算、条件和返回。遇到不支持的表达式或签名时终止。CBMC 对正的有符号 64 位代号和布尔状态验证[断言](../tests/delivery_proof/state.c)。初始状态与已撤回状态互斥。

```sh
CBMC=cbmc python3 tests/delivery_proof/verify.py
python3 tests/test_delivery_state.py
```

模型用单比特布尔量表示 Python 真值，并用辅助变量记录所有已提交撤回中的最大代号，尚无撤回时为 0。归纳不变量要求该值不超过当前代号，且仅在当前状态为撤回时与当前代号相等。初始状态下该值为 0。CBMC 分别验证初始化和任意满足不变量的状态经过一次提交、拒绝或回滚后仍保持不变量。由此在任意长度的串行操作中，每次接受的授权代号都严格大于此前所有已提交的撤回代号。

[Linux x86-64](evidence/ga-dev/delivery-state/linux.json)和 [macOS ARM64](evidence/ga-dev/delivery-state/macos.json)的代码、模型和断言摘要一致。每次 11 项检查均通过，10 个指定覆盖点可达。接受旧代和提交时丢失撤回标志两个变体均得到反例。连同前述分项共 830 项检查、56 个覆盖点、8 个负向变体，同一分项在多个宿主复测只计一次。

提取器核对授权判断调用和 SQL 更新参数的语法树。模型假设调用前的输入验证、签名、摘要相等性、有效期和目标校验正确，数据库按事务原子提交或回滚，可信状态不会被外部还原。未证明 Python 解释器、SQLite、事务落盘、签名实现或实际安装过程。

[实测](../tests/test_delivery_state.py)在两台验证宿主分别枚举 625 条四步序列，每步重新打开 SQLite，核对代号、授权类型和摘要。五类输入覆盖代号 3 和有符号 64 位上限的授权与撤回，以及上限处的同代冲突授权。另有独立的崩溃和并发测试。

## 目录发布前的授权复查

运行 `CBMC=cbmc python3 tests/delivery_proof/publication.py` 先重做代号与历史证明，再复用生成的 decision.h。[验证器](../tests/delivery_proof/publication.py)核对 Python 授权判断、重命名调用所在事务和已发布目录复核前后的检查位置。[模型](../tests/delivery_proof/publication.c)从授权已经提交开始，考虑另一决定的接受、拒绝、提交或回滚，以及目录发布前后的中断。假设撤回与授权摘要不同。

[Linux x86-64](evidence/ga-dev/delivery-state/publication-linux.json)与 [macOS ARM64](evidence/ga-dev/delivery-state/publication-macos.json)各通过 8 项检查，8 个覆盖点可达。在目标和有效期检查之外仅比较代号、省去类型和摘要比较时，模型给出同代撤回后错误发布的反例。将父目录同步失败视作发布成功的变体也给出反例。合计 838 项分项检查、64 个覆盖点、10 个负向变体。

发布模型仅覆盖一个竞争决定。授权历史的归纳证明见上节。这里以状态事务串行、私有暂存目录和禁止覆盖的原子重命名为假设。验证器核对写文件、刷新、文件同步、暂存目录同步和重命名后的目录同步调用顺序。模型将完整性检查结果、时钟、同步请求和重命名的结果作为抽象输入。在 Windows 上同一次移动请求包含写穿透标志，模型中的独立目录同步失败分支对应 Unix 路径。模型未证明操作系统、物理持久化、Python 文件操作或 SQLite 实现，实际进程故障由[恢复测试](delivery.zh-CN.md#目录发布中断后的恢复)覆盖。

## 两个 x64 交付包与求解器日志的联合复核

2026-12-12 在 Linux x86-64 裸机使用开发树重新生成证明输入。对 [Linux 与 Windows 联合报告](evidence/ga-dev/provenance/release-proofs.json)中的两个交付包逐项核对 ZIP、提交、重建报告、直接依赖清单和文件摘要。两份重建清单的 324 个输入完全一致。复核时重新生成的 Linux 和 Windows 控制器 C 文件分别与打包构建使用的文件逐字节相同。Windows 的交叉编译产物与 ZIP 中的 knix.exe 一致。Linux 控制器和引导程序也与 ZIP 一致。

合约与 ELF 入口分项从原始日志重新生成报告，工作区锁、挂载表、交付状态和目录发布分项重新执行 CBMC。运行 `python3 tests/test_proof_bundle.py` 可离线复核[原始日志压缩包](evidence/ga-dev/provenance/solver-logs.json.gz)内全部 46 份日志的 SHA-256。解压后的 JSON 以相对路径为键、日志原文为值。按日志复算为 838 项检查通过、64 个指定覆盖点可达、10 个负向变体产生预期反例。这里没有把复测次数累加到证明数量。

CI 的 release-proofs 任务读取同一次运行的两份候选包、构建文件、两套证明输入及日志。候选目录下的 linux-x64 和 windows-x64 各含一个 ZIP、rebuild.json 及 dependencies.json。项目根目录还需保留 build/knix、build/knix-bootstrap、build/knix.c、build/windows-user-mode 下的 knix.c 和 knix.exe，以及 build/formal、build/entry-proof。使用与生成日志时一致的工作树路径及受信工具链，在新的报告目录执行以下命令。

```sh
export K="$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)"
export CBMC=cbmc
mkdir -p build/verified
python3 tests/proof_release.py candidates --commit "$(git rev-parse HEAD)" --report build/verified/release-proofs.json
python3 tests/archive_solver_logs.py build/verified/release-proofs.json
```

本次本地验证对未提交的开发包显式使用 `--allow-development`。CI 不传此参数。此步骤能发现混用不同提交、生成文件或二进制的情况。仍需信任工具链、构建机和日志来源。它没有证明编译器或整个可执行文件的正确性，该步骤的范围限于 x64。Linux ARM64 的单独复验见下节。macOS 只验证入口行为。正式候选需在干净提交上重新生成和签署证据。

## Linux ARM64 的模型复验与入口测试

在 Ubuntu 24.04 ARM64 虚拟环境中，用固定版本 K 和 GCC 13.3 从同一批 324 个输入重新编译。控制器、引导程序与 Linux ARM64 开发包中的文件摘要一致。两个 Linux 架构生成的优化控制器 C 文件逐字节相同。复验脚本同时检查 ELF64、小端序和 AArch64 机器类型，并核对包内文件、重建报告、依赖清单、源码和提交。

在 Linux x86-64 上执行 CBMC，所有调用显式指定 `--arch arm64`。日志首行中的 x86_64 表示求解器宿主。每份日志另须包含 `Adding CPROVER library (arm64)`。检查范围沿用上文的函数抽取、前置条件和展开上界。复验沿用包含 Windows 对照的整套脚本，不能由此推断 Windows ARM64 支持。此次复验不包含交付事务模型，也未验证 AArch64 汇编、机器指令、内核及调度行为。Linux ARM64 物理机验收仍须单独执行。

使用上一节产生的同次运行联合报告，准备 ARM64 候选目录及其独立构建的 knix、knix-bootstrap、knix.c，执行以下命令。输出目录必须尚未创建。

```sh
python3 tests/proof_arm64.py candidates/linux-arm64 build/verified/release-proofs.json build/arm64 build/verified/linux-arm64 --commit "$(git rev-parse HEAD)"
```

本次开发包复验使用 `--allow-development`。在 [ARM64 复验报告](evidence/ga-dev/provenance/linux-arm64-proof/report.json)和 [38 份求解器日志](evidence/ga-dev/provenance/linux-arm64-proof/solver-logs.json.gz)中，819 项检查通过，46 个覆盖点可达，6 个负向变体均产生预期反例。逐项核对与 x64 对应日志中的属性、条件和判定，共 924 条记录一致。该数字包括负向程序中的其他检查结果，不能作为新增证明数。运行 `python3 tests/test_proof_arm64.py` 可离线复核。CI 还对每次生成的两份归档执行以下检查。

```sh
python3 tests/compare_solver_logs.py build/verified/release-proofs.json build/verified/linux-arm64/report.json
```

公开接口测试通过 `inspect --json` 检查合成 ELF 的判定，不执行合成文件。对 ELF 机器类型 62 和 183 分别遍历 1 至 32 个段及每一种单独可执行段的位置。入口覆盖首字节、末字节、起点前一字节、终点及另一个只读段。每个控制器应接受 2,112 例并拒绝 3,166 例。测试逐例核对退出状态、标准错误和 JSON，再对输入与预期结果计算摘要。

```sh
python3 tests/entry_matrix.py build/knix > build/entry-matrix.json
python3 tests/check_entry_matrix.py build/entry-matrix.json build/packages/rebuild.json
```

2026-12-12 在 Linux x86-64 裸机、Linux ARM64 虚拟环境、macOS ARM64 和 Windows x64 宿主上分别执行上述用例，合计 21,112 次调用。四份[入口测试结果](evidence/ga-dev/provenance/entry-matrix.json)均与各自的开发包重建记录一致。运行 `python3 tests/check_entry_matrix.py` 可校验归档。该检查不涉及并发退出或实际来宾执行。

## 十进制资源参数的归纳检查

2026-12-12 补充了原有 0 至 10 字节展开检查。三个开发构建的生成代码分别匹配联合证明与 ARM64 复验记录。Linux x64、Linux ARM64 和 Windows x64 提取的优化解析函数及其运算宏逐字节相同。另核对了七个调用点的数值范围。选项名到调用点的对应关系通过命令行用例检查。

[提取与复验脚本](../tests/decimal_proof/check.py)按摘要固定经检查的循环形状。若生成代码发生变化，需要重新审阅转换。原函数检查空输入。归纳步保留原循环的比较、更新、拒绝分支和返回值，用任意合法前缀的累积值和位置替换初值。把本次字节映射到单字节缓冲区首项，令局部终点为当前位置加一。到达循环后的标记区分了低于下界但可继续解析的前缀和必须立即拒绝的前缀。

[检查条件](../tests/decimal_proof/step.c)要求输入长度为非负有符号 64 位整数，实际切片可读，下界不超过上界，上界不超过 259290000。初始位置的累积值为零。每步结束后，仍能继续的前缀值等于十进制规格且不超过上界。下一次运算最大为 2592900009，落在无符号 32 位范围内。非数字或超上界时立即拒绝，后续数字无法消除超限。剩余长度严格减少，结束时再检查下界。由此可对任意上述长度归纳。循环切分和前缀不变量的组合由人工论证，CBMC 检查空串和单步。没有验证宿主参数长度限制、实际内存分配或整个启动流程。

首轮模型误用静态零初值，只有一个覆盖点可达，未计入结果。改用非确定局部值后，[归档报告](evidence/ga-dev/decimal/report.json)和[原始日志](evidence/ga-dev/decimal/logs.json.gz)显示两个架构各通过 89 项检查，6 个覆盖点全部可达，包括最后一个合法位置和超长前导零可达到的状态。分别改错上界、下界、数字范围，均得到对应反例。两架构复验不累加为独立性质数。

[命令行测试](../tests/decimal_proof/cli.py)在 [Linux x64](evidence/ga-dev/decimal/linux-x64.json)、[Linux ARM64 虚拟环境](evidence/ga-dev/decimal/linux-arm64.json)和 [Windows x64](evidence/ga-dev/decimal/windows-x64.json)各执行 54 例，覆盖前导 4096 个零、上下界、非法字符、空串和超长数字。合法参数进入缺失镜像分支，返回 126。非法参数返回 2 并打印用法。每个平台另用带 4096 个前导零的 5000 毫秒超时参数执行样例，核对问候语和退出码 42。

```sh
python3 tests/decimal_proof/check.py build/knix.c build/windows-user-mode/knix.c build/arm64/knix.c build/verified/release-proofs.json build/verified/linux-arm64/report.json build/verified/decimal
python3 tests/decimal_proof/cli.py build/packages decimal.json
python3 tests/test_decimal_proof.py
```

## 优化控制器中的资源选项分派

[提取脚本](../tests/grant_proof/extract.py)从优化后的 [Linux](evidence/ga-dev/grants/linux.h) 和 [Windows](evidence/ga-dev/grants/windows.h) 生成代码取出内联的七个数值选项分支、实际字符串常量、授权结构、字节比较函数及非 TinyCC 构建的 memcpy 读取函数。提取从已取得选项和值切片开始，将外层跳转到推进两个参数的位置映射成成功，跳转到回退逻辑的位置映射成失败。脚本补齐局部声明，保留各分支的字段写入和内部控制流。

[规格](../tests/grant_proof/dispatch.c)独立按字节比较选项名，规定接受的区间及唯一允许更新的字段。检查任意原始授权状态和非负有符号 64 位选项名长度。最长名称为 15 字节，模型只分配 15 字节，长度更大时要求实际分支无需读取更远的位置。输入允许不可打印字节。各字段比较不涉及结构体填充。

| 选项 | 最小值 | 最大值 | 写入字段 |
|---|---:|---:|---|
| --rlimit-nice | 0 | 40 | nice |
| --rlimit-rtprio | 0 | 99 | realtime |
| --mem-limit | 1 | 256 | mem_limit_mb |
| --max-fds | 8 | 256 | max_fds |
| --max-procs | 1 | 16 | max_procs |
| --timeout | 100 | 259290000 | timeout_ms |
| --output-limit | 1 | 64 | output_limit_mb |

解析函数按上一节的结论建模。非空纯十进制输入用数值表示，超过 UINT32_MAX 的值统一用 UINT32_MAX 表示，因为七个上界均更小。错误输入用独立的有效性位表示。传入的值切片用单个标记字节代表，检查分派器将它原样交给解析函数。该组合依赖人工核对两节间的抽象关系。分派器应对已知名称只调用一次解析器，未知名称不调用。拒绝时八个字段均不变。成功时仅目标字段按规格更新，deadline 始终不变。此处不验证外层 argv 构造、工作进程传输或执行时的资源计量。

2026-12-12 在 Linux x64 裸机执行 CBMC 6.11.0。Linux x64 和 Windows x64 生成代码采用 x86_64 位向量模型，Linux ARM64 采用 arm64 模型。Windows 验证仅涉及固定宽度整数及 64 位指针的纯计算片段，不涉及 Windows 系统 API。首次运行因 CBMC 默认对象编号空间不足而中止，调整为 12 位后从头执行。循环展开上限为 17，启用展开充分性断言及有符号、无符号溢出检查。

[报告](evidence/ga-dev/grants/report.json)与 [18 份日志](evidence/ga-dev/grants/logs.json.gz)中每个目标均通过 162 项检查，包含 CBMC 自动检查。12 个覆盖点均可达，包括七个上界被接受、非法文本、低于下限、高于上限、同长度未知名称和超长未知名称。每个目标分别引入错误字段、错误下限、忽略解析失败和拼错名称四个变体，都得到指定断言的反例。Linux 两个架构使用相同的提取代码。跨目标数字不累加为独立性质数量。

[运行用例](../tests/grant_proof/cli_grants.py)在 [Linux x64](evidence/ga-dev/grants/linux-x64.json)、[Linux ARM64 虚拟环境](evidence/ga-dev/grants/linux-arm64.json)和 [Windows x64](evidence/ga-dev/grants/windows-x64.json)各执行 24 项检查。每个名称分别改末字节、追加字节和删除末字节，均返回用法错误。先给有效超时再给 99 毫秒同样被拒绝。对请求休眠 5 秒的实际来宾，先给 10000 再给 1000 毫秒得到 124，交换顺序后得到来宾退出码 14 和预期输出。该结果说明这两种顺序下实际生效的超时不同。

```sh
python3 tests/grant_proof/check.py build/knix.c build/windows-user-mode/knix.c build/arm64/knix.c build/verified/release-proofs.json build/verified/linux-arm64/report.json build/verified/decimal/report.json build/verified/grants
python3 tests/grant_proof/cli_grants.py build/packages grants.json
python3 tests/test_grant_proof.py
```

## 共享输出配额的单次写入

[模型报告](evidence/ga-dev/output/report.json)绑定发布证明输入和 Linux ARM64 复验输入。使用 `tests/output_proof/check.py` 从生成的 C 提取 Linux 写入分支和 Windows 输出记录逻辑。Linux x64、Linux ARM64 各通过 44 项检查，Windows x64 通过 64 项检查。每个目标命中 7 个覆盖点，两个故意引入错误的变体产生预期反例，分别检验扣费和 Linux 提交长度或 Windows 记录元数据。

模型假设初始已用量在额度内。Linux 将宿主写入抽象为失败或返回不超过提交长度的字节数。Windows 抽象来宾可读性和复制操作，要求记录缓冲区地址范围可表示，每次正长度输出计入 16 字节记录头。标量模型只覆盖单次状态转移。宿主调用实现和编译器正确性仍属可信假设。

用 K v0.4.1 和 Zig 0.16.0 的 `zig cc -target <arch>-linux-musl -s` 按 static 模式构建 `tests/output_proof/quota.k`，两次构建的 [ELF 摘要](evidence/ga-dev/output/fixtures.json)一致。Linux x64 裸机、Linux ARM64 容器和 Windows x64 宿主各跑 10 个场景，其中 7 个检查输出配额，3 个检查向量表。来宾交替写 stdout 和 stderr，覆盖 1 MiB 共享额度恰好用尽、超出一字节、向量短写及边界剩余空间。`guest.py` 比对两个流的完整内容与退出码。`python3 tests/test_output_proof.py` 可离线核对包、模型、求解器日志与实测摘要。

## 向量写入的累计与短写

[向量模型报告](evidence/ga-dev/output/vector/report.json)与标量报告使用同一批控制器。运行同一验证命令时加上 `--vector` 并指定独立的输出目录。提取生成代码中已经解码出一个片段之后的处理逻辑，将循环回边标为继续，保留原有的短写跳转、错误返回和有符号加法。

初始累计有效载荷为零。假定本次调用已累计的字节数不超过共享配额已用量，已用量不超过上限。任意一步都保持这两个不等式，且仅在片段完整写出时继续。失败时若此前有进展则返回累计量，否则返回错误码。短写计入已写出的部分并结束。Linux 模型把内存读取和转交抽象为失败或至多写出请求量和 65536 字节两者中的较小值。Windows 模型限制文件描述符为 1 或 2，使用相对缓冲区偏移，检查头字段、目标偏移和载荷长度，抽象实际复制。本项只覆盖解码后的状态转移。向量表解码见下一节，复制循环终止性及输出内容本身仍在此模型范围外。

Linux x64 和 ARM64 各 37 项检查、Windows x64 共 61 项通过。每个目标覆盖 7 种路径，丢失前序累计量和短写后错误继续两种改动均触发预期反例。实测 `vector-exhausted` 将空片段、1 字节、4095 字节、空片段、1 字节放进同一次写入，验证配额耗尽后返回 4096，最后一字节未输出。

## 向量表准入与单项解码

以下为修复前的归档基线。对应提取器和来宾源码的变更前版本位于 [baseline](evidence/ga-dev/output/baseline/)，现行命令使用下节的快照实现。

[表项模型报告](evidence/ga-dev/output/table/report.json)绑定与前两项相同的生成代码。在 `tests/output_proof/check.py` 命令末尾添加 `--table`，使用独立输出目录。模型从 Linux 的 write_vectors 和 Windows 的 load_vectors 提取计数、表长度、可读范围判断及任意一个有效下标的解码路径，使用实际生成的 le64 循环读取两组各 8 字节的小端数据。Linux 两个架构各通过 66 项检查，Windows x64 通过 37 项检查。每个目标命中 7 个覆盖点。把条目上限从 1024 改为 1023、把逐字节解码移位步长从 8 改为 7，分别触发准入和字段值反例。

模型假定可读区间末端可以用 64 位无符号整数表示。表地址、可读长度、条目数、下标、地址和长度字段均为符号输入。Linux 检查表项读取位置、请求的 16 字节长度，以及短读时返回已有累计值或错误。Windows 假定表已完整复制，检查原始索引在表内和目标行内后再映射到 16 个符号字节。验证范围不含宿主访问权限实现、Windows 动态分配或多项复制期间的并发修改。

来宾测试分别覆盖空表、空地址非空表、1025 与最大无符号计数、仅第 1024 项写出 Z，以及空数据地址配合长度 2 的 63 次方。最后一个组合在修复前 Linux 开发包返回 EFAULT，在 Windows 开发包返回 EINVAL。Windows 解码时先拒绝过长片段，Linux 在读取数据时发现地址无效。原生 Linux 对照及下节修复复验均返回 EINVAL。最大表由 `quota_abi.k` 静态预留 16384 字节，避免来宾测试依赖 K 动态分配器。

## Linux 标准输出向量表快照

在 [Linux 6.8 x64 原生对照](evidence/ga-dev/output/snapshot/native.json)中，长度为 2 的 63 次方且数据地址为空时返回 EINVAL。第一项为一字节 X、第二项为上述无效长度时，调用也返回 EINVAL，标准输出为空。旧 Linux 控制器边读边写，可能在检查后续项之前产生输出。

修复仅涉及 Linux 标准输出和标准错误的 writev 路径。先将完整描述符表读入最多 16 KiB 的独立存储，短读返回 EFAULT。遍历所有长度后才向输出流提交数据，两个循环使用同一份表。数据内容仍按片段读取，宿主文件路径未包含在此项修复中。

[表项](evidence/ga-dev/output/snapshot/table/report.json)、[向量累计](evidence/ga-dev/output/snapshot/vector/report.json)和[标量](evidence/ga-dev/output/snapshot/meter/report.json)在同一份新生成的 Linux C 上分别执行 x86_64 和 arm64 模型检查，每个架构分别通过 47、37、44 项检查，每个模型命中 7 个覆盖点并识别两种错误变体。表项模型将完整快照投影到任意一个合法下标的 16 个符号字节，检查读入范围、读取长度、短读拒绝、长度上限和解码。模型未展开全部 1024 项，也未证明宿主内存复制实现。检查数量随模型变化，不用于推导安全覆盖百分比。

[Linux x64](evidence/ga-dev/output/snapshot/linux-x64.json)使用裸机本地编译，[Linux ARM64](evidence/ga-dev/output/snapshot/linux-arm64.json)使用 Zig 交叉编译并在 Ubuntu 24.04 容器执行，沿用原 ARM64 引导器。[Windows 对照](evidence/ga-dev/output/snapshot/windows-x64.json)沿用已归档的 x64 控制器。三者分别通过 10 个来宾场景。离线复核运行 `python3 tests/test_output_proof.py`。这些开发构建记录与原发布包及其长测分开，后续仍需针对修复后的交付包重新执行发布验证。

## 修复版交付包联合复验

2026 年 12 月 12 日，针对[同一源码清单](evidence/ga-dev/writev/rebuild.json)的 Linux 双架构和 Windows x64 开发交付包重新运行证明。开发包使用 `--allow-development`。验证使用 CBMC 6.11.0 及脚本中的求解配置，未执行托管 CI。离线复核命令为 `python3 tests/test_writev_release.py`。

| 报告 | 通过的检查 | 命中覆盖点 | 预期反例 |
|---|---:|---:|---:|
| [Linux 与 Windows x64 联合检查](evidence/ga-dev/writev/release-proofs.json) | 838 | 64 | 10 |
| [Linux ARM64 模型复验](evidence/ga-dev/writev/linux-arm64/report.json) | 819 | 46 | 6 |
| [十进制参数](evidence/ga-dev/writev/decimal/report.json)，每种架构 | 89 | 6 | 3 |
| [选项分派](evidence/ga-dev/writev/grants/report.json)，每个执行目标 | 162 | 12 | 4 |
| [标量配额](evidence/ga-dev/writev/output/report.json)，Linux 每架构 / Windows | 44 / 64 | 各 7 | 各 2 |
| [向量累计](evidence/ga-dev/writev/output/vector/report.json)，Linux 每架构 / Windows | 37 / 61 | 各 7 | 各 2 |
| [表项准入与解码](evidence/ga-dev/writev/output/table/report.json)，Linux 每架构 / Windows | 47 / 37 | 各 7 | 各 2 |

联合检查的 46 份日志包括交付验证。ARM64 模型复验覆盖其中 38 份，逐一比较 924 条属性结果，包含故意引入错误的负向对照。Windows 表项模型使用同一份提取代码。比较修复前后 Windows 表项日志时，共用测试代码中有 15 个源码位置移动，逐行检查原文相同并对齐行号后再比对属性及判定。各项检查范围有重叠，不加总为覆盖率。编译器正确性、宿主实现和运行时完整安全性仍在证明边界外。

## O34 联合检查点的推进规则

[证明程序](../tests/ga_checkpoint_proof.py)核对 tests/stability_pair.py 中 check_advance 的语法树，包括两种工作区、三类日志、整数类型检查、循环、比较方向和进展累计。固定结构之外的实现会停止翻译。对整数比较提取实际运算符，在无量词线性整数算术中展开六个分量。假设输入为结构完整的检查点，字节计数是非负 Python 整数，require 在条件不成立时拒绝。

记 A、B、C 为六个长度组成的向量。对以下性质的否定求解，[Linux x64 Z3 4.8.12 结果](evidence/ga-dev/ga-check/checkpoint-proof.json)均为 unsat。

1. 接受 A 到 B 恰好等价于各分量增量非负且总增量至少为 1。
2. 相同记录不能推进。
3. A 到 B、B 到 C 都能推进时，A 到 C 也能推进。
4. 连续两步被接受时，六条日志的字节总数至少增加 2。

三个错误对照均为 sat。从六个 1 出发，允许相等会接受重复记录，要求全部严格增加会拒绝仅第一个分量增至 2 的记录，反转两个比较会接受仅第一个分量降至 0 的记录。

传递性表明单独核对相邻长度可能漏掉中间记录。O34 还要对照负责人独立留存的摘要。证明没有覆盖记录内容、采集时刻、进程存活、断联期间的连续运行或真实试点。日志前缀与最终结果仍需按[执行单](ga-execution.zh-CN.md#形成审核材料)重放。

## O36/O37 试点取消判定的形式化检查

[证明程序](../tests/ga_cancellation_proof.py)解析 `tests/ga_pilot.py` 中 `check_cancellation` 的抽象语法树，核对完整控制流、输入摘要校验、`sent is None` 与标准错误摘要约束，提取原生与来宾两支的退出码常量、纳秒换算倍率、50 毫秒容差及整数比较运算符后翻译到无量词线性整数算术（`QF_LIA`）。固定结构之外的实现会立即拒绝翻译。假设 `timeout` 位于验收允许的闭区间 `[100, 259290000]` 毫秒内，且 `stderr_timeout` 蕴含 `stderr_ok`。

对以下五项性质的否定求解，[Linux x64 Z3 4.8.12 结果](evidence/ga-dev/ga-check/cancellation-proof.json)与本机 Z3 4.13.4 均为 `unsat`：

1. `native-exact`：原生模式接受当且仅当标记与标准错误有效、退出码为 `-9`、终止请求时间为整数且满足 `timeout * 10^6 <= sent <= elapsed`。
2. `guest-exact`：来宾模式（普通与独占）接受当且仅当标记有效、标准错误匹配控制器超时消息、退出码为 `124`、`kill_sent_ns` 为 `None` 且 `elapsed >= (timeout - 50) * 10^6`。
3. `native-positive-elapsed`：原生模式任何被接受的记录都满足 `sent >= 100_000_000` 且 `elapsed >= 100_000_000`。
4. `guest-positive-elapsed`：来宾模式任何被接受的记录都满足 `elapsed >= 50_000_000 > 0`，排除零或负耗时。
5. `mode-disjoint`：不存在同时满足原生与来宾取消条件的观测记录。

四个直接改写源码字节的错误对照在两版 Z3 下均为 `sat`：将原生下界 `<=` 改为 `<`（拒绝精确到点的 `sent = 100_000_000`）、反转 `sent <= elapsed`（接受晚于进程退出的终止请求）、将容差从 `50` 改为 `51` 毫秒（接受提前 51 毫秒的来宾退出）以及将退出码 `124` 改为 `125`（把退出码 `125` 误判为超时）。该证明覆盖整数域上的判定规则，不覆盖宿主内核计时器、信号送达、来宾自身输出伪造或业务数据一致性。

## Windows 工作区锁

使用 `CBMC=cbmc python3 tests/workspace_proof/windows.py build/formal/windows/controller.c` 检查 Windows 发布生成代码中内联的 `lock_root` 与 `prepare_workspace` / `run` 拒绝链。[模型驱动](../tests/workspace_proof/windows_lock.c)以符号化的目录句柄、临时缓冲有无、独占标志以及任意 `NtCreateFile` / `LockFileEx` 返回值为输入，在 CBMC 6.11.0 上通过 213 项检查并命中全部 6 个覆盖点（100.0%）：

1. 仅当已打开有效根目录句柄且临时缓冲就绪时调用一次 `NtCreateFile`，以 `OBJ_DONT_REPARSE` 相对目录句柄按 `FILE_OPEN_IF` 打开 `:knix-workspace-lock` 非目录流。
2. 仅当 `NtCreateFile` 成功且句柄非零时调用一次 `LockFileEx`，`--rw` 恒使用非阻塞共享模式（`1`），`--rw-exclusive` 恒使用非阻塞排他模式（`3`），锁区间恒为偏移 0 起 1 字节。
3. `LockFileEx` 失败时必然调用 `CloseHandle` 释放同一流句柄且不写入 `workspace.lock`，排除句柄泄漏；上层 `run` 对 `WORKSPACE_BUSY (-1)` 写出 `"workspace busy or locking unavailable"` 后恒返回 126。
4. 三个直接注入故障的变体（将排他模式改为共享 `wrong_mode`、删除失败路径 `CloseHandle` 的 `handle_leak`、将拒绝码改为 125 的 `wrong_exit`）均产生 CBMC 反例。

该证明覆盖生成代码中的流打开、锁模式、句柄清理与拒绝码路径，不覆盖 NTFS 驱动实现、跨进程竞争或宿主断电恢复；运行时对照由 `tests/windows_workspace_locks.py` 与 `tests/host_vectors.py` 在实机 NTFS 上独立检验。
