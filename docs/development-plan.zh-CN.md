# Knix 后续开发计划 · O25–O30

后续阶段见 [O31–O40 企业 GA 验收计划](enterprise-ga.zh-CN.md)。

基线为 2026-12-12 的 `verify/o24-windows-bash`（`a0db057`）。目标是交付一个可安装、可复测、明确列出兼容范围的候选版本（RC）。首批运行平台为 4 KiB 页、同架构的 Linux x86-64 和 AArch64，以及 Windows x64。macOS 交付 ELF 检查能力。生产部署资格单独评审。

2026-12-12 更新：19 项已完成。27.2 已完成 Linux x86-64 裸机和启用虚拟机监控程序的 Windows 11 真机测试，仍缺关闭硬件虚拟化的 Windows 复测和 Linux ARM64 裸机验收。27.3 独立评审待安排。

当前证据见[验收表](qualification.md)和[生产验收计划](production-qualification.zh-CN.md)。勾选表示该条目的开发与相应验证已有记录。物理机与独立评审单列，CI 不能替代。

以 [O24 的五项 CI](https://github.com/kense-labs/knix/actions/runs/48786132787) 为起点。当前分支包含 O23 与 O24，合入前复核与主线的差异。下面的工期按一名开发者估算，数值门槛是本轮建议值。硬件排期、独立审查、发现问题后的修复时间另计。

| 顺序 | 工作包 | 前置条件 | 开发人日 | 交付依据 |
|---|---|---|---:|---|
| 1 | O25 主线与测试基线 | 当前分支 | 1–2 | 合并提交、五项 CI、用例清单 |
| 2 | O26 生命周期与长稳 | O25 | 4–6 | 三平台重复运行报告和故障复现命令 |
| 2 起并行安排 | O27 发布资格 | O25，最终复核用 RC | 2–3 | 硬件记录、独立评审结论、未决项 |
| 3 | O28 性能测量与一次优化 | O25，合入优化前通过 O26 | 4–6 | 同机配对数据、正确性回归 |
| 4 | O29 Windows 真实工作流 | O25，可与 O28 独立开发 | 3–5 | Bash 文件流水线、交互终端记录 |
| 5 | O30 打包和候选验收 | O26、O28、O29 | 3–4 | 全新环境安装记录、校验和、资格表 |

## O25 · 先让每次通过都能解释

- [x] **25.1** [CI](https://github.com/kense-labs/knix/actions/runs/48924666908)  核对 `git log --oneline origin/main..HEAD` 与 `git diff --stat origin/main...HEAD`。将包含 O23 的 O24 分支作为一次合并候选，避免重复合入。若主线前移，重新验证合并结果。
- [x] **25.2** [CI](https://github.com/kense-labs/knix/actions/runs/48924666908)  在 [Linux 集成测试](../tests/integration.py) 为 Shell、coreutils、SQLite、Python、Git、GCC 各输出 PASS、FAIL 或 SKIP 和原因。检查程序路径以及实际执行结果。CI 显式安装依赖并要求这些用例通过，本地允许缺依赖时明确跳过。模拟一次缺少 SQLite，验证严格模式返回非零。
- [x] **25.3** [CI](https://github.com/kense-labs/knix/actions/runs/48924666908)  在 [CI](../.github/workflows/ci.yml) 记录提交、OS、架构、页大小和编译器版本。归档用例清单及原始性能报告，文件名包含架构和提交。失败时也上传已有报告。Windows 测试包当前只保留一天，建议改为 14 天，方便复测。
- [x] **25.4** [CI](https://github.com/kense-labs/knix/actions/runs/48924666908)  修订 [兼容性说明](compatibility.md) 的性能段落，按实际五个负载列举。以主线提交五项任务通过、两份 Linux 必测清单无跳过、Windows 三项 Bash 均通过为验收条件。

### 可立即执行的基线检查

从 Knix 根目录执行。复现 CI 时固定工具链，避免自动选用相邻的 klang 开发构建。macOS 只执行第一组。

```sh
set -eu
git status --short --branch
git log --oneline origin/main..HEAD
git diff --stat origin/main...HEAD
K=$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)
export K
make check K="$K"
```

两台 Linux 主机均用普通用户执行。需 4 KiB 页、musl-gcc、readelf、Python 3、GNU timeout 和 OpenSSL 开发包。

```sh
set -eu
K=$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)
export K
sh tests/linux_o23.sh
make snp-verify K="$K"
python3 tests/snp/revocation.py --k "$K"
```

Windows x64 从同一提交的 CI 下载 `windows-user-mode-suite`，解压至仓库根目录下的 `suite`。以下复测补充 CI 的原生准入套件，Bash 用例需要联网下载已固定摘要的 Ubuntu 文件。

```powershell
python tests/o23_lifecycle.py suite/o23-lifecycle-x86-64.elf --knix suite/knix.exe
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python tests/o24_windows_bash.py suite
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

## O26 · 先抓资源残留，再做长稳

- [x] **26.1** [CI](https://github.com/kense-labs/knix/actions/runs/48925194562)  扩展 [o23_lifecycle.py](../tests/o23_lifecycle.py)，增加可选的 `--repeat N` 和 `--report PATH`，默认保持一轮。每轮使用独立临时目录，逐项记录 maps、exit、timeout、quota 的耗时、退出码、残留检查及错误。保留 Linux 原生映射对照。失败立即退出，打印轮次与复现命令，禁止以重试覆盖失败。
- [x] **26.2** [CI](https://github.com/kense-labs/knix/actions/runs/48925194562)  在 Linux 保留 pidfd 退出断言，在 Windows 保留文件独占重开断言，另记录本轮派生进程是否退出。主动制造一次预期退出码不匹配，确认报告保留失败且子进程得到清理。
- [x] **26.3** [CI](https://github.com/kense-labs/knix/actions/runs/48925194562)  新增长驻来宾 fixture，在同一运行实例内反复打开和关闭文件、创建和回收子进程、映射和释放内存。每 100 次回到相同空闲点，在宿主采集控制器及工作进程 RSS、描述符或句柄数。分开记录跨启动残留和单实例增长。
- [x] **26.4** [1bcf175 验收记录](qualification.md#candidate-1bcf175) PR 保留快速检查。单独增加手动或夜间任务，三平台各跑 100 轮生命周期和 2 小时长驻测试。每个平台独立出报告，任务设总超时。

**通过条件**为零异常退出、零超出用例预期的超时、零孤儿进程、零写回差异。空闲句柄数须回到预热后基线。预热 10 分钟后，末 10 分钟 RSS 中位数比首个 10 分钟增长超过 10% 且超过 8 MiB 时，暂停验收并定位。先核对缓存和分配器行为，再判断是否泄漏。

## O27 · 发布资格单独记录

- [x] **27.1** [验收表](qualification.md)  新建 `docs/qualification.md`，每项记录提交、二进制 SHA-256、环境、命令、日期、证据链接、复核人和结论。状态分为通过、失败、待验证、范围外。
- [ ] **27.2** 预约 Linux 双架构裸机与关闭硬件虚拟化的 Windows x64 真机。按 [平台说明](compatibility.md) 保存环境信息，在同一候选构建上复跑准入、生命周期、Bash 和性能检查。Windows 另做真实控制台测试。
- [ ] **27.3** 由独立评审人按 [设计文档](design.md) 核对隔离假设、授权边界、资源回收和平台差异。每项发现关联修复提交与回归结果。涉及隔离的后续改动需要复核。
- [x] **27.4** [验收表](qualification.md)  OP-TEE 实体板和 SEV-SNP 外部签名证据分别登记。未验证时在发布说明中保留实验性标识，独立于首批运行平台验收。

独立评审未完成、目标平台缺少真机证据或仍有高严重度未决问题时，该平台仅提供测试候选，不声明可用于生产隔离。

## O28 · 先分离启动成本，再改一处热点

- [x] **28.1** [CI](https://github.com/kense-labs/knix/actions/runs/48925475769)  Linux 保存现有 [基准驱动](../tests/benchmark/runner.k) 的 JSON。Windows 将 PowerShell 计时逻辑提取为脚本，保存每次样本、中位数和 P95。保留 CI 快速样本，正式比较使用同机同配置、每组 31 个有效样本、三组交替运行。
- [x] **28.2** [CI](https://github.com/kense-labs/knix/actions/runs/48925475769)  对 startup、compute、compute-mem、syscall-micro、read-blocks 分别记录端到端耗时。为内存和读取负载增加单次启动内重复执行的模式，校验输出。用不同迭代次数估算每次操作的增量，避免把启动成本算成内存操作开销。
- [x] **28.3** [1bcf175 验收记录](qualification.md#candidate-1bcf175) 选择对目标应用影响最大且可复现的一处热点，单独提交优化。目标负载三组中位数的中位数改善至少 10%，其他负载同口径回退不超过 5%，且 O26 全部通过。结果落入测量噪声时保留报告，暂缓合入优化，不阻塞其他工作包。

Linux 裸机基准在已完成 O25 构建的宿主执行。每组使用独立空目录，虚拟机运行时改用 `virtual-machine` 标记。

```sh
set -eu
make benchmark K="$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
report=$(mktemp "build/bench-$(uname -m)-$(git rev-parse --short HEAD)-XXXXXX")
timeout 180s build/knix-benchmark build/knix build/benchmark-workload "$scratch" bare-metal 31 > "$report"
python3 -m json.tool "$report" >/dev/null
printf '%s\n' "$report"
```

## O29 · Windows 从 Bash 启动扩展到实际任务

- [x] **29.1** [CI](https://github.com/kense-labs/knix/actions/runs/48925194562)  复用 [O24 测试](../tests/o24_windows_bash.py) 的 Ubuntu 文件来源和摘要校验，加入最小的 cat、tr 及所需动态库。显式授权依赖，在临时工作区运行 Bash 管道、重定向、子进程退出码传播及二次启动读取。
- [x] **29.2** [CI](https://github.com/kense-labs/knix/actions/runs/48925194562)  以同一组输入在 Linux 和 Windows 上核对输出字节、退出码、文件内容和清理结果。若失败，先拆成最小回归用例，再按加载、指令、系统调用或工作区语义定位。每次修复只处理一个可复现差异。
- [x] **29.3** [1bcf175 验收记录](qualification.md#candidate-1bcf175) Windows 真机用 `--tty` 验证输入编辑、窗口缩放、Ctrl+C、前后台切换及退出后宿主终端恢复。分别记录来宾 PTY 自动化和宿主控制台证据。

自动用例连续 10 轮通过，原 O24 三项保持通过。真实控制台缺少证据时，仅标注来宾 PTY 已验证。

## O30 · 从空目录验收候选包

- [x] **30.1** [1bcf175 验收记录](qualification.md#candidate-1bcf175) 生成 Linux 双架构包（同目录包含 knix 和 knix-bootstrap）、Windows x64 包及 macOS 检查器包。附带版本、提交、依赖、SHA-256、许可说明和最小示例。确认再分发权限后才包含第三方文件。
- [x] **30.2** [1bcf175 验收记录](qualification.md#candidate-1bcf175) 在无源码和 K 编译器的干净环境解压，校验摘要。全部平台执行 ELF inspect；Windows 另执行 admit。Linux 和 Windows 另验证 hello、只读授权、工作区写回、超时退出。
- [x] **30.3** [1bcf175 验收记录](qualification.md#candidate-1bcf175) 更新中英文 README、兼容性表、已知限制及回退步骤。以同一 RC 提交复核五项 CI、长稳报告、性能报告与 O27 资格表。若候选包发生变化，重新生成摘要并复测受影响项。

首轮不扩展宿主 TCP/IP、多核调度或 macOS 来宾执行。新增需求单独评估对隔离模型和测试矩阵的影响。每完成一个工作包，在对应条目附上提交和报告链接后勾选。
