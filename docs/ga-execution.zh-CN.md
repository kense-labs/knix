# Knix 企业 GA 开发执行单

2026-12-12 工程执行版。配合[企业验收计划](enterprise-ga.zh-CN.md)使用。下面的时间是排期建议，发布取决于证据和签署。当前结论为仅限可信负载评估。

## 首发范围与分工

建议产品负责人先批准 Linux x86-64 同架构、4 KiB 页、非特权用户、可信离线批处理。数据库使用单一稳定本地目录和 --rw-exclusive，禁止多个控制器通过普通 --rw 共享写库。按[已知限制](operator-policy.zh-CN.md)声明目录锁适用范围。首发不承诺宿主联网、不可信多租户或任意 Linux 应用兼容。

自动化开发负责正常业务行为、兼容性、性能、诊断、交付和测试证据。使用自有样例和获准的脱敏数据。涉及漏洞发现、攻击性测试或规避控制的任务不纳入自动化开发。由独立评审人按组织流程提供 O35 结论，发布系统记录适用版本、范围、未结项和签署。独立评审不能由代码生成或单元测试代签。

## 起点与关键路径

[writev 构建清单](evidence/ga-dev/writev/rebuild.json)含 324 个输入。新一轮开发包共 325 项，增加 tests/fixtures/host_vectors.k，修改 src/application/guest_io.k 和 scripts/knixctl.py。该包的 Linux 控制器 c8ee50cc 与[修复前记录](evidence/ga-dev/host-vectors/before.json)一致，42 条记录中 20 条未通过。[修复后记录](evidence/ga-dev/host-vectors/after.json)中 d098cc9e 通过 42 条，包含原生对照。短摘要仅用于阅读，实际校验使用完整 SHA-256。原包长测独立保存，不能用于放行新包。

| 顺序与负责人 | 可合并交付物 | 验收与依赖 |
|---|---|---|
| A 第 1 天，产品与试点负责人 | 支持矩阵、宿主配置、许可与支持周期草案，真实离线任务和脱敏输入，签署 P99、吞吐、内存预算及恢复目标 | 写明测量环境、样本数、统计口径和退出条件。缺值标记待定并阻止放行。当天预约裸机和独立评审 |
| B 第 1–2 天，运行时维护者 | 收齐向量 I/O 修复、样例和 CI 改动，增加交付包复测，覆盖普通与独占工作区 | 从 ZIP 取控制器和引导程序，验证 42 条记录全部通过且控制器摘要匹配。复测严格应用、SQLite、Git 恢复和挂载，禁止跳过。失败保留实际输出 |
| C 第 1–3 天，发布工程 | 新增 scripts/ga_check.py、tests/test_ga_check.py 和发布工作流，复用现有审计器 | 见下方接口。普通 CI 保持短测，正式放行单独消费裸机报告。现有 FULL 只有 100 轮和 7200 秒 |
| D 冻结前，运维与测试 | 用试点任务比较原生和 Knix 的退出、输出及持久化数据。记录任务标识、版本、阶段、耗时、RSS 和恢复结果 | 覆盖正常完成、受控取消、中断恢复。来宾返回 124/125 时不得仅按数字认定平台异常。无法区分时记录未知。报告不含业务正文 |
| E B、C、D 完成后，发布负责人 | 从干净提交生成唯一 RC 和重建报告，核对工具链、SBOM、传递依赖与许可、来源及签名 | 干净检出能重建。全部正式报告绑定同一提交、目标和包摘要。确认版本、构建输入和签署范围后启动 F、G |
| F 至少连续 7 天，裸机测试负责人 | 两个独立目录分别跑普通、独占长测，保留原始日志、首个检查点、后续联合检查点和终审报告 | 两组各完成 72 小时常驻、10,000 轮、1/8/32/64 并发和 10,081 批耐久。零错写、残留、异常退出。要求联合 PASS |
| G 与 F 并行，运维、独立评审、产品 | 在单独环境复测正式包的应用矩阵、业务 SLO、既有形式化检查、离线安装、升级中断、回滚、撤回与工作区恢复。提交独立评审和支持方案 | 记录回滚基线及实测恢复时长。首发无正式 N-1 时明确演练基线与支持范围。严重及高危项关闭并独立复签。落实维护周期、联络渠道和最终审批 |

B、C 可同时开始。A 决定 D 的业务阈值。冻结后修改运行文件或包时生成新 RC，重跑对应验收，禁止拼接跨包记录。F 中断后保留现场，在新目录重新计时。证据缺失或不一致保持暂停。业务预算未通过时先按启动、执行、写回和退出分段测量，再优化占比最高的部分并在同机复测。

## 当前执行情况

[验收结果与复算](ga-results.zh-CN.md)记录 Linux x64 裸机包、不同编译环境的 x64 包、ARM64 容器、Windows 及 macOS 的实际结果。新的开发包从 df66ba6 的未提交工作树构建，正式包必须重新验收。以下命令在 Knix 根目录执行。正式验收需使用干净提交和该提交生成的交付包。开发演练给支持该选项的命令追加 --development。发布判定没有此选项。

## 验收准备

在已安装 Python 3.10 以上、psutil、OpenSSH、GCC、musl-gcc 及[严格应用依赖](development-plan.zh-CN.md)的 4 KiB 页 Linux x64 裸机上，用非特权账号运行。PKG 为仅含一个候选 ZIP、.zip.sha256、rebuild.json、dependencies.json 的目录。PREVIOUS 为已核对的上一版本包目录，需有不同的提交。OUT 使用全新目录。不要在正在计时的构建目录运行重建或覆盖文件。

```sh
set -eu
SHA=$(git rev-parse HEAD)
export K=$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)
mkdir "$OUT"
# 已有经核对的 PKG 时，跳过以下两行。
PKG="$OUT/linux-x64"
python3 scripts/ga_candidate.py "$PKG" --commit "$SHA"
mkdir "$OUT/fixtures"
for item in host_vectors:host-vectors o23_lifecycle:lifecycle concurrent:concurrent
do
  link=static
  if [ "$item" = concurrent:concurrent ]; then link=; fi
  CC=musl-gcc python3 tests/fixtures/build.py "tests/fixtures/${item%:*}.k" "$OUT/fixtures/${item#*:}.elf" $link
done
python3 scripts/ga_reproduce.py "$PKG" "$OUT/reproduction.json" --commit "$SHA"
python3 scripts/ga_dependencies.py "$PKG" "$OUT/host" --commit "$SHA"
python3 tests/package_vectors.py "$PKG"/*.zip "$PKG/rebuild.json" "$OUT/fixtures/host-vectors.elf" "$OUT/package-vectors.json" --target linux-x64 --commit "$SHA"
python3 tests/ga_runtime.py "$PKG" "$PREVIOUS" "$OUT/runtime" --commit "$SHA"
python3 scripts/ga_stability.py --package "$PKG" --fixtures "$OUT/fixtures" --out "$OUT/smoke" --commit "$SHA" --smoke
python3 scripts/ga_preflight.py "$OUT" --package "$PKG" --commit "$SHA" --out "$OUT/preflight.json"
```

建议在启动七天测试前执行最后一行预检。它离线读取上述目录，核对 ZIP、重建记录、Git 输入、依赖和运行记录，再按原始日志复算两种工作区的短测。若工具和候选分开检出，追加 --source 指向经过独立确认的候选 Git 目录。工具仅在全部核对成功后新建 preflight.json，输出路径须未使用。出现不匹配时保留失败材料，核对来源和运行记录后再启动长测。输出 SMOKE_ONLY 不能用作正式长测、试点、形式化验证或批准记录。最终 ga_collect.py 从原始文件重新执行共用的检查，不依赖这份预检摘要。

ga_candidate.py 在非特权 Linux x64 或 ARM64 主机上生成未签署包。输出目录的父目录必须存在，输出目录本身必须尚不存在。脚本核对完整 HEAD 与工作树状态，通过本地克隆独立检出该提交，在临时目录中使用固定版本的 K 构建、复打包、重建、生成依赖清单并运行包冒烟测试。通过后才把整个目录移至指定位置。该命令不创建提交、标签或审批记录。正式验收前由发布负责人核对提交来源与版本。独立检出本身不能证明来源已获批准。

O38 独立读取受信任 Git 仓库的 HEAD 和提交树，逐一核对重建记录中的文件集合与 SHA-256。收集、生成签署清单和最终判定时都执行此检查。默认使用脚本所在的项目目录，也可以给 ga_collect.py、ga_manifest.py 和 ga_check.py 传入 --source 指定独立的受信任检出。其 HEAD 必须等于候选提交。离线环境须预先备齐提交、树和构建输入对象。请从发布负责人确认的仓库提供这些对象，不从待审核材料中选择仓库。单独核对时执行以下命令。

```sh
python3 scripts/ga_source.py "$PKG/rebuild.json" --source "$PWD"
```

此检查直接读取 Git 对象。它不检查本地未提交内容，构建时仍需使用干净检出。若构建文件范围变化，同时更新 rebuild.py 的快照范围和 ga_source.py 的输入规则，重跑构建与复核。

建议在独立的干净检出中执行 ga_reproduce.py。它重编译后再次调用打包器，要求 ZIP、SBOM 和完整重建记录逐字节相同，再把 reproduction.json 放入 OUT。OUT、PKG 及编译器缓存放在工作树外或 Git 忽略的目录内，避免生成物改变版本标识。正式包的提交必须等于当前 HEAD。

在 Ubuntu 24.04 amd64 上复现 GCC 13.3.0-6ubuntu2~24.04.2 时，可追加 `--gcc-debs /var/cache/apt/archives`。离线目录需有同一版本的 gcc-13-x86-64-linux-gnu、cpp-13-x86-64-linux-gnu 和 libgcc-13-dev 三个 amd64 包。脚本按固定 SHA-256 校验，在临时目录解包，只对本次编译生效。其他工具、系统头文件、链接器及库仍由构建机提供。若无法复现，保留原包及工具版本差异。禁止编辑已有重建报告来匹配新工具。

ga_dependencies.py 在验收裸机上采集 Linux 控制器、引导程序、Python 运维工具和原生扩展的依赖记录。本轮采集器适配 Ubuntu amd64 的 dpkg、glibc 和 /usr/bin/python3。验收其他发行版前需补充对应的宿主证据采集与校验。O38 同时校验依赖闭包、运行文件摘要、包版本、版权文件和交付签名。host 目录需保留 linux-host.json、operator-ubuntu.json、operator-elf.json 和 operator-sources.json。最后一份记录 Python 源码模块的路径、软件包、SHA-256 及按内容摘要去重的版权文本。已有三份旧报告时，使用原包在同一验收环境重新采集到新目录，核对一致后再收集。实际许可条款和支持范围仍需负责人审核。

ga_runtime.py 用临时安装目录执行诊断、策略、5,278 个入口位置用例、99 次挂载、离线交付、跨版本回滚、严格应用及 Git 和 SQLite 恢复。运行日志逐项记录摘要。任一退出异常或应用跳过都停止。smoke 使用两轮生命周期、30 秒常驻、四档并发与耐久预检，对两组原始日志复算工作区模式、输入摘要、完成标志及测量值，结果只允许标为 SMOKE_ONLY。

O32 和 O33 由 ga_runtime.py 调用 diagnostics.py 与 operator_policy.py 的 --evidence 模式生成。O32.log 保存控制器摘要、运行时版本、宿主能力、两种 ELF 样例的检查结果及文件缺失与格式错误两种结果。O33.log 保存运维工具摘要、按名称记录的 30 项无效策略和 3 项报告目录失败结果，以及 9 份脱敏运行报告。每次读取 diagnostics.zip 时核对唯一成员 report.json 与同目录报告逐字节一致，保存该成员的摘要。离线复核按相同编码重算成员摘要，核对报告字段、运行编号、时长、控制器与引导程序及示例镜像的身份、策略摘要关系和变更字段。原始 ZIP 在临时目录，离线复核无法核验归档容器本身。

正式 Linux x64 收集、清单生成及签名复核均要求上述结构化日志。旧版仅记录通过提示的日志保留作历史对照，重新使用当前驱动运行后方可送审。运行时版本来自 version --json，交付版本由清单中的完整提交与 ZIP 身份确定。控制器阶段的 124、126 在这组测试中要求标为 unknown，不能从退出数字单独推断原因。

O39 用临时目录模拟并排安装。子进程分别在切换前和切换后退出。审查时核对五次探测的活动版本依次为旧、旧、旧、新、旧，配置与持久化数据恢复一致，改动后的目录独立保留至测试结束。审批报告的 rollback_ns 为工作区移出至旧版验证成功的实测纳秒数。此值和 O37 的业务恢复时间单独记录。可用以下命令单独复测切换行为。正式验收请使用 ga_runtime.py 完整输出。

```sh
python3 tests/rollback.py "$PREVIOUS" "$PKG"
```

## 持续运行与复核

在能跨会话保持运行的测试环境启动第一条命令。脚本独立解包到 standard 和 exclusive，预检后并行运行六个任务。第二条命令在首份 pair-initial.json 生成且已有后续样本时从另一终端执行。正式收集需要至少一份首尾之间的联合检查点。--save 写入新文件，多次复核时按时序为各历史检查点追加 --previous 文件。--archive 把本次检查的 pair.json 和对应长度的两组压缩日志保存到新目录，供离线复核。下次执行可追加 --previous "$OUT/progress-001/pair.json"。对首个检查点另作独立留存。

```sh
python3 scripts/ga_stability.py --package "$PKG" --fixtures "$OUT/fixtures" --out "$OUT/evidence" --commit "$SHA"
python3 scripts/ga_progress.py "$OUT/evidence" --commit "$SHA" --archive "$OUT/progress-001"
```

ga_progress.py 重放原始日志并核对 Linux 驱动和未完成任务的 PID、父子关系及命令。PREFIX_ONLY 仅代表检查时已写入的部分。最终重算每个模式的 72 小时、10,000 轮、四档并发与全部 10,081 批耐久。完成时验证 pair-final.json。若观测期间日志正写入，可重试观测。不得仅因一次观测失败而重启测试。

进度工具与 O34 共用检查点顺序规则。对相邻两次观测，普通、独占各自的生命周期、常驻、耐久六条日志都不能缩短，至少一条须增长。历史检查点重复、倒序或启动记录与两份锚点不一致时立即拒绝。只读查询可看到与上次相同的进度。使用 --save 或 --archive 时若没有新样本，请等下一次采样后重试。归档在临时目录核对两种模式的日志摘要，完整后再移至新目录，已有目录保留。

进度和 O34 最终报告中的 resident_rss 分模式列出控制器与工作进程的空闲句柄数、首末窗口样本数、RSS 中位数和变化字节数。常驻满 30 分钟的测试使用 600 秒预热与窗口，短于 30 分钟按计划时长的四分之一计算。正式 72 小时测试使用第 10 至 20 分钟和末十分钟。进度复核以最新样本作为临时末端，窗口不足时不报中位数。RSS 增长同时严格超过 8 MiB 与基线的 10% 才触发拒绝。判定使用两倍中位数和整数交叉相乘，避免边界取整。实际采样间隔和样本完整性仍须独立核对。

### 测试机离线时复核检查点

测试开始后将 pair-initial.json、原包目录及两份测试程序独立留存。后续每次将 --archive 生成的整个目录复制到另一台机器。离线复核在包含验证脚本和测试依赖的检出目录运行，无需执行候选包。以下示例核对第二次归档，第一次归档作为历史检查点。核对首次归档时省略 --previous 和 --prior-replay，多次归档时按时间顺序重复该参数。旧检查点只需要 pair.json，最新目录须有 pair.json、standard.json.gz、exclusive.json.gz。开发包另加 --development。

```sh
python3 scripts/ga_archive.py "$OUT/progress-002" --package "$PKG" --fixtures "$OUT/fixtures" \
  --commit "$SHA" --initial "$OUT/evidence/pair-initial.json" \
  --previous "$OUT/progress-001/pair.json" --prior-replay "$OUT/offline-001.json" --out "$OUT/offline-002.json"
```

该命令核对 ZIP、重建记录、依赖清单和两个测试程序的摘要，逐个重放已提供的历史前缀和最新日志。输出路径须尚未使用。checkpoint_sha256 按输入顺序列出首份记录、各中间记录和本次记录的规范化摘要。从第二次归档开始，用 --prior-replay 指定上一次独立留存的离线报告。工具核对包、平台、提交、程序摘要和完整有序的历史摘要，要求本次恰好追加一个检查点。上次报告必须对应 PREFIX_ONLY。该参数无法验证上次报告的来源，需独立保管。省略时只能验证所提供的记录，复核者应与独立清单核对是否漏交。OFFLINE_REPLAY 只说明归档可重放，source_status 记录归档当时的状态。该工具无法确认当前进程、断联期间是否持续运行或宿主机是否重启。恢复连接后，先用 ga_progress.py 对原目录和历史记录进行在线核对。正式 O34 仍需原始日志、首尾检查点、中间检查点及负责人复核。

## 试点与性能

tests/ga_pilot.py 适用于受信任的确定性、单任务离线应用。它会在宿主直接运行同一程序。仅使用批准的输入。每次从干净目录复制数据，轮换原生、普通和独占三种模式，比较退出、标准输出和全目录内容摘要。interrupt 需在未提交状态落盘后创建 dirty.ready 并等候取消。recover 负责核对原有数据并做第一次恢复写入。试点方需在运行前提供独立确认的 EXPECTED 文件。验收会核对试点编号、可执行文件、数据集和运行配置摘要，再逐次比对正常与恢复阶段的标准输出及工作区。原生与来宾一起产生错误结果时也会拒绝。试点负责人须审核预期结果的来源、样本量、允许的只读库目录与测量环境。

[预期文件示例](evidence/ga-dev/ga-check/linux-x64/expectations.json)仅含编号和摘要。image 和两个 stdout 取原始字节的 SHA-256。dataset 和两个 workspace 使用 tests/ga_pilot.py 中的 contents 函数计算，包含子目录和文件内容。spec_sha256 采用同一模块的 fingerprint 函数对配置 JSON 排序和紧凑编码后计算。请从独立的正确结果生成这些值，保留试点方的原始审批记录，不得用本次实测结果反填。原始数据和运行参数不随审核材料交付。

```sh
python3 tests/ga_pilot.py "$SPEC" "$PKG" "$OUT/pilot" --samples "$SAMPLES" --expectations "$EXPECTED"
```

Linux x64 试点结束后可立即独立复算。EXPECTED 指向测量前单独留存的参考摘要。复核端需要原始 ZIP、重建记录、依赖清单以及试点目录里的 pilot.json、measurements.json 和 expectations.json，无需原始业务数据。输出路径必须尚未使用。

```sh
python3 scripts/ga_pilot_review.py "$OUT/pilot" --package "$PKG" --commit "$SHA" --reference "$EXPECTED" --out "$OUT/pilot-review.json"
```

默认输出 MEASURED_ONLY。metrics 中各模式的串行吞吐为 jobs 乘以 10 亿再除以 wall_ns，分位耗时单位为纳秒。若已有独立批准的阈值，追加 `--slo "$SLO"` 并指定新的输出路径。SLO 文件须含 samples、max_p99_ns、min_jobs_sec、max_rss_bytes、max_recovery_ms，格式与 O37 相同。复核使用同一套计算函数，普通和独占模式均满足阈值时输出 LIMITS_MET。参考摘要、包身份、恢复输入、测量汇总或阈值检查失败均返回非零，且不生成新报告。报告中的摘要用于复核内容，不能证明参考来源和阈值已获授权。O36、O37 仍需独立复核原始材料并签署。

仓库提供 tests/pilot_ledger.py 演练。把该文件和由 seq 1 128 生成的 data 放入独立样本目录，spec 的 data 填写该目录的绝对路径。仅保留宿主存在的库目录。工程演示的 pilot_id 以 engineering- 开头，不能用于 O36 放行。仅对下方工程样例，在测量之前执行 `python3 tests/pilot_ledger_reference.py "$SPEC" "$EXPECTED"` 生成参考摘要。

```json
{
  "pilot_id": "engineering-sqlite-demo",
  "image": "/usr/bin/python3",
  "data": "/path/to/demo",
  "libraries": ["/usr", "/lib", "/lib64"],
  "timeout_ms": 30000,
  "cancel_ms": 3000,
  "run": ["-I", "-B", "pilot_ledger.py", "run"],
  "interrupt": ["-I", "-B", "pilot_ledger.py", "interrupt"],
  "recover": ["-I", "-B", "pilot_ledger.py", "recover"]
}
```

在 Linux 测试机上可用 `python3 tests/ga_pilot_smoke.py "$PKG"` 运行独立的工程短测，包含正常运行、取消恢复、错误预期拒绝及来宾主动返回 124 或 125 的对照。短测不会创建正式业务证据。

上述工程账本只用标准库，可用 `python3 tests/ga_pilot_smoke.py "$PKG" --no-site` 测试在正常执行、中断、恢复和退出码对照中使用 Python -S。该选项跳过 site 初始化，可能改变包搜索路径。默认参数保持不变，依赖第三方库、虚拟环境或启动钩子的任务须单独核对。若要完整测量，在工程配置的 run、interrupt 和 recover 三组参数中均在 -B 后插入 -S，重新生成独立参考后运行 ga_pilot.py。两份配置分别使用全新输出目录。

为区分解释器启动、导入和完整账本的耗时，可对默认工程配置运行以下命令。SPEC 必须是项目自有 128 行示例的默认配置。执行前检查样本、库目录及 Python 路径。命令会在原生、普通和独占三种模式直接运行该示例。

```sh
python3 tests/benchmark/ledger_startup.py "$SPEC" "$PKG" "$OUT/startup"
```

测试共 101 轮，每轮轮换模式与任务顺序，交替先运行默认配置或 -S。每个任务均在新工作区启动独立进程，使用相同的超时和 RSS 采样方式。events.jsonl 记录 1818 次启动，summary.json 按模式和任务列出 P50、P95、P99、配对节省纳秒数中位值和更快的配对数。三类任务是独立对照，分位数之差不能直接用作单个函数的耗时。工程对照不替代中断恢复或业务验收。

进一步测量 Linux x64 控制器内部阶段时，使用独立诊断目录。BUILD 为生成原包的 Linux 构建目录，VERIFIED 内有同次发布模型的 release-proofs.json。该工具按固定生成代码的 SHA-256 和行标记插入计时点，仅适配此次验证的版本。不同代码须重新核对插入位置。保留原包，勿将诊断版放入候选或长测目录。

```sh
python3 tests/benchmark/build_linux_timing.py "$BUILD" "$VERIFIED/release-proofs.json" "$OUT/timed"
python3 tests/benchmark/linux_timing.py "$PKG" "$OUT/timed" "$SPEC" "$OUT/phases"
```

使用上文默认工程 SPEC，测试内部对空解释器和账本统一追加 -S。输出 events.jsonl 与 summary.json。各阶段键表示其起点，下一计时点为终点。before_main 和 return 分别包含宿主启动与最后回收，dispatch 包含执行及等待。复核时同时比较 package 与 timed 全程差异。

细分启动和执行循环时，构建诊断程序的命令追加 --detail。Linux ARM64 使用本机的 BUILD、PKG 及 "$VERIFIED/linux-arm64/report.json" 作为对应证明。首次运行前分别准备独立参考。不同架构的输出目录分开保留。详细模式按每次启动累计 next 调用耗时，再从 dispatch 时长扣除该值。events 为调用次数，其他分位数以纳秒计。诊断代码写出一行计时数据，完整任务时长包含输出和回收时间。

正式验收使用试点报告版本 5。收集、清单生成、O36 和 O37 复核都要求这一版本。历史版本 3 和 4 可离线复算历史结果，缺少中断证据时须重跑，不应补填。运行前计算 input_workspace，正常与中断任务必须从已批准的数据集开始。恢复前重新计算工作区摘要，须等于中断结束时的 workspace。计时不含这两次目录读取。

版本 5 为各次调用保存标准错误摘要。正常任务与恢复必须零退出且标准错误为空。中断记录另含 dirty.ready 的 marker_sha256。原生任务保存启动到发出终止请求前的纳秒数 kill_sent_ns，要求已到截止时间、请求不晚于结束且退出码为 -9。两种 Knix 模式的该字段为 null，要求退出码 124、标准错误摘要符合控制器超时消息、历时不早于截止前 50 毫秒。此判定适用于已审核的可信任务，诊断文本和退出码无法独立证明消息来自控制器。遇到应用也会输出相同诊断的情况，须记录原因未知，暂停试点签署。摘要只能核对记录之间的一致性，试点负责人仍需确认应用在创建标记前确实进入未提交状态。

P99 取向上取整的样本秩，吞吐按串行正常任务数除以累计任务耗时计算。试点报告自版本 4 起从启动前开始计时，优先用 Linux pidfd 等待进程退出，无法使用时以 waitid 观测。独立线程每次读取进程树 RSS 后等待约 2 毫秒。RSS 取各次常驻量之和的最大值，可能漏掉瞬时峰值或重复计算共享页。回收采样线程的时间不计入任务耗时。O37 报告给出计时方式、最少 RSS 样本数和本地枚举失败后改用 psutil 的次数。同一试点不得混用两种退出计时方式。历史版本 3 保留为 inline，采用同步采样，两代测量应分别解释。恢复时间为取消后单次恢复调用的耗时，向上取整到毫秒。O37 同时从 O34 的最终报告核对普通和独占两份并发原始日志及其摘要。concurrency_fixture 按 1、8、32、64 并发列出整批时长、每秒任务数、相对单实例的吞吐和时长倍数、全部就绪时的 RSS 合计、写回与退出时长。该测试每档一批，使用固定的 concurrent.elf，不能代表客户任务的 P99 或并发容量。新版驱动记录工作区创建及进程启动总耗时 launch_seconds、其中创建进程的 spawn_seconds、等待就绪文件的 waiting_seconds 和采样的 sampling_seconds。进程启动和任务执行可能重叠。旧记录没有这些字段，不做推算。工作区的重复测量可用 tests/benchmark/workspace.py 和 tests/benchmark/audit_workspace.py 的 --packages 选项复核。

使用以下命令复算 ga_progress.py --archive 留存的检查点。输出保留 source_status，PREFIX_ONLY 只能用于观测。正式判定需要完整的 pair-final.json 和对应的原始记录。

```sh
python3 scripts/ga_scaling.py "$OUT/progress-001" "$PKG/dependencies.json"
```

吞吐下限可用每秒任务数的正整数，也可用正整数之比。例如 `"min_jobs_sec": {"jobs": 1, "seconds": 3}` 表示平均每 3 秒至少 1 个任务。脚本以整数交叉相乘核对边界，不接受浮点近似。采用比值时，需将 release-proofs 生成的 rate-proof.json 随 slo-proof.json 一并交付。ga_collect.py 会自动复制，ga_manifest.py 和 O37 均校验该证明。数值由试点方批准，示例不作为默认值。

### 复验试点采集器的内存占用

在非特权 Linux 测试环境安装 psutil，使用同一交付包分别在基线与当前工具目录执行以下命令。每次选择不同的输出路径。基线为演练提交 222c371c9809 的 tests/ga_pilot.py，两个目录使用相同版本的 benchmark 脚本。

```sh
python3 tests/benchmark/pilot_output.py "$PKG" "$OUT/collector.json"
```

三种模式各写出 3 MiB 加 17 字节，再让原生程序写出 64 MiB 加 17 字节。脚本核对二进制输出、空标准错误和工作区不变。collector_peak_traced_bytes 统计采集器执行期间 tracemalloc 跟踪的 Python 分配峰值，不计入 O37。输出仍暂存于磁盘，须预留临时空间。另在 20 个新解释器中各测一次原生短任务，native_cold_rss_samples 为每次成功采集的 RSS 样本数。这里的零表示没采到样本，正式试点遇到这种情况会停止。

### 单独复验采样开销

在 Linux 测试目录内准备同一个包解出的 knix、knix-bootstrap 和对应的 concurrent.elf，BUILD 指向该目录，FIXTURE_SHA256 取已核对的来宾文件摘要。输出路径须未使用。执行前确保主机能承担 64 并发。删除 --build 及其参数可离线复算原始记录。

```sh
python3 tests/benchmark/launch_sampling.py "$PKG/dependencies.json" "$FIXTURE_SHA256" "$OUT/sampling.jsonl" --build "$BUILD"
```

首轮在任务就绪后比较两种枚举方式获得的进程集合，之后六轮交替测试。任意一批退出超时、回收失败、采样回退或集合不同均使这组对照实验失败。测试不会修改正在运行的长测。

## 复核形式化证据

在与候选包一致的源码目录中，CANDIDATES 下分别放置 linux-x64、linux-arm64、windows-x64 三个候选目录。VERIFIED 指向 release-proofs 工作流生成的 verified 目录。上传前 CI 执行以下复核，同一命令也可离线运行。

```sh
python3 scripts/ga_proofs.py "$CANDIDATES" "$VERIFIED" --commit "$SHA"
```

命令读取三个 ZIP、重建记录与依赖清单，对照候选 Git 提交、当前构建输入、各目标的运行文件和模型绑定，重算归档中的 CBMC 结果及 SLO 算术证明记录。任意目标缺失、换包、部分归档或结果不符都将终止。成功时输出三个包的身份信息。离线复核不重新运行求解器，不能代替独立评审和实机测试。

工具与候选分开检出时，用 --source 指向独立确认的候选 Git 仓库。该仓库 HEAD 必须匹配 --commit，工具目录的构建输入也须与候选一致。若要移交精简的证明目录，可运行以下命令。目标目录须尚未创建。

```sh
python3 scripts/ga_proofs.py "$CANDIDATES" "$VERIFIED" --commit "$SHA" --source "$SOURCE" --export "$OUT/verified"
```

工具按清单复制模型报告、压缩求解日志和算术证明，在临时目录复算通过后才生成目标目录。输出不含 ZIP、生成的 C 文件和编译中间产物。接收方另备三个候选目录和源码，将 VERIFIED 指向导出的目录后按上文复核。使用比值吞吐门槛时应确认目录含 rate-proof.json。

## 形成审核材料

1. 长测完成后将 release-proofs 工作流的 verified 目录路径设为 VERIFIED。保留 OUT 下的 reproduction.json、host、evidence、runtime、pilot、fixtures 和 package-vectors.json。运行下方收集命令。它复制指定的运行文件、测试数据摘要与日志，复核运行日志、应用矩阵、升级回滚及恢复记录，重算配对长测、试点结果、向量与发布模型，校验通过后才创建 review 目录。工具不会复制原始业务数据目录、信任配置或签名私钥。负责人仍需审查日志内容并单独保留完整 CI 原始输出。

```sh
PRIOR="$OUT/offline-001.json"
python3 scripts/ga_collect.py "$OUT" "$VERIFIED" "$OUT/review" --commit "$SHA" \
  --previous "$OUT/progress-001/pair.json" --prior-replay "$PRIOR"
```

O34 将中间检查点按传入顺序保存至 pair-history.json，纳入 rc.json 的文件摘要。多份记录依次追加 --previous，首份 pair-initial.json 和末份 pair-final.json 由程序读取，不传给该选项。收集、生成清单及审核三个阶段都会检查顺序和各日志前缀摘要，并从原始日志重新计算每份检查点。相邻记录须有进展，已完成的任务可以保持原长度。测试负责人须独立保存现场归档及采集时间，复查交付材料是否包含全部留存检查点。仅凭最终日志无法证明中间记录的实际采集时间。

示例假定只有一次中间归档。PRIOR 指向测试负责人独立留存的最后一次 PREFIX_ONLY 离线复核报告。若有两次归档，传入两次 --previous 并将 PRIOR 指向 offline-002.json。收集及生成草案时用 --prior-replay 核对平台、提交、包、测试程序与完整历史。报告不随 review 自动复制，复核方应从测试负责人处独立取得。

O34.json 的 checkpoint_sha256 依次包含首份和每份中间记录按 delivery.encode 规范化后的 SHA-256。末份 pair-final.json 由清单单独绑定，不列入此数组。使用 --prior-replay 时草案预填该数组，检查项仍为 PENDING。没有离线报告时可省略此选项，草案数组为空，测试负责人须根据独立保存的现场记录填写。旧草案缺少该字段时需要补充并重新签署。生成清单和签署后复核均逐项比较，缺失、漏项或顺序不同会阻止放行。若现场记录和提交的数组同时不完整，工具无法自行发现遗漏。

O34 还需 verified 中的 resident-proof.json，与 slo-proof.json 使用同一 Z3 可执行文件。可用以下命令重新求解，目标文件须不存在。离线复核会从当前 Python 实现重建查询，核对源文件、求解器、查询摘要和预期结论。

```sh
python3 tests/ga_resident_proof.py "$VERIFIED/resident-proof.json" --z3 "$Z3"
python3 tests/ga_checkpoint_proof.py "$VERIFIED/checkpoint-proof.json" --z3 "$Z3"
python3 tests/ga_cancellation_proof.py "$VERIFIED/cancellation-proof.json" --z3 "$Z3"
```

新版 release-proofs 同时生成 [checkpoint-proof.json](formal-verification.zh-CN.md#o34-联合检查点的推进规则) 与 [cancellation-proof.json](formal-verification.zh-CN.md#o36o37-试点取消判定的形式化检查)。导出、收集和生成清单时会核对随附的报告（收集阶段同时校验随附的 `rate-proof.json`，生成清单前同时校验 `slo-proof.json`）。签署清单包含对应文件时，O34 和 O36 分别校验其文件摘要、源码和求解器身份、查询及结果。历史清单可继续复核，O34 的 `checkpoint_proof` 或 O36 的 `cancellation_proof` 为 `false` 表示未包含对应证明。离线核对不会自动重新调用求解器。

O35 会重放 verified 中的 x64 发布模型、文件向量、ARM64 对照，以及 decimal、grants、output、output/vector 和 output/table 五组补充证明。保留各目录的 report.json 和对应压缩日志。检查器对照[已记录的模型](evidence/ga-dev/ga-check/extended/)复核每一条性质、覆盖结果和预期反例，并核对测试代码与生成代码摘要。模型或测试代码变化时需重新生成和复核基线。生成 rc.json 和签名后复核都会重放这些结果。另须完成[独立评审交接](#独立评审交接)。

O37 还需要 verified 中的 slo-proof.json。使用 Z3 的环境可执行 `python3 tests/ga_arithmetic_proof.py "$VERIFIED/slo-proof.json"` 生成。该命令要求新输出路径。离线审核重新生成查询、检查摘要及判定并复算三组反例。需要重新求解时，在另一目录运行同一命令。

2. 按[交付流程](delivery.zh-CN.md)在 review 目录加入 delivery.json 及 delivery.json.sig。验签使用独立管理的公钥。
3. 在下方命令组中先执行带 --draft 的命令。角色清单初始值均为 PENDING。各负责人确认后填写 PASS，另附对应 O 编号的 .log。O32、O33、O39 沿用验收工具生成的原始日志，不要编辑。O31、O40 按下方[产品确认](#产品确认)填写，O36 和 O37 使用同一真实试点编号，O39 从独立核对过的上一版本清单填写 previous_commit、previous_zip_sha256 和 previous_controller，分别对应完整提交、旧 ZIP 摘要和旧控制器摘要。核对 runtime.json 与 O39.log 中的实测值。旧格式缺少包身份或切换证据时需重新演练，不可手工补写。slo.json 的 samples、max_p99_ns、max_rss_bytes、max_recovery_ms 均为已批准的正整数。min_jobs_sec 按前文的整数或比值填写。
4. 第二条命令生成精确到文件字节的 rc.json。各方独立核对后，通过 SSH 签名命名空间 knix-ga 对同一份 rc.json 原始字节签名，文件名按角色保存为 product.sig、runtime.sig、test.sig、review.sig、pilot.sig、performance.sig、release.sig、operations.sig。review 必须由独立签署人完成。禁止将签署私钥放入证据目录。
5. 最后一条命令重放检查。TRUST 目录包含 allowed_signers（身份为 knix- 加角色）、delivery_signers（身份 knix-release）及 min-generation（交付最低代次）。只从受控渠道提供信任配置。审查人员负责核对业务真实性、支持承诺、独立性和许可。工具无法代替这些判断。

```sh
python3 scripts/ga_manifest.py "$OUT/review" --commit "$SHA" --draft --prior-replay "$PRIOR"
python3 scripts/ga_manifest.py "$OUT/review" --commit "$SHA" --prior-replay "$PRIOR"
python3 scripts/ga_check.py --manifest "$OUT/review/rc.json" --evidence "$OUT/review" --trust "$TRUST" --commit "$SHA" --out "$OUT/decision.json"
```

[手动工作流](../.github/workflows/ga.yml)接收包含 knix-ga-linux-x64 工件的运行编号。工件根目录与 review 内容一致。在 ga-review 环境配置 KNIX_GA_SIGNERS、KNIX_DELIVERY_SIGNERS 和 KNIX_MIN_GENERATION。结果只会是 HOLD 或 READY_FOR_APPROVAL，不执行发布。可用 python3 tests/test_ga_check.py 验证合成的正反例，python3 tests/test_ga_evidence.py 复算本轮开发证据。

### 独立评审交接

按[交接清单](qualification.md#independent-review-handoff)向独立评审人提供完整提交、包清单、设计与兼容性边界、模型的可信假设、适用范围和负面用例日志。独立评审人核对每项结论，在候选树外保留原始决定，交付脱敏 O35.log 和 [O35.json](evidence/ga-dev/ga-check/rehearsal/review-draft/O35.json)。草案的 binding 固定提交及包摘要，target 为 linux-x64。review_ref 填写可复核的外部决定编号。findings 初始为 null，评审结束并确认没有发现项后才可填空数组。

每项记录包含唯一 id、target、severity、owner_ref、fix_commit、retest 和 disposition。编号与责任人均用脱敏引用。以下规则适用于当前 Linux x64 审核工具。

| 评审决定 | 适用级别 | 记录条件 |
|---|---|---|
| closed | critical、high、medium、low | fix_commit 为候选提交或其祖先的完整 40 位 Git 提交，retest 为 PASS，原始复测结果由评审人核对 |
| accepted | medium、low | 评审决定中有明确接受依据，fix_commit 和 retest 均为 null，仍计入接受的剩余风险 |

未处置项保持 HOLD。独立评审人复查每项修复在最终包中仍生效，核对未结项与适用平台，再确认三项 checks。签署和复核使用含修复历史的可信检出，缺少祖先对象时补齐历史再执行。程序检查提交包含关系和签名指纹，无法证明变更未被后续撤销、问题清单完整或签署人的组织独立性。公开判定只输出问题总数、关闭数与接受数，不转抄负责人和问题编号。

### 产品确认

产品负责人核对本次发布范围。草案按单个平台生成，适用于 Linux x86-64、4 KiB 页、裸机、非特权可信离线任务。目标和版本来自验收目标与候选提交。若拟首发仅支持此平台，须在范围记录中明确批准。其他平台须另行验收。

| 清单 | 产品负责人填写或复核的内容 |
|---|---|
| [O31 示例](evidence/ga-dev/ga-check/rehearsal/product-draft/O31.json) | 复核 target、version 和运行条件。support_scope_ref 指向批准的使用范围及排除项，exit_conditions_ref 指向终止支持、通知与迁移条件。support_from 和 support_until 以 YYYY-MM-DD 填写，首尾日期均计入，允许提前送审。截止日不得早于开始日或审核机本地当天。发布时另核对实际生效时间。 |
| [O40 示例](evidence/ga-dev/ga-check/rehearsal/product-draft/O40.json) | distribution_authorization_ref 指向分发授权及边界，support_contact_ref 指向值班入口，incident_response_ref 指向响应和升级流程，pilot_acceptance_ref 指向试点验收记录。pilot_id 与 O36、O37 和 pilot.json 一致。 |

示例绑定演练包，正式包须重新生成。各 ref 使用可追溯的脱敏记录编号，避免写入个人联系方式或客户数据。在 O31.log 和 O40.log 留存相应的脱敏复核记录。清单生成和签名复核均检查字段及关联关系。审核人还须查阅所引记录，确认内容、版本和批准权限。未获确认时保留 PENDING。

## 其他平台

Windows x64 按[完整退出测试](windows-exit.zh-CN.md#完整并发矩阵)区分直接启动和嵌套启动，维持原 15 秒期限，解释历史失败并复测两版宿主。Linux ARM64 补同架构 4 KiB 裸机。macOS 仅检查 ELF，OP-TEE 和 SNP 保持实验状态。每个平台单独审批。
