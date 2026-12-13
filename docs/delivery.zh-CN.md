# 离线交付验证与撤回

2026-12-12 使用未提交的开发树。四个目标的[构建记录](evidence/ga-dev/rebuild.json)共享一份源码清单。每个目标记录编译宿主、工具版本和摘要、实际比对的文件、ZIP、文件级 SBOM 及原始报告摘要。将公共 sources 放回各目标、移除 report_sha256，按 scripts/rebuild.py 的 encode 序列化即可重建原始报告。

## 重编译范围

Linux 两个架构分别重编译控制器、引导程序和样例。ARM64 汇编源指定固定文件名，避免随机临时对象名进入 ELF。Windows 控制器在 macOS 用 Zig 0.16.0 交叉编译。本次 Windows 运行包使用外部样例，摘要与 Linux x64 重编译样例相同。另行验证了 CI 使用 Zig 加 -s 重建样例的路径。macOS 只重编译检查器，样例由打包器生成。重复打包单独验证 ZIP 字节。工具摘要只覆盖所记录的程序或包装器，仍需补齐系统库、SDK、传递依赖、许可和受信构建环境证明。

在已有单个 ZIP 的构建目录运行以下命令。Windows 交叉编译时给 rebuild.py 追加 --zig 和 Zig 绝对路径。仅在核对已有外部样例时追加 --sample 和样例路径。

```sh
python3 tests/repackage.py build/packages
python3 scripts/rebuild.py build/packages/*.zip build/packages/rebuild.json
python3 tests/test_delivery.py build/packages/*.zip build/packages/rebuild.json
```

## 发布负责人操作

下列命令使用独立保管的 OpenSSH 签名密钥。先核对干净提交、目标、重编译报告与审批记录。验证端需同时安装同一受信版本的 scripts/delivery.py、scripts/runtime_inventory.py、scripts/compiler_inventory.py、scripts/delivery_state.py 和 scripts/toolchain.sh。GEN 为该目标单调递增的正整数，EXPIRES 为未来的 Unix 秒时间戳。每个目标每代只签一次。样例变量应由发布环境提供。临时密钥测试在临时目录执行，未签发正式授权。

```sh
python3 scripts/delivery.py inventory dependencies.json "$ZIP" "$REPORT" --target "$TARGET" --commit "$COMMIT"
python3 scripts/delivery.py prepare approval.json "$ZIP" "$REPORT" --target "$TARGET" --commit "$COMMIT" --generation "$GEN" --expires "$EXPIRES"
ssh-keygen -Y sign -f "$KEY" -n knix-delivery approval.json
python3 scripts/delivery.py verify approval.json "$ZIP" "$REPORT" --target "$TARGET" --commit "$COMMIT" --min-generation "$MIN" --signers "$TRUST" --inventory dependencies.json
```

验证端从受控渠道取得验证程序、目标、完整提交、最低代号 MIN 和 allowed_signers 文件 TRUST。文件中 knix-release 身份绑定获批准的公钥。验证端需要可信时钟。签名覆盖决策原文，第二版决策绑定 ZIP、重建报告及直接依赖清单的 SHA-256。验证时从 ZIP 重新生成清单。传入 --inventory 时还要求旁路清单字节完全一致。第一版签名没有独立绑定清单，仅在不要求该选项且通过当前内容校验时兼容。验证成功后只安装相同摘要的文件，验证目录须防止并发替换。默认仅执行验证，可选择下文的目录发布。开发包须显式传入 --allow-development。

撤回时使用更高的 NEXT 和新的截止时间，分发签名决策，并通过独立渠道将该目标最低代号提高到 NEXT。原授权即使仍在有效期内也必须被拒绝。

```sh
python3 scripts/delivery.py withdraw withdrawn.json --target "$TARGET" --generation "$NEXT" --expires "$NEW_EXPIRES"
ssh-keygen -Y sign -f "$KEY" -n knix-delivery withdrawn.json
```

撤回只控制后续验收，已安装实例需另行停用或回滚。未传 --state 时每次验证只使用命令行提供的最低代号。离线客户端若未收到新最低代号，在旧签名到期前仍可能接受旧包。正式部署需安排可信更新、密钥轮换、审批和撤回演练。

## 固定编译器与直接依赖

2026-12-12 的[新重建记录](evidence/ga-dev/provenance/rebuild.json)与[独占工作区记录](evidence/ga-dev/workspace/rebuild.json)比较，324 项输入中仅 scripts/toolchain.sh 变化。默认固定版本路径每次在执行 K 前校验可执行文件摘要，首次解包前还校验压缩包。显式 KNIX_K 与本地开发编译器仍按原逻辑选择。交付验证按构建宿主检查 K 的固定摘要。缓存目录和验证器仍需可信，未逐次验证缓存中的标准库、SDK 或其他文件。

在 Linux 两个原生指令集、macOS ARM64 及 macOS 交叉编译 Windows 的环境重新构建后，四个 ZIP 与所有重建文件摘要保持一致。Linux ARM64 在虚拟环境执行。Windows 使用与 Linux x64 同摘要的外部样例。macOS 打包器生成的样例另核对格式和文件摘要。[复核后的证明记录](evidence/ga-dev/provenance/proof-bundle.json)只有源码清单摘要变化。复核重建了生成代码和模型，检查已有求解器日志，并重跑了工作区两项证明。调试代码的 #line 指令含 K 标准库绝对路径，复核既有日志时使用了原编译器缓存路径。

[发行包索引](evidence/ga-dev/provenance/compiler.json)记录三个固定 K 压缩包、编译器和随附许可及声明文件的摘要。使用以下命令重新读取已有归档，不执行其中的程序。

```sh
python3 scripts/compiler_inventory.py "$K_LINUX_X64" "$K_LINUX_ARM64" "$K_MACOS_ARM64"
python3 tests/test_provenance.py
```

[Linux x64](evidence/ga-dev/provenance/linux-x64.json)、[Linux ARM64](evidence/ga-dev/provenance/linux-arm64.json)、[macOS ARM64](evidence/ga-dev/provenance/macos-arm64.json)和 [Windows x64](evidence/ga-dev/provenance/windows-x64.json)的清单均绑定同一份源码清单。核对归档时按照前文说明还原每个目标的完整重建报告，开发包生成清单时追加 --allow-development，并指定尚不存在的输出路径。

| 对象 | 提取与复核范围 |
|---|---|
| Linux 控制器和引导程序 | ELF64 解释器和动态表的直接依赖。两种架构均声明 libc.so.6，ARM64 另声明 ld-linux-aarch64.so.1 |
| Windows 控制器 | PE32+ 导入表 7 项。另有 7 个 DLL 字符串，仅作为动态加载排查线索。遇到延迟导入表时终止检查 |
| macOS 检查器 | Mach-O 64 位加载器及动态库命令，使用 /usr/lib/dyld 和 /usr/lib/libSystem.B.dylib |
| 四个 ELF 样例 | 未声明动态解释器及直接共享库依赖 |
| 操作工具 | 从 Python 语法树提取 import 和 from 语句 |

对四包中的 10 个二进制文件用本机 LLVM objdump -p 交叉核对，直接导入名称一致。该清单不递归解析宿主安装的库、动态调用、静态链接组件或 Python 传递依赖。许可文件摘要只证明所索引文件的身份，分发范围和许可审核仍需另行确认。

四目标均使用临时密钥测试了合法授权、缺失或错误的签名清单摘要、第一版兼容、清单文件变更、重算外层摘要后保留错误的 SPDX 条目、缺失工具记录、编译器摘要不符、错误身份、过期、撤回及重放。临时密钥测试不构成发布审批。


## 离线客户端的持久化撤回

使用 Python 标准库 SQLite。每个目标和信任域各用一个独立的本地文件。STATE 放在客户端持久、受访问控制的目录内，与外部交付包分开。客户端首次部署时从独立渠道取得可信的 MIN。初始化只执行一次，已有文件会被拒绝。

```sh
python3 scripts/delivery.py init-state "$STATE" --target "$TARGET" --min-generation "$MIN"
```

此后每次安装前均传入相同的状态路径。验证器在签名、目标、有效期、重建记录、交付内容和指定的清单全部通过后，才在事务中记录授权。收到撤回时可以独立应用，无需取得旧 ZIP。

```sh
python3 scripts/delivery.py verify approval.json "$ZIP" "$REPORT" --target "$TARGET" --commit "$COMMIT" --min-generation "$MIN" --signers "$TRUST" --inventory dependencies.json --state "$STATE"
python3 scripts/delivery.py apply-withdrawal withdrawn.json --target "$TARGET" --min-generation "$MIN" --signers "$TRUST" --state "$STATE"
```

apply-withdrawal 成功表示客户端已记录撤回。verify 收到合法撤回时也会记录并拒绝安装。两个命令都验证签名、目标、最低代号及有效期。已经记录的撤回不会因签名到期而被自动清除。最低代号仍需经独立渠道更新。客户端使用立即写事务串行比较代号并提交，在得到锁后再次检查有效期。

| 新决定 | 处理方式 |
|---|---|
| 低于已记录代号 | 拒绝 |
| 等于初始化下限且尚未记录决定 | 接受首份合法决定 |
| 与已记录决定同代、同摘要 | 幂等，撤回状态仍禁止安装 |
| 同代不同决定 | 只允许撤回覆盖授权，拒绝同代恢复或相互矛盾的授权 |
| 更高代号 | 通过完整校验后更新，可用更高代的新授权恢复或批准回滚版本 |

状态文件丢失、损坏或目标不符时停止安装。不要自动重新初始化。若从备份恢复，应先从独立可信渠道取得最新下限及签名决定。该机制依赖可信状态存储和时钟，无法检测有人将整个数据库还原到旧副本，也不能让离线客户端知道尚未收到的撤回。单独执行 verify 后再解压原始 ZIP 时，操作方需要控制文件替换和并发部署。

2026-12-12 在 macOS、Linux x86-64 裸机和 Windows 11 x64 执行了状态测试。模拟事务提交前和提交后立即终止，分别检查回滚和持久化。并发测试还核对最高代撤回保留、同代冲突、过期、跨目标及损坏状态。四个目标的开发包均通过 macOS 上的签名与重放测试，Linux x86-64 和 Windows x64 另在本机执行各自的实际包演练。未颁发正式签名。

Windows 11 上的 OpenSSH 9.5p1 在标准输入使用管道或读写句柄时出现等待，篡改签名的负向测试在错误流接管道时也发生超时。改用独立临时目录、按原始字节写入后重新只读打开、将错误流写入文件，保留 30 秒保护期限。正常签名及错误签名路径复测通过。超时仍按失败处理。此项仅覆盖离线验签。

## Linux 宿主的 ELF 传递依赖

2026-12-12 使用[宿主清单脚本](../scripts/linux_inventory.py)核对开发包对应的两个原生构建文件。仅在受信任的 Ubuntu 构建环境中对自己的构建产物执行。脚本先将控制器和引导程序的架构、解释器、直接导入和 SHA-256 与直接依赖清单核对，再使用平台固定的加载器执行 `--list`。此操作会让加载器处理目标文件，不能用来检查来源不明的程序。

```sh
python3 scripts/linux_inventory.py build build/packages/dependencies.json build/packages/linux-host.json
python3 tests/check_linux_inventory.py build build/packages/dependencies.json build/packages/linux-host.json
```

对每个程序分别沿 ELF 解释器和 DT_NEEDED 递归检查，要求解析出的文件集合与加载器输出一致。排除内核提供的虚拟动态共享对象。对解析后的真实路径核对 libc6 包的文件列表和 MD5 记录，另记录文件及包内 copyright 文本的 SHA-256。MD5 仅用于比较本机软件包数据库中的记录。脚本未验证系统镜像或发行版签名。

| 宿主 | 已安装的 libc6 版本 | 解析出的文件 |
|---|---|---|
| [Ubuntu 24.04 x86-64 裸机](evidence/ga-dev/provenance/host-x64.json) | 2.39-0ubuntu8.13 | libc.so.6、ld-linux-x86-64.so.2 |
| [Ubuntu 24.04 ARM64 容器](evidence/ga-dev/provenance/host-arm64.json) | 2.39-0ubuntu8.12 | libc.so.6、ld-linux-aarch64.so.1 |

两台宿主各自重复生成的报告字节一致。在独立副本中给引导程序追加字节、将控制器替换成原始引导程序，两项均被拒绝。运行 `python3 tests/test_provenance.py` 可复核归档与直接依赖清单的关联。

该报告描述清空继承环境后的启动依赖。其他宿主、运行时动态加载、静态链接内容、Python 标准库及扩展、编译器和 SDK 的依赖仍需分别核对。报告独立归档，当前第二版交付签名仅绑定直接清单。记录版权文本摘要不代表已完成许可审查。

## Windows 控制器模块快照

在 64 位 Windows Python 下对可信构建执行下列命令。脚本依赖 psutil 和 tests/concurrency.py，运行前核对控制器 SHA-256、PE 架构、导入表及 DLL 字符串与直接清单一致。

```powershell
python tests/windows_inventory.py suite/knix.exe suite/concurrent.elf delivery-candidate/dependencies.json suite/windows-host.json
```

2026-12-12 在 Windows 11 x64 宿主运行真实来宾，来宾读入随机值并写出就绪标记后，使用控制器的进程句柄连续枚举两次模块。两次清单一致后放行，核对文件写回、标准输出、退出码和后代回收。两次独立测试所得[报告](evidence/ga-dev/provenance/host-windows-x64.json)逐字节一致。将控制器替换为最小 C 程序的测试在启动前被拒绝。

- 直接导入包括 6 个 API 集合约名称和 kernel32.dll。合约名与磁盘文件分别统计，未解析每个合约的具体实现。
- 观测到 32 个 DLL，其中 30 个位于 System32，2 个在其他目录。控制器包含的 7 个额外 DLL 字符串中有 6 个与已加载文件同名。仅凭字符串或模块同时出现无法判定谁加载了它。
- 报告只记录宿主位置分类和磁盘文件 SHA-256。对控制器未列出的外部模块，用小写文件名的 SHA-256 替代原名。发布负责人仍需在宿主上核实这两个模块的来源、签名与适用范围。后续[退出阻塞模块与命名管道归因](windows-exit.zh-CN.md#退出阻塞模块与命名管道归因)已证实 `external-6b3e074c...` 在直接 SSH 进程卸载期间同步阻塞于管道读取，而 `external-4c872c13...` 未导致退出超时。

这份快照只覆盖来宾就绪时的控制器，未覆盖子进程、短暂加载的 DLL、其他命令路径或完整传递依赖。文件摘要对应读取时的磁盘内容。报告独立于交付签名，CI 将其随 Windows 运行证据归档。运行 `python3 tests/test_provenance.py` 可核对清单、控制器、测试负载和模块分类。

## 从已验证的内容发布到新目录

把 NEW_DIR 指向受信任父目录下尚不存在的版本目录。使用前要按上文初始化 STATE 并配置读写权限。签名策略、状态、安装目录及其父目录均应由部署方控制。

```sh
python3 scripts/delivery.py verify approval.json "$ZIP" "$REPORT" --target "$TARGET" --commit "$COMMIT" --min-generation "$MIN" --signers "$TRUST" --inventory dependencies.json --state "$STATE" --stage "$NEW_DIR"
```

`--stage` 要求第二版授权和持久化状态。验签和核对重建记录、文件清单后，工具从已校验的内存副本写出文件，逐个读回复核。在 Unix 上目录和可执行程序权限为 0700，其他文件为 0600。Windows 目录继承父目录的访问控制。部署工具在同一个父目录下创建临时目录，重新取得状态库的写事务，复查目标、代号、授权类型、决定摘要及有效期，再以禁止替换的重命名发布。已有目录即使为空也保留原样。文件系统不支持该操作时停止。

授权先写入数据库，目录发布失败后仍保留已记录的代号。授权仍有效时可以重试到新目录。发布期间若另一进程已先提交撤回或更高代授权，本次发布会被拒绝。发布后收到的撤回不会自动删除目录或停止运行中的实例。命令不切换当前版本。数据库与文件系统之间没有统一的崩溃事务，异常中断后需核对目标目录和遗留的临时目录。此次验证未覆盖断电持久性。

2026-12-12 使用临时 Ed25519 密钥，在 Linux x64 裸机、Linux ARM64 容器、Windows 11 x64 和 macOS ARM64 分别运行 `python3 tests/test_delivery.py "$ZIP" "$REPORT" --native`。四端均验证了源 ZIP 在授权提交后被替换、另一进程提交撤回、模拟过期、已有空目录及非空目录。前三个执行平台从新目录运行样例，核对返回 42、输出和工作区写回。macOS 完成 ELF 检查并按预期拒绝执行。此项使用开发包，未签发生产授权。目录发布的判断另有[分项证明](formal-verification.zh-CN.md#目录发布前的授权复查)。

## 目录发布的同步与失败处理

工具将每个文件写入并刷新 Python 缓冲区，在 Unix 上设置文件权限，然后请求 `os.fsync`。Linux 和 macOS 在重命名前同步暂存目录，重命名后依次同步目标父目录和原暂存父目录。Windows 通过 `MoveFileExW` 请求 `MOVEFILE_WRITE_THROUGH`，不设置替换已有目录的标志。该平台没有单独执行目录 fsync。

2026-12-12 四端的实际包测试均检查了文件同步调用次序。Linux 两个架构和 macOS 各注入 5 次 I/O 错误，覆盖首尾文件、暂存目录和两个父目录。Windows 注入首尾文件同步失败。共 17 次错误全部使发布命令失败。重命名前失败时目标目录不存在。重命名后父目录同步失败时，工具提示目录已可见，测试复核了文件和当前授权。原始目录未自动删除。

同步失败后即使 `--check-staged` 成功，也只说明当前可读内容与授权匹配。恢复存储服务后应在新目录完整重试，并核实同步成功。测试没有切断电源或验证设备缓存行为，Windows 移动失败和文件系统持久化语义仍需独立实测。

## 目录发布中断后的恢复

先检查目标目录是否已经存在。若不存在，核对原始授权仍然有效后，使用同一状态库和原来的 `--stage` 命令重试。若已经存在，用原始签名决定、ZIP、重建报告和当前状态库执行以下检查。

```sh
python3 scripts/delivery.py verify approval.json "$ZIP" "$REPORT" --target "$TARGET" --commit "$COMMIT" --min-generation "$MIN" --signers "$TRUST" --inventory dependencies.json --state "$STATE" --check-staged "$NEW_DIR"
```

检查要求当前状态库已经记录完全相同的第二版授权，核对目录和文件类型、文件清单及全部内容。检查拒绝符号链接、重解析点、文件硬链接和 Unix 权限差异。Windows 访问控制和父目录仍由部署方保护。检查前后均复核决定及有效期。此模式不会重新批准版本。若传入有效撤回决定，工具与普通 verify 一样记录撤回并拒绝使用。发现不一致时保留原目录供复核，使用有效授权部署到其他新目录。

2026-12-12 对四个目标分别执行 3 次子进程强制退出，跳过 Python 清理，合计 12 项通过。写完第一个文件和重命名前退出时，目标目录尚不存在，重试成功。重命名后退出时，已发布目录可直接复核。每次均检查状态库完整性和授权摘要、禁止覆盖、撤回后拒绝复核和再发布。遗留的 `.knix-*` 临时目录不会自动复用，确认没有活跃部署后再按现场记录处理。测试覆盖进程中断，未模拟宿主断电、存储故障或外部还原状态库。

## macOS 检查器的共享缓存依赖

在 macOS ARM64 构建 26B131 上，对[开发包直接清单](evidence/ga-dev/provenance/macos-arm64.json)中的检查器与样例先核对 SHA-256，再分别执行版本查询、有效 ELF 检查和无效 ELF 拒绝。只对受信任的本机构建输出运行。子进程使用独立环境，通过 DYLD_PRINT_LIBRARIES 记录映像路径与 UUID。只保存系统库名，不保存测试目录和进程号。

[本机复验报告](evidence/ga-dev/provenance/host-macos-arm64.json)记录了三个场景一致的 80 个共享缓存映像。脚本从自身进程已加载的同名映像读取 Mach-O 头，核对共享缓存归属、UUID 和安装名，并记录版本与依赖关系。系统 Python 与开发环境 Python 生成的报告逐字节一致。更换运行目录复测结果一致。替换样例或修改控制器均在运行前被拒绝。

- 从检查器声明的 libSystem.B.dylib 递归可达 45 个映像。所有已观察映像的必需依赖均已找到。
- 另有 35 个映像只在运行时观测到，包括 libsharedcache.dylib 和 34 个带序号的 libobjcMsgSend 映像。
- libobjc.A.dylib 对 libobjc-env.dylib 使用弱引用，该库未出现在三次加载记录中。

在候选构建目录执行以下命令。报告路径需尚未创建。

```sh
unzip -p build/packages/*.zip example.elf > build/mac-sample.elf
python3 scripts/macos_inventory.py build/knix build/mac-sample.elf build/packages/dependencies.json build/packages/macos-host.json
python3 tests/check_macos_inventory.py build/knix build/mac-sample.elf build/packages/dependencies.json build/packages/macos-host.json
python3 tests/test_macos_inventory.py
```

这些结果仅覆盖该系统构建和三个执行路径。映像 UUID 用于比对身份，不能证明库文件完整性、代码签名或许可。其他系统版本的共享缓存、dyld 输出格式和可用接口可能不同。遇到未知输出、缺失必需依赖或无法比对映像时检查失败。Python 操作工具的观测范围见下节。

## 操作工具的 Python 运行时依赖

2026-12-12 在以下环境分别从开发 ZIP 解包，复核文件摘要、SPDX 和直接依赖清单。每个环境启动五个隔离的 Python 子进程，分别执行策略检查、非法策略拒绝、批准摘要不匹配、非法镜像拒绝及包内样例运行。Linux 和 Windows 核对来宾问候语及退出码 42，macOS 核对仅检查模式返回 unavailable 和 125。运行命令还核对诊断 ZIP 与报告逐字节相同。25 次命令均得到预期结果。

| 清单 | Python | 启动时模块数 | 五条路径的模块并集 | 原生扩展 |
|---|---|---:|---:|---:|
| [Linux x64 裸机](evidence/ga-dev/provenance/operator/linux-x64.json) | 3.12.3 | 22 | 98 | 4 |
| [Linux ARM64 虚拟环境](evidence/ga-dev/provenance/operator/linux-arm64.json) | 3.12.3 | 22 | 98 | 4 |
| [macOS ARM64](evidence/ga-dev/provenance/operator/macos-arm64.json) | 3.9.6 | 24 | 102 | 15 |
| [Windows x64 嵌入式发行包](evidence/ga-dev/provenance/operator/windows-x64.json) | 3.12.10 | 27 | 99 | 3 |
| [Windows x64 本机安装](evidence/ga-dev/provenance/operator/windows-x64-installed.json) | 3.12.10 | 26 | 99 | 3 |

[采集脚本](../tests/operator_inventory.py)用 -I -S -B 和独立字节码缓存路径，在子进程中执行包内 knixctl.py 源码。记录启动时及命令抛出 SystemExit 后仍在 sys.modules 中的实际模块对象，随后再导入写报告所需的模块。输出不含安装目录、策略路径和用户数据。内建及冻结模块只记录类型。文件记录 SHA-256，来自 ZIP 的模块另记 ZIP 摘要和成员内容摘要。当前环境中每条命令的结束快照都覆盖直接清单中的全部导入。

两份 Windows 记录的 python.exe 摘要和模块名称集合相同。47 个模块分别来自 ZIP 和源码，zlib 在两种安装方式下进入快照的时机不同。Linux 两个架构仅 _bz2、_hashlib、_json、_lzma 的模块文件摘要不同。

[Ubuntu x64](evidence/ga-dev/provenance/operator/linux-x64-elf.json)及 [Ubuntu ARM64](evidence/ga-dev/provenance/operator/linux-arm64-elf.json)另对系统 Python 和这四个原生扩展解析 ELF 动态依赖。按已知系统加载器的解析结果逐项递归核对，各涉及 8 个库和 9 个系统包。记录每个包的版本、源码包、架构、版权文件及其实际归属。使用 dpkg 本机校验和核查文件，再用 SHA-256 标识内容。x64 复跑的两份报告逐字节一致，替换解释器摘要后采集被拒绝。

对已受信任的同平台候选目录执行以下命令。目录内需有单份 ZIP、对应的 .zip.sha256 和 dependencies.json。第二组命令仅适用于 Ubuntu 系统解释器。

```sh
python3 tests/operator_inventory.py build/packages operator-runtime.json
python3 tests/test_operator_inventory.py

/usr/bin/python3 tests/operator_inventory.py build/packages operator-ubuntu.json
/usr/bin/python3 scripts/operator_linux.py operator-ubuntu.json operator-elf.json --sources operator-sources.json
```

启用 --sources 后，采集器按模块名定位系统标准库源码文件或包的 __init__.py，核对实际加载摘要、dpkg 归属和包内文件校验值。内建和冻结模块随解释器记录，原生扩展由 ELF 清单覆盖。operator-sources.json 将已采集系统包的 copyright 原文按 SHA-256 去重保存。离线复核可从模块名找到文件、软件包及对应版权文本。该文件可能引用系统公共许可证或其他文档，评审时仍需按引用查阅。

此处覆盖实际执行的五条路径及其结束快照。执行中已卸载的模块、其他策略分支、未隔离时的站点配置、运行时另行加载的本机库、macOS 和 Windows 扩展库的间接依赖仍需另查。清单依赖测试机和本地软件包数据库的可信度，版权文件摘要不能代替许可审查。
