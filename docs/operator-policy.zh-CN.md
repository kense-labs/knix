# Knix 策略与脱敏诊断

候选包中的 `knixctl.py` 供受信任的运维人员使用，要求 Python 3.10 及以上。直接使用原生 `knix` 时无需 Python。工具只调用安装目录内的控制器，不通过 shell 解释策略，不接受额外运行参数。用可信渠道核对整个安装包，放在来宾无法写入的位置。

## 首次运行

在 Linux 或 Windows 上将以下 JSON 保存为 `launch.json`。把 image 改为本机已校验的样例绝对路径。Windows 可写成 `C:/Knix/example.elf`。

```json
{
  "schema": 1,
  "image": "/opt/knix/example.elf",
  "timeout_ms": 5000,
  "max_procs": 8,
  "max_fds": 64,
  "output_mb": 1,
  "memory_mb": 64
}
```

在已解压的目录运行下列命令。Windows 上可将 python3 换成 python。

```sh
python3 -I knixctl.py check launch.json
python3 -I knixctl.py check launch.json --previous approved.json
python3 -I knixctl.py run launch.json --expect DIGEST --report run-001
```

首次使用时跳过第二行。后续变更将旧策略保存为 approved.json，核实实际授权变更后再批准。把 DIGEST 替换为独立审核确认的 policy_sha256。样例不挂载文件时输出 hello from knix 并返回 42。macOS 只支持检查，执行请求返回 125。

## v1 字段

文件使用 UTF-8，最大 65536 字节。schema 必须是整数 1，image 必填。未知字段、重复键、数字位置使用布尔值、NUL 字符、重叠的来宾挂载点、非绝对宿主路径均会被拒绝。省略字段沿用原生默认行为。策略检查只验证配置，镜像、文件可用性和运行权限由实际执行确认。

| 字段 | 格式和授权 |
|---|---|
| image、args | 宿主 ELF 绝对路径，可选字符串数组放在参数分隔符之后 |
| uid、gid | 来宾身份，0 至 4294967294 |
| ro、ro_dir | 来宾绝对路径到宿主绝对路径的对象，分别对应只读文件快照和按需读取的目录 |
| rw、cwd | 授予宿主目录作为 /work，指定来宾绝对工作目录 |
| exclusive_workspace | 布尔值，默认 false。适用于 Linux 与 Windows，必须同时提供 rw |
| stdin、tty | 标准输入文件绝对路径或交互终端开关，互斥 |
| env | 字符串键值对象，键为字母或下划线开头的 ASCII 标识符 |
| timeout_ms、output_mb、memory_mb | 100 至 259290000 毫秒，1 至 64 MiB 输出，1 至 256 MiB 来宾内存分配区 |
| max_fds、max_procs | 8 至 256 个描述符，1 至 16 个进程 |
| nice、rtprio、sched_deadline | 0 至 40、0 至 99、布尔值，控制来宾调度授权 |

摘要取自按键排序、无额外空白、ASCII 转义的 JSON 字节。对象键重排不影响摘要，参数数组重排会影响摘要。使用 --previous 时只记录新旧摘要和变化的顶层字段名。策略文件可指定宿主文件与可写目录，必须按执行权限审批，不能接受来宾提交的任意策略。摘要不固定路径指向的文件内容。检查、散列与控制器实际读取是不同操作，需保护输入文件，防止被并发替换。

## 工作区独占

在 Linux 与 Windows 控制器上，`--rw-exclusive /srv/ledger`（或 Windows 上的 `--rw-exclusive C:\Knix\ledger`）替代 `--rw`，两者同时出现会以用法错误退出。策略示例为 `{"schema":1,"image":"/srv/job.elf","rw":"/srv/ledger","exclusive_workspace":true}`。审批时核对新的策略摘要。

| 已运行控制器 | 新请求普通 rw | 新请求独占 rw |
|---|---|---|
| 普通 rw | 允许 | 拒绝 |
| 独占 rw | 拒绝 | 拒绝 |

Linux 控制器在已打开的目录文件描述符上申请非阻塞 `flock`；Windows 控制器通过 `NtCreateFile` 相对已打开的目录句柄打开 NTFS 备用数据流 `:knix-workspace-lock` 并调用非阻塞 `LockFileEx`（普通模式共享锁，独占模式排他锁），目录列表不新增可见文件，来宾路径解析禁止冒号字符。冲突或文件系统无法加锁时拒绝启动，返回 126。锁随控制器退出或异常终止由内核自动释放。Linux 需使用支持目录 `flock` 的本地文件系统，Windows 需使用支持备用数据流的 NTFS 目录，切换前停掉旧控制器。

同一目录的路径别名（包括 Windows 上经由祖先 NTFS 联结点的别名、大小写及尾部反斜杠）受同一把锁约束。不同挂载根下的重叠数据、父目录和子目录、不同目录的硬链接、没有采用此协议的宿主写者、旧控制器和带只读属性的 Windows 目录均不在保证范围内。为数据库分配唯一且稳定的目录根。普通 rw 之间仍能共享目录，来宾内的记录锁只协调一个控制器内的进程。独占模式拒绝整个第二次挂载，应用不会收到 SQLite 的锁忙返回。

## 诊断边界

--report 指向全新目录，父目录必须已存在，报告目录不得位于授权目录内。report.json 和 diagnostics.zip 中的同名文件内容相同，只记录时间、版本、平台、ELF 元数据、摘要、执行阶段和退出码。无效策略在创建目录之前向标准错误返回固定错误并退出 2。摘要不匹配会记录 digest_mismatch 并退出 2，镜像预检失败记录 image_rejected 并退出 126。报告目录不可用时退出 125。

每次运行生成随机 run_id。elapsed_ns 包括预检，launch_elapsed_ns 仅在控制器返回时记录调用耗时。controller_exit 表示原生控制器已返回，透传退出码。outcome 的 returned 表示已返回，signaled 表示进程因信号结束，124 至 127 统一记录为 unknown。来宾可自行返回 124 或 125，不能仅凭数字推断超时或故障。stdout、stderr 保留给原生程序，不打包进诊断文件。摘要可能关联敏感输入，报告仍需访问控制。报告未签名，无法证明未被修改。使用独立的受控归档保存审批记录及报告。

复测命令为 `python3 tests/operator_policy.py build/packages`。脚本从 ZIP 校验并解压，在全新目录检查策略拒绝、摘要匹配、变更审计、参数分隔、缺失和非法 ELF、目录冲突、写回、超时与诊断脱敏。
