# Darwin ARM64 主程序文件预算

宿主进程可以为单次构建设置 `KNIX_PROGRAM_MIB`。该值只适用于宿主指定的主程序。支持十进制整数 64 至 512，单位为 MiB。未设置时使用原有 64 MiB 上限。无效配置返回 `invalid_program_budget` 或对应的命令行提示。文件超过预算返回 `program_too_large`。程序段映射和暂存范围各自保留 256 MiB 上限。来宾分配区由 `--mem-limit` 单独管理。标准输入、只读文件授权、来宾挂载和解释器的限制不随主程序预算提高。

```sh
make build
KNIX_PROGRAM_MIB=192 build/knix inspect --json /path/to/linux-elf
KNIX_PROGRAM_MIB=192 build/knix run -- /path/to/linux-elf
python3 tests/darwin_program_budget.py
python3 tests/darwin_e2e.py build/knix
```

仅向需要该预算的进程传入环境变量。启动常驻执行器前完成配置。使用 KRun 时将 `KRUN_KNIX_BIN` 指向构建出的绝对路径。检查成功只表明 ELF 能通过布局检查，仍需在实际目标环境执行验收。

## 读取和内存

检查命令通过位置读取解析 ELF 头、程序头和解释器。大文件运行路径先生成加载计划，再从同一个文件描述符读入程序段和必要的元数据。保留原始文件偏移，省略最后一个有效区间之后的数据。读取完成后对快照重新解析并比对段布局。加载结束即释放临时缓冲区。文件内各段之间的空隙仍占用暂存范围，因此稀疏文件的大小和可加载的段跨度需要分别核算。并发执行器还要为映射、校验临时空间和动态内存预留容量。

## 并行开发

通用读取器依赖 `knix_elf::plan_reader` 的可选文件上限和 `knix_inspect::inspect_reader`。固定版本的 Darwin 入口单独接入。已有独立检查回调的版本可直接调用 `knix_darwin_program::inspect(path, structured)`。一次性运行和常驻执行器仅在打开宿主主程序时调用 `read_program`。返回 1 表示已加载快照，0 表示可尝试来宾挂载路径，负数表示拒绝。保留目标版本自己的段保护和卸载流程。不要整文件替换运行时或更改 K3s 固定版本。
