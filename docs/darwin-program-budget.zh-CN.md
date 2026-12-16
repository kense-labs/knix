# Darwin ARM64 主程序文件预算

宿主进程可以为单次构建设置 `KNIX_PROGRAM_MIB`。该值只适用于宿主指定的主程序。支持十进制整数 64 至 512，单位为 MiB。未设置时，宿主指定的主程序文件没有额外的长度上限。64 MiB 仅决定读取策略，超过该大小时按需读取程序段。无效配置返回 `invalid_program_budget` 或对应的命令行提示。文件超过预算返回 `program_too_large`。程序段映射和暂存范围各自保留 256 MiB 上限。来宾分配区由 `--mem-limit` 单独管理。标准输入、只读文件授权、来宾挂载和解释器的限制不随主程序预算提高。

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
