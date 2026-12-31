# ARM64 来宾 shell 复验

2026-12-31 同一 Ubuntu ARM64 静态 BusyBox 以文件名 sh 执行，SHA-256 为 `52151e7f322f926b64049cdaa1410dc3ea6485525e0624b05813791c219ae933`。保留原文件，复制到临时目录后运行。

```sh
knix run --net offline --timeout 3000 -- "$PWD/sh" -c 'echo alive'
```

| 宿主 | 结果 |
| --- | --- |
| Linux ARM64 Ubuntu | 退出 0，输出 alive |
| macOS ARM64 | 退出 139，无输出 |

macOS 上单独运行 Knix 即可复现。KRun Python E2B 的重复创建与所有权检查使用该静态来宾时也返回 139。改用 Ubuntu ARM64 动态 Dash 及其加载器和 libc 后，整个 E2B 回滚测试通过。两组二进制和加载方式不同。静态 BusyBox 兼容性保持未通过，动态样本不能抵消失败。Linux ARM64 上的 Python、TypeScript 回滚测试及八项 KRun 与 Knix 契约检查均通过。

临时诊断构建在 Darwin 恢复来宾后记录到首次异常地址 `0x4001e0`，发生在首个来宾系统调用前。该 ELF 是 ET_EXEC，链接基址为 `0x400000`。当前加载器使用任意可用地址并计算 load_bias，低地址仍处于宿主保留区域。现象与静态来宾使用未重定位的绝对地址一致，尚需逐指令验证。修复须保持宿主地址保护、写执行互斥和 x18 转换约束。常规 Darwin 端到端用例已通过，但未覆盖此样本。

## 首次故障指令复核

同一静态文件在临时诊断构建上复测，记录到 load_bias 为 0x108d30000，PC 为 0x109134b18，x28 为 0x4001d8，x24 为 0x400250。以下步骤使用 LLVM 工具，参数为上面摘要对应的原始 ELF。

```sh
llvm-readelf -r "$PWD/sh"
llvm-objdump -d --start-address=0x404adc --stop-address=0x404b28 "$PWD/sh"
```

PC 减去 load_bias 得到 0x404b18，指令为 b9400b80，即 `ldr w0, [x28, #8]`。x28 到 x24 对应 5 个 24 字节的 R_AARCH64_IRELATIVE 记录。实际读取地址 0x4001e0 恰为异常地址，已映射记录对应地址应为 0x1091301e0。故障发生在静态程序初始化中的间接函数重定位循环。不能只修复 x28，还涉及记录内的解析函数与写回地址。后续需验证所有绝对引用的处理方式，禁止通过按数值范围扫描并替换任意数据来模拟重定位。未改变宿主低地址保护或将该失败计为通过。

## 加载前诊断复验

本地修订 `fb799d5` 在 Darwin ARM64 上检查加载偏移非零、无解释器的 ET_EXEC。对有节表的文件识别 SHF_ALLOC 的 SHT_RELA 中的 R_AARCH64_IRELATIVE。当前路径不能正确执行这些固定地址引用，故在执行前拒绝。保留低地址保护与 W^X。缺失节表或不带这种记录的程序不在此诊断覆盖范围。

同一静态 BusyBox 在原 macOS 构建退出 139，新构建退出 126 并输出不支持的重定位类型。Linux ARM64 对照仍输出 alive 并退出 0。新构建通过 Darwin 常规套件、加载器节表边界测试和 KRun 的六项适用契约。静态 BusyBox 的 macOS 功能验收仍失败，必须以原始样本退出 0 且输出 alive 为准。
