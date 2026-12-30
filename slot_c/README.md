# slot_c/ — 跨架构裸机 C 槽区 SDK

一份 freestanding C11 源码，同时编译出适用于 ARM64 与 ARMv7 的位置无关 `SLTX` 模块，并在 Unicorn（ARM64 与 ARM32）中完成全部 8 个标准事件与负控制验证。

```bash
python slot_c/build_slot_c.py
python slot_c/build_slot_c.py --arch arm64
```

| 路径 | 职责 |
|---|---|
| `include/lk_l1_api.h` | 冻结的 26 项跨架构 `L1ApiTable`、`UiState` (64 B)、`PolicyPage` (32 B)、`L1ApiExtV2` 扩展描述符与 `EVT_*` / `REMOTE_CMD_*` 常量 |
| `src/slot_universal.c` | 单源跨架构示例模块（覆盖 `EVT_LEGACY_STG1` 到 `EVT_REMOTE_CMD` 全部 8 个事件） |
| `link.ld` | 平坦 PIC 链接脚本（`.text.entry` 固定在偏移 `0x0`，零可写 `.data` / `.bss`） |
| `build_slot_c.py` | 双架构编译（`-std=c11 -Wall -Wextra -Werror`）、`SLTX` CRC32 核验与双架构 Unicorn 仿真 |

完整开发指南见 [`docs/SLOT-C-GUIDE_zh-CN.md`](../docs/SLOT-C-GUIDE_zh-CN.md) / [`docs/SLOT-C-GUIDE.md`](../docs/SLOT-C-GUIDE.md)。
