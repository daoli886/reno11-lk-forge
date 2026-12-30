# core/ — 机型无关机制层

这里存放不写死机型地址的通用机制代码。所有符号地址、空洞区间和槽位名称均由 `profiles/` 中的设备 profile 注入。

| 文件 | 职责 |
|---|---|
| `profile_loader.py` / `lkprofile.py` | 三层 profile 继承解析、SHA-256 自动匹配与完整性校验 |
| `slot_policy.py` | 读取并校验 `[slot_policy]`（默认推荐 `work = lk_a`，`fallback = lk_b`） |
| `v23_patches.py` | 电源键动作表补丁、看门狗蹦床与 `smart_fbgate` 安全门 |
| `v24_patches.py` | 26 项 L1 API 表、常驻槽区加载器、日志分发与 `fastboot boot` 转发桩 |
| `fetch_patches.py` | 严格 `0x` 前缀分区回读命令解析器与封装 |
| `m3_payloads.py` | 主机侧 `oem stg1` 临时载荷：写槽、内存试跑与 UEFI 启动 |
| `fbui_pro.py` / `fbui_ambient.py` | Classic ABL 与 Deep Space Aurora 双主题常驻菜单 |
| `policy.py` | 32 字节 `POLICY` 配置页编解码与 CRC32 校验 |
| `slotfmt.py` | `SLTX` 槽区容器打包与双 CRC32 校验 |
| `paths.py` | 从环境变量或 `.env.local` 统一解析本机路径与工具位置 |

子目录 `trampoline/`、`space/`、`perms/`、`loader/`、`guard/`、`selfreport/` 记录对应子机制的设计约定与约束边界。

完整移植步骤见 [`docs/PORTING_zh-CN.md`](../docs/PORTING_zh-CN.md) / [`docs/PORTING.md`](../docs/PORTING.md)。
