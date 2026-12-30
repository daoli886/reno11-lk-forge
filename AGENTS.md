# AGENTS.md — lk-forge 现行协作规矩

> 本文件是本仓的现行操作规矩。

## 0. 新会话接手与目录边界（防断代、防重复造轮子）

- **开局先读三样**：本文件、`README_zh-CN.md`（活跃核心导航）与 `git log -n 5`。
- **分清“原厂 LK”与“forge 适配后能力”**：`oem stg1` 读写槽区、bootloader 下远程拉取 `expdb`、AEE panic 接管与 RAM `fastboot boot` 均是 **`lk-forge` 适配并跑通后的扩展能力，不是原厂 LK 自带功能**；尚未适配的新机切勿直接套用并误判命令失效。
- **动手前先查现状**：修改或新增功能前，先确认 `core/`、`build/`、`scripts/`、`verify/` 是否已有现成实现，避免重复造轮子或重写已跑通的链路。
- **现行活跃核心（5 处）**：`profiles/z8-v24-public.toml`、`build/orchestrate.py`、`core/fbui_pro.py`、`scripts/slot_ctl.py`、`verify/run_all.py`（另 `slot_c/` 为跨架构裸机 C 槽区主线）。

## 1. 槽位由移植者声明

每台机器自己决定工作槽和兜底槽，因为分区布局、已验证救援路径和当前工具默认值并不相同。

- **默认推荐**：`lk_b` 做兜底槽，`lk_a` 做工作槽。
- 移植时把选择写进该机 profile。未声明时，按上面的默认推荐执行。
- 若该机布局要求对调，以 profile 声明为准，并在上机记录里写明。

主机工具读取 profile 的 `[slot_policy]`，默认工作槽是 `lk_a`。改工作槽后必须重编镜区，因为设备端加载器打开的是同一个分区名。

## 2. 红线与操作禁令

1. **永不写已声明的兜底槽。**
2. **永不碰 `preloader`。**
3. **强制 fastboot 门永不撤。**
4. **禁止使用 `fastbootd`，禁止在 `fastboot flash` 中使用 `--disable-verification`。**
5. **调试自定义内核优先使用 RAM `fastboot boot`，不刷写原厂 `boot_a`。**

## 3. 上机硬底线与 `expdb` / AEE 取证闭环

- **先离线后真机**：`python verify/run_all.py` 必须全项 PASS（12 项强制离线检查；配置本地原厂镜像时 13/13 PASS），差异闸门和真实字节 Unicorn 仿真必须通过，负控制必须真红。
- **高风险审计**：新开机路径钩子、新页表手术、可能回不来的底层逻辑需要独立审计，未闭合项为 0 才允许上机。
- **冷启动才算闭合**：只刷工作槽；刷完先回读 SHA-256，再 `reboot-bootloader` 冷启动验证。仅靠 `oem stg1` 内存热加载通过**不算**真机闭合。
- **上机前清 `expdb`**：在已跑通 forge 的设备上做关键上机或内核引导测试前，优先清空 `expdb`，确保下次回落拿到的都是最干净的最新日志，同时避免写满停存。
- **凡异常必查 `expdb` / AEE（不盲猜）**：无论 LK 报错、工作槽启动失败回落兜底槽，还是引导 Linux 内核发生早期 panic，第一动作都是通过 bootloader / AEE 构建的 fastboot 环境拉取 `expdb` 取证（注意 2 MiB 环形缓冲绕回，勿把高偏移旧崩溃当最新日志），有证据再决定回退或重刷。
- **`expdb` 停写防呆**：MTK `PL_LOG_STORE` 连续 10 次（`0xa`）未进安卓后会暂停落盘新日志；遇到 `expdb` 不更新时，用原厂 `boot.img` 正常进一次系统即可重置计数。

## 4. 分支、PR 与文档单真相

- **默认禁止任何 AI 自行合并 PR**：所有改动走独立小分支 → 本地 `python verify/run_all.py` 全绿 → 提交 PR 等 CI 通过 → 输出 **3 行验货单**（改动边界与红线/字节影响、机检状态、验证证据），等人类明确确认后再合并 `main`（除非人类在当前会话中明确指定直接合并）。
- **禁止在仓内堆过程日志**：不再新建带日期的一次性过程日记或状态堆叠文档；改动来龙去脉留在 git commit 与 PR 描述中。
- **活文档覆写不追加**：`README*`、`docs/COMPATIBILITY*`、`docs/HOW-IT-WORKS*`、`docs/FASTBOOT-BOOT*`、`docs/PORTING*`、`docs/SLOT-C-GUIDE*` 等现行文档只保留“此刻为真”的内容；过时结论直接删除，严禁同一文档内新旧内容并存互搏。

## 5. 证据与表达

- 关键结论须明确区分真机实测、离线仿真与静态推断，不得混为一谈。
- 坐标使用 `bin@` 或 `file@`（`file = bin + 0x200`）。SHA-256、偏移、差异字节数必须现算。
- 函数归属和结构体布局以 ELF + IDA 为准。
- 只读调研可直接做；落盘修改或设备操作前先给简洁流程图，等确认再动手。

## 6. 公开仓卫生边界

- 不提交原厂镜像（及原厂派生二进制）、设备串号或本机绝对路径。
- 本机路径与镜像配置放在 gitignored 的 `.env.local`。
- 提交前必须通过 `python verify/run_all.py`。
