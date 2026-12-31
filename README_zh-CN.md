<p align="center">
  <img src="./docs/assets/hero-banner-zh.png" alt="LK-Forge — 面向 MediaTek Little Kernel 的两区模块化引导平台" width="100%" />
</p>

<p align="center">
  <strong>简体中文</strong> · <a href="./README.md">English</a>
</p>

**LK-Forge** 是一个面向 MediaTek Little Kernel（LK）的两区模块化引导平台。它把改动拆成两层：在原厂 `lk` 镜像里一次性封入极简引导壳，把开机菜单、日志取证、`fastboot boot` 与自定义扩展放进独立槽区。以后改界面或加功能，直接热更新槽区就行，不用每次重改、重刷整个 LK。

> [!CAUTION]
> 修改引导镜像存在变砖风险。操作前请务必保留一个原厂未改动的**兜底槽**（默认推荐 `lk_b`）。**永不刷写兜底槽，永不触碰 `preloader`，也不要使用 `fastbootd` 或 `--disable-verification`。**

## 你能用它做什么

- **双主题开机菜单与实时日志**：内置 Classic ABL 经典界面与 Deep Space Aurora（深空极光）现代界面，可在开机时切换主题、修改引导开关、查看实时 LK 启动日志，出问题时自动安全回退。
- **免刷机 RAM `fastboot boot`**：把自定义内核或 Recovery 镜像临时加载到内存启动，走完整条原厂启动链路，却不改写闪存里的 `boot` 分区，调试内核不用反复刷机。
- **一键交棒 UEFI**：在开机菜单里或通过 `fastboot boot` 直接链式启动 `.efi` 载荷，平滑切入 UEFI 环境。
- **崩溃自动抓取 `expdb` 取证**：开机异常、内核早期崩溃或自动回落时，用脚本一键拉取并解析 `expdb` 日志，看清现场再排障，告别盲猜。
- **用纯 C 写自定义开机模块**：自带跨架构裸机 C 开发套件，一份 C 代码即可同时编出 ARM64 与 ARMv7 槽区模块，不手写汇编也能扩展开机流程，并可在电脑上先做离线仿真验证。

## 界面预览

<table align="center">
  <tr>
    <td align="center">
      <img src="./docs/assets/ui-classic-abl.png" alt="Classic ABL 真机帧缓冲界面" height="520" />
    </td>
    <td align="center">
      <img src="./docs/assets/ui-ambient-aurora.png" alt="Deep Space Aurora 极光主题界面" height="520" />
    </td>
  </tr>
  <tr>
    <td align="center"><sub><strong>Classic ABL</strong>（真机帧缓冲）</sub></td>
    <td align="center"><sub><strong>Deep Space Aurora</strong>（极光主题）</sub></td>
  </tr>
</table>

## 我的设备能用吗？

动手之前，先花半分钟确认三件事：

1. **架构区别**：一键镜区构建与移植向导目前面向 **ARM64 MediaTek LK2** 设备。如果你手上的是 **ARMv7（32 位）** 老机型，可以用 [`slot_c/`](./docs/SLOT-C-GUIDE_zh-CN.md) 编写跨架构 C 槽区模块，但镜区侧需要按目标固件单独适配。
2. **现成机型 vs 移植新机**：仓库已在真机验证 **iQOO Z8（MT6896）** 与 **OPPO Reno11 5G（PJH110 / MT6896）**。其他 MediaTek ARM64 设备可以通过内置移植向导逐步适配，切勿把其他机型的产物直接刷进自己的设备。
3. **必备前提**：你需要先提取到当前固件对应的**原厂 `lk.img`**，确认 Preloader 能启动修改（或重签）后的镜像，并保留一个原厂未改动的 A/B 兜底槽。完整判断标准见 [**设备兼容性判断指南**](./docs/COMPATIBILITY_zh-CN.md)。

## OPPO Reno11 5G 适配

本仓库额外适配了 **OPPO Reno11 5G（PJH110，MT6896，固件 16.0.3.500）**，配置在 `profiles/devices/oppo/reno11/fw/pjh110-16.0.3.500.toml`。与原厂 `lk.img`（SHA-256 `16a34e35…`）配合使用，构建入口为：

```bash
python scripts/build_reno11.py --stock /path/to/stock/lk.img --out-dir out/reno11
```

- **布局**：5 MiB `lk_a` 工作槽 —— mirror 容器（cert2 wrap）→ SLTX@0x3B0000 → AMBA 资源包@0x3D0000 → POLICY@0x4F0000。
- **界面**：双主题开机菜单（Deep Space Aurora 现代界面 + Classic ABL 回退），音量键/电源键导航，启动徽标停留 3 秒，Product Info 的 `PRODUCT_NAME` 行在 fastboot 变量尚未发布时回退为 `k6895v1_64`。
- **门禁**：`smart_fbgate` 读取 POLICY 校验 CRC 并消耗 `boot_ticket`，票券为 0 且 `FLAG_AUTO_BOOT` 关闭时仍回 fastboot；已替换原厂 Orange State 警告页，保留徽标画面。
- **可选 RAWBOOT-UEFI**：`python scripts/build_reno11.py --stock <原厂 lk.img> --out-dir out/reno11 --rawboot-uefi` 会加入 `fastboot boot` 入口，接收 `ANDROID!` 头且名称为 `RAWBOOT-UEFI` 的载荷并交棒到 `download_base + 0x800` 的 BootShim。默认关闭；本仓库集成版已在该机完成冷启动、整分区回读、原厂 Android 启动及 `fastboot boot` 进入 UniXNU UEFI 的真机验证，且只操作工作槽 `lk_a`。
- **当前限制**：槽区菜单内的 UEFI 交棒及通用 Linux/Recovery RAM 启动仍是 fail-closed 桩；上述 RAWBOOT 路径只面向 UEFI 专用载荷。永远不写 `lk_b`，也不要改动 `preloader`。

## 文档与指南

上手命令、原理细节与排障方法都在对应的专题文档里，建议按顺序看：

1. [**设备兼容性判断指南**](./docs/COMPATIBILITY_zh-CN.md) — 判断你的设备能否使用 LK-Forge：架构范围、Preloader 签名校验、双槽兜底与前置准备。
2. [**运作原理**](./docs/HOW-IT-WORKS_zh-CN.md) — MediaTek 启动链、为什么不硬塞 LK 空洞，以及两区架构如何解耦镜区与槽区。
3. [**上手与新机型移植手册**](./docs/PORTING_zh-CN.md) — 环境体检、安全红线、4 步新机适配、真机冷启动验货与常见排障。
4. [**RAM `fastboot boot` 与 UEFI 交棒**](./docs/FASTBOOT-BOOT_zh-CN.md) — 免刷机内存启动内核镜像与 `.efi` 载荷的原理与验证方式。
5. [**跨架构 C 槽区开发指南**](./docs/SLOT-C-GUIDE_zh-CN.md) — 26 项冻结 ABI、8 事件分发模型，以及用纯 C11 编写 ARM64/ARMv7 自定义模块。
6. [**构想与历程**](./docs/JOURNEY_zh-CN.md) — LK-Forge 从几个小补丁长成模块化平台的故事，以及来自 [Kaeru](https://github.com/R0rt1z2/kaeru) 的启发。

想先在电脑上快速试试离线环境？装好 `requirements.txt` 后跑一行体检和离线测试即可（不会触碰任何设备）：

```bash
python scripts/port_wizard.py doctor && python verify/run_all.py
```

## 开源协议与免责声明

本项目基于 [**GPL-3.0**](./LICENSE) 协议开源。修改引导程序属于高风险底层操作，本项目按“现状”提供，不提供任何明示或暗示的担保；请始终保留原厂镜像备份并自行承担使用与刷写风险。
