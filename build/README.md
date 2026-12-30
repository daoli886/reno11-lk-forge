# build/ — 镜区镜像编排

`orchestrate.py` 是两区构建链路的镜区构建器。它读取设备 profile（`profiles/`）与区间声明文件（`claims.json`），校验原厂镜像后生成补丁镜像；槽区热插拔载荷由 `core/fbui_pro.py`、`slot_c/` 与 `scripts/slot_ctl.py` 独立打包与下发。

```bash
python build/orchestrate.py --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml --out out/vivo/iqoo-z8/os5-v24/lk-forged.img
```

| 文件 | 职责 |
|---|---|
| `orchestrate.py` | 校验原厂基座、校验区间、写入镜区补丁并执行回读核验 |
| `plan.py` | 只产出确定性的构建布局计划，不写镜像 |
| `claims.json` | 参考机型的地址区间声明台账 |
| `slot.py` / `slot_fbui.py` | 分区槽区载具与打包辅助 |
| `trampoline.py` / `body_asm.py` | 同类型调用点蹦床与按位置汇编 |

构建器默认 fail-closed：遇到区间重叠、越出 `allow_bin`、未验证可执行空洞或原厂期望字节不匹配时立即拒绝写盘。

槽位名称不在这里写死，工作槽与兜底槽由设备 profile 的 `[slot_policy]` 声明，详见 [`docs/PORTING_zh-CN.md`](../docs/PORTING_zh-CN.md) / [`docs/PORTING.md`](../docs/PORTING.md)。
