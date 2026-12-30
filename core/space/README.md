# core/space — 空洞与空间分配约定

镜区空洞分配约定。现行分配逻辑由 `build/plan.py` 与 `scripts/check_placement.py` 按设备 profile 声明的已验证空洞计算。

- 只使用在 profile 中声明且已完成可执行性验证（`exec_verified = true`）的区间。
- 分配顺序完全确定：相同输入产出完全一致的布局。
- 任意一项补丁越界或发生重叠时，整次构建立即中止。
