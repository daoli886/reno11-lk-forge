#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build/plan.py — 编排器入口：profile + 模块 → **构建计划**（不写镜像）。

架构前提（见 docs/ARCH.md §3）：**可执行性是运行期原语，不是静态落点属性**。
任何已映射的 2 MiB 块都能用 `core.make_exec()` 打开取指（清 PXN/UXN、置 AP[2]、tlbi+dsb+isb）。
 поэтому：
   * 镜像内只有 **bootstrap**（stage1 + make_exec/run/自证）需要"已验证可执行"的落点；
   * 其余模块代码放在 **arena**（RAM），启动时由 bootstrap 读入并 make_exec。

三条硬约束在这里落成可检查的规则：
  ① 唯一写者：只有 builds/ 能产镜像；plan 只产计划，apply 才写。
  ② 唯一地址权威：地址只来自 profiles/<device>.toml + claims.json；四项拒绝见下。
  ③ 模块不自选落点：manifest 只写 size / needs_exec / carrier / needs / depends_on。

退出码：0 = 计划成立；2 = 用法；3 = REFUSE。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import slot as SLOT          # noqa: E402  载具 partition_slot 的机制（本文件不写镜像，只判是否放得下）

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# 实施顺序（用户指定串行：wdt → stage1 → fbui → 音量键 → adb；fb 门插在 stage1 之后）。
# os5 线四模块（2026-12-23 迁移 M0-① 扩表，此前 plan 报「未知模块 %r」连自家模块都拒）：
#   rominfo-full 依赖 rominfo（check_deps 要求依赖排在 EXEC_ORDER 更前）。
# bv（2026-12-27 基座 M2）：bootstrap 载具，必须排在 stage1 / os5-fetch 之后
#   —— 那两个的 proven 落位靠 first-fit 顺序，bv 只吃它们剩下的已证洞。
#   fbauto（2026-12-27 常驻轮）：bootstrap 载具的**自装载器**，依赖 stage1（`bl` 进它的
#   make_exec 例程），必须排在 stage1 之后；排在这里也保证 stage1/os5-fetch/bv 的 proven 落位
#   先被 first-fit 定下来，它只吃 spare_c（0x7CD..0x9C0）。
EXEC_ORDER = ["wdtguard", "stage1", "fbgate",
              "os5-rominfo", "os5-rominfo-full", "os5-valve", "os5-fetch", "bv",
              "fbauto", "pwrkey", "fbdraw", "fbui", "keymenu", "adbshell", "selftest"]

# manifest 里出现这些键 = 模块在自选落点
ADDR_KEYS = {"addr", "bin", "file", "offset", "bin_start", "bin_end", "va", "pa", "cave"}


def refuse(msg: str) -> int:
    print("REFUSE: " + msg)
    return 3


PROFILE_SCHEMA_MAX = 2      # profile 的格式版本上限（升到 2 才需要改这里）
CLAIMS_SCHEMA_MIN = 1       # claims 的最低可读版本（只判 >=，与 profile 无关）
KNOWN_MANIFEST_KEYS = {"id","name","owner","size","need_bytes","carrier","needs","depends_on",
                       "needs_exec","region","source","gates","sec","wdt_sec","okstr",
                       "expected_sha","notes","version","kind"}
FIELD_DEPRECATED = {"need_bytes": "size"}


def load_toml(path: Path) -> dict:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from core.profile_loader import load_profile
    return load_profile(path)


def walk_keys(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield prefix + k, v
            yield from walk_keys(v, prefix + k + ".")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_keys(v, "%s[%d]." % (prefix, i))


# 模块目录默认 ROOT/modules。可被 set_modules_root() 改写 —— 只为一个用途：
# 让**夹具模块**（不进版本控制的临时候选）也能被 plan/orchestrate 走同一套代码，
# 否则"载具 partition_slot 的模块路径"永远没有被真跑过的机会（没跑过 = UNKNOWN）。
MODULES_ROOT = ROOT / "modules"


def set_modules_root(p) -> None:
    global MODULES_ROOT
    MODULES_ROOT = Path(p)


def load_manifest(mid: str) -> dict:
    p = MODULES_ROOT / mid / "manifest.toml"
    if not p.exists():
        raise FileNotFoundError(str(p))
    m = load_toml(p)
    m["_id"] = m.get("id", mid)
    return m


def check_manifest_no_addr(mid: str, m: dict) -> str | None:
    for key, val in walk_keys(m):
        leaf = key.split(".")[-1]
        if leaf in ADDR_KEYS:
            return ("%s 在 manifest 里写了落点字段 %r —— 模块只写需求，落点由编排器按 ADDRMAP 分配"
                    % (mid, key))
        if isinstance(val, str) and re.search(r"\b0x[0-9a-fA-F]{4,}\b", val):
            return "%s manifest 的字段 %r 里出现地址形状的值 %r" % (mid, key, val)
    return None


def missing_needs(mid: str, m: dict, prof: dict) -> list[str]:
    """needs 的**全部**缺口（三条判据：profile 没这个符号 / 无 addr 或 status=UNKNOWN / hits≠1）。

    为什么单独抽出来：`check_symbols` 只报第一条（plan 的既有输出口径一个字都不变），
    而 `builds/orchestrate.py` 的 P1 要把缺的符号**逐条列全**。两份输出必须出自**同一个函数**，
    否则"plan 拒、orchestrate 绿"这种假绿会换个形式再长出来。
    """
    syms = {s["name"]: s for s in prof.get("sym", [])}
    bad = []
    for need in m.get("needs", []):
        s = syms.get(need)
        if s is None:
            bad.append("%s needs %s（profile 里没有这个符号）" % (mid, need))
        elif s.get("status") == "UNKNOWN" or "addr" not in s:
            bad.append("%s needs %s（符号 UNKNOWN：%s）" % (mid, need, s.get("why", "-")))
        elif s.get("hits") != 1:
            bad.append("%s needs %s（hits=%r ≠ 1：多解 = 无解）" % (mid, need, s.get("hits")))
    return bad


def check_symbols(mid: str, m: dict, prof: dict) -> str | None:
    bad = missing_needs(mid, m, prof)
    return bad[0] if bad else None


def check_gates(mid: str, m: dict) -> str | None:
    for g in m.get("gates", []):
        p = ROOT / g
        if not p.exists():
            return "%s 的闸门 %s 不存在" % (mid, g)
        if "POSITIVE-CONTROL" not in p.read_text(encoding="utf-8", errors="replace"):
            return "%s 的闸门 %s 没有正控制（缺 POSITIVE-CONTROL 标记）" % (mid, g)
    return None


def _order_index(mid: str) -> int:
    """EXEC_ORDER 序号；表外模块排最后（orchestrate 会构建 plan 不认识的模块，不能让本函数炸）。"""
    return EXEC_ORDER.index(mid) if mid in EXEC_ORDER else len(EXEC_ORDER)


def check_deps(selected: list[str], manifests: dict | None = None) -> str | None:
    manifests = manifests if manifests is not None else {mid: load_manifest(mid) for mid in selected}
    for mid, m in manifests.items():
        for dep in m.get("depends_on", []):
            if dep not in manifests:
                return "%s 依赖 %s，但本次没选中它（依赖不闭包）" % (mid, dep)
            if _order_index(dep) >= _order_index(mid):
                return ("依赖序违反实施顺序：%s 依赖 %s，但 EXEC_ORDER 里 %s 排在 %s 之后"
                        % (mid, dep, dep, mid))
    return None


def overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def claim_range(e: dict) -> tuple[int, int]:
    """claims 条目区间兼容两种键：bin_start/bin_end 优先，缺失回落 bin=[s,e]。

    历史键名一个都不改（两种写法都可能出现，且可能同时出现）；优先用显式的
    bin_start/bin_end，没有才用 `bin` 数组。两种都没有 ⇒ 调用方必须自己判错。
    """
    if "bin_start" in e and "bin_end" in e:
        return int(e["bin_start"]), int(e["bin_end"])
    b = e.get("bin")
    if isinstance(b, (list, tuple)) and len(b) == 2:
        return int(b[0]), int(b[1])
    raise KeyError("claims 条目 %r 既没有 bin_start/bin_end，也没有 bin=[s,e]" % e.get("name"))


def claim_verified_exec(e: dict) -> bool:
    """这批洞里"可执行"的两种写法：exec_verified（新）/ executable_proven（forge 的历史键）。"""
    return bool(e.get("exec_verified")) or bool(e.get("executable_proven"))


def boot_regions(claims: dict) -> list[dict]:
    """bootstrap 可用的洞：exec_role=bootstrap 的主洞 + 所有已验证可执行的 free 洞。

    这样 `free_in_bootstrap` 这种"bootstrap 尾部补位"条目（只有 bin 数组）也能参与分配；
    不按名字硬编码，只看 kind/可执行证据。
    """
    out = []
    for r in claims["regions"]:
        if r.get("kind") not in ("free", None):
            continue
        if not claim_verified_exec(r):
            continue
        if r.get("exec_role") not in ("bootstrap", "spare", None):
            continue
        out.append(r)
    out.sort(key=lambda r: claim_range(r)[0])
    return out


def alloc_bootstrap(selected, prof, claims, out):
    """bootstrap：镜像内、必须落在已验证可执行的洞，且不得越出 allow_bin。

    多个洞按起点排序做 first-fit（一个洞放满就用下一个），不硬编码洞名。
    """
    allow = prof["image"]["allow_bin"]
    regions = claims["regions"]
    boots = boot_regions(claims)
    if not boots:
        return "claims.json 里没有已验证可执行的 free 洞（无处放 bootstrap）"
    slots = [{"r": r, "cur": claim_range(r)[0], "limit": claim_range(r)[1]} for r in boots]
    for mid in selected:
        m = load_manifest(mid)
        if m.get("carrier") not in ("bootstrap", "image"):
            continue
        # `region = "<claims 区间名>"`：把模块钉在某个区间里（本轮的用法 = stage1 钉回它的
        # proven 落点那一档）。没有这条时保持原样：按起点排序的 first-fit。
        want = m.get("region")
        if want:
            hit = next((s for s in slots if s["r"]["name"] == want), None)
            if hit is None:
                return "%s 声明 region=%r，但该区间不是\"已验证可执行的 bootstrap/spare 洞\"" % (mid, want)
            if hit["limit"] - hit["cur"] < int(m.get("size", 0)):
                return ("%s 声明 region=%r，但该区间剩余 %d B < 需要的 %d B"
                        % (mid, want, hit["limit"] - hit["cur"], int(m.get("size", 0))))
            slots = [hit] + [s for s in slots if s is not hit]
        size = int(m.get("size", m.get("need_bytes", 0)))
        if size <= 0:
            return "%s 的 size 非法：%r" % (mid, m.get("size"))
        slot = next((s for s in slots if s["limit"] - s["cur"] >= size), None)
        if slot is None:
            room = sum(s["limit"] - s["cur"] for s in slots)
            return ("%s（bootstrap）放不下：需要 %d B，已验证可执行的洞只剩 %d B，还差 %d B"
                    % (mid, size, room, size - room))
        start, end = slot["cur"], slot["cur"] + size
        if start < allow[0] or end > allow[1]:
            return ("out of allow_bin：%s 的 bootstrap 分配 0x%X..0x%X 越出 [0x%X,0x%X)"
                    % (mid, start, end, allow[0], allow[1]))
        if not claim_verified_exec(slot["r"]):
            return "%s needs exec but %s is exec_verified=false" % (mid, slot["r"]["name"])
        if start % 4:
            # A64 指令必须 4 对齐；洞起点若不是 4 对齐，第一条指令就错位 ⇒ 整段是垃圾。
            # 这条是 2026-12-27 常驻轮补的：spare_c 实测零段起点 0x7CD 不是 4 对齐。
            return ("%s 的落点 0x%X 不是 4 对齐（A64 指令必须 4 字节对齐）—— 洞起点要往前取整"
                    % (mid, start))
        for r in regions:
            if r.get("kind") == "free" or r.get("status") == "free":
                continue          # 空闲条目：kind=free（新）或 status=free（forge 的历史键）
            lo, hi = claim_range(r)
            if overlap(start, end, lo, hi):
                return "overlap：%s 的 0x%X..0x%X 撞上 %s" % (mid, start, end, r["name"])
        for a in out:
            if overlap(start, end, a["start"], a["end"]):
                return "overlap：%s 与 %s 相交" % (mid, a["id"])
        slot["cur"] = end
        out.append(dict(id=mid, owner=m["owner"], carrier="bootstrap", space="image:bin",
                        start=start, end=end, size=size, exec="verified",
                        region=slot["r"]["name"], region_end=slot["limit"]))
    return None


def alloc_arena(selected, prof, claims, out):
    """模块区：RAM arena 内顺序打包；不跨 2 MiB 块；返回用到的块号（make_exec 用）。"""
    arena = prof.get("arena")
    if not arena:
        return None, []
    base = int(arena["ram_va"])
    size = int(arena["size"])
    block = int(arena["block"])
    align = int(arena.get("align", 8))
    if base % block:
        return "arena.ram_va 没按 2 MiB 对齐（0x%X %% 0x%X != 0）" % (base, block), []
    if size % block:
        return "arena.size 不是 2 MiB 的整数倍（0x%X）" % size, []
    if claims.get("regions"):
        base_low = base & 0xFFFFFFFF
        hit = [r for r in claims["regions"]
               if r.get("kind") == "arena"
               and claim_range(r) != (base_low, base_low + size)]
        if hit:
            return "arena 区间与 claims.json 不一致：%r" % hit[0]["name"], []

    cur = base
    blocks = set()
    for mid in selected:
        m = load_manifest(mid)
        if m.get("carrier") not in ("arena", "download"):
            continue
        size_m = int(m.get("size", m.get("need_bytes", 0)))
        if size_m <= 0:
            return "%s 的 size 非法：%r" % (mid, m.get("size")), []
        off = cur - base
        off = (off + align - 1) // align * align
        # 2 MiB 粒度：模块不许跨块（一个块一次权限决策，跨块会让"打包"变成两块的取舍）
        blk_of_start = (base + off) // block
        if (base + off + size_m - 1) // block != blk_of_start:
            off = (blk_of_start + 1) * block - base      # 跳到下一块起点（丢一点空间，换清晰语义）
            if off + size_m > size:
                return ("arena 放不下 %s：需要 %d B，剩余 %d B，还差 %d B"
                        % (mid, size_m, size - off, size_m - (size - off)), [])
        va = base + off
        if va + size_m > base + size:
            return ("arena 放不下 %s：需要 %d B，剩余 %d B，还差 %d B"
                    % (mid, size_m, base + size - va, va + size_m - (base + size))), []
        blocks.add((va - base) // block)
        out.append(dict(id=mid, owner=m["owner"], carrier=m.get("carrier", "arena"), space="ram:arena",
                        start=va, end=va + size_m, size=size_m,
                        block=(va - base) // block, exec="runtime:make_exec"))
        cur = va + size_m
    return None, sorted(blocks)


def alloc_slot(selected, prof, out, slot_name=None, img_len=None, measured_end=None):
    """载具 `partition_slot`：落点由 profile 的 `[[slot]]` 决定，**不进** first-fit。

    为什么单独一个分配函数：槽的位置由镜像里那条 `mov x20,#imm` 决定（外部约束），
    既不是 bootstrap 的"洞"，也不是 arena 的"打包"；而且它的坐标是 **file**，
    与其它两种载具的 **bin** 不同 —— 混在一张表里迟早会出现 §M13 那种"拿 file 比 bin"的事故，
    所以这里额外带上 file_start/file_end 并把 space 写成 `file:slot`。

    默认不变：profile 没有 [[slot]]、或没有模块声明 carrier=partition_slot 时，本函数不改任何东西。
    """
    try:
        slots = SLOT.norm_slots(prof)
    except ValueError as e:
        return str(e)
    wanting = []
    for mid in selected:
        m = load_manifest(mid)
        if m.get("carrier") == "partition_slot":
            wanting.append((mid, m))
    if not wanting:
        return None
    if not slots:
        return ("%s 要 carrier=partition_slot，但 profile 没有 [[slot]]（槽坐标只许来自 profile）"
                % ", ".join(mid for mid, _ in wanting))
    if len(wanting) > 1:
        return ("一个槽只能装一份 body，本次有 %d 个模块要进槽：%s（多解 = 无解，不许取第一个）"
                % (len(wanting), ", ".join(mid for mid, _ in wanting)))
    slot, bad = SLOT.pick_slot(slots, slot_name)
    if bad:
        return bad
    mid, m = wanting[0]
    size = int(m.get("size", m.get("need_bytes", 0)))
    if size <= 0:
        return "%s 的 size 非法：%r" % (mid, m.get("size"))
    bad = SLOT.check_placement(slot, SLOT.SLOT_HDR_LEN + size, img_len, measured_end)
    if bad:
        return bad
    if img_len is None:
        # 没有镜像 ⇒ 容器尾/越界都核不了。SKIP ≠ PASS：不许在 UNVERIFIED 状态下说"计划成立"，
        # 所以这里直接 REFUSE（`plan.py --img <镜像>` 才允许算带槽的计划）。
        return ("%s 要 carrier=partition_slot，但没给 --img：槽的容器/越界检查做不了，"
                "UNVERIFIED 不算通过" % mid)
    out.append(dict(id=mid, owner=m["owner"], carrier="partition_slot", space="file:slot",
                    start=None, end=None, size=size,
                    file_start=slot["file"], file_end=slot["file"] + SLOT.SLOT_HDR_LEN + size,
                    slot=slot["name"], window=slot["size"], header=slot["header"],
                    body_max=slot["body_max"], align=slot["align"],
                    exec="external:STG2 装载器"))
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="编排器：profile + 模块 → 构建计划（不写镜像）")
    ap.add_argument("--profile", required=True)
    ap.add_argument("--modules", default=",".join(EXEC_ORDER))
    ap.add_argument("--claims", default="claims.json")
    ap.add_argument("--img", default=None, help="给 stock 镜像则先比对 profile 的 sha256"
                    "（载具 partition_slot 还要用它实测容器尾）")
    ap.add_argument("--slot", default=None,
                    help="profile 声明多个 [[slot]] 时按名字选一个（不给且多槽 ⇒ REFUSE：多解 = 无解）")
    ap.add_argument("--modules-root", default=None,
                    help="模块目录（默认 ROOT/modules）；只为在 scratch 里跑夹具模块，默认行为不变")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    if a.modules_root:
        set_modules_root(a.modules_root)

    prof = load_toml(ROOT / a.profile)
    claims = json.loads((ROOT / a.claims).read_text(encoding="utf-8"))
    selected = [x.strip() for x in a.modules.split(",") if x.strip()]
    if any(m not in EXEC_ORDER for m in selected):
        return refuse("未知模块 %r（已知：%s）" % (selected, ",".join(EXEC_ORDER)))

    # 版本各自校验、互不绑定（缺陷 2）
    if prof.get("schema_version") != PROFILE_SCHEMA_MAX:
        return refuse("profile schema_version=%r 不受支持（本 plan.py 支持 %r）"
                      % (prof.get("schema_version"), PROFILE_SCHEMA_MAX))
    if not isinstance(claims.get("schema"), int) or claims.get("schema") < CLAIMS_SCHEMA_MIN:
        return refuse("claims schema=%r 过旧（本 plan.py 至少需要 %r；两者独立演进）"
                      % (claims.get("schema"), CLAIMS_SCHEMA_MIN))
    img_len, ctr_end = None, None
    if a.img:
        import hashlib
        blob = Path(a.img).read_bytes()
        got = hashlib.sha256(blob).hexdigest()
        if got != prof["image"]["sha256"]:
            return refuse("镜像 sha256 不符：profile=%s 实得=%s"
                          % (prof["image"]["sha256"], got))
        # 载具 partition_slot 的两条实测输入：镜像长度（越界）与容器尾（不许压容器）。
        # 容器尾从这份镜像的 part 链表算出来，不从 profile 抄 —— 声明与实测不符由 check_placement 判红。
        img_len, ctr_end = len(blob), SLOT.container_end(blob)

    # owner 缺失（claims 侧）
    for r in claims["regions"]:
        if "owner" not in r:
            return refuse("owner 缺失：claims 区间 %r 没有 owner" % r.get("name"))
        if "source" not in r:
            return refuse("owner 缺失：claims 区间 %r 没有 source" % r.get("name"))

    for mid in selected:
        m = load_manifest(mid)
        for bad in (check_manifest_no_addr(mid, m), check_symbols(mid, m, prof),
                    check_gates(mid, m)):
            if bad:
                return refuse(bad)
        if not m.get("owner"):
            return refuse("owner 缺失：%s 的 manifest 没有 owner" % mid)
    bad = check_deps(selected)
    if bad:
        return refuse(bad)

    allocs: list[dict] = []
    bad = alloc_bootstrap(sorted(selected, key=EXEC_ORDER.index), prof, claims, allocs)
    if bad:
        return refuse(bad)
    bad, blocks = alloc_arena(sorted(selected, key=EXEC_ORDER.index), prof, claims, allocs)
    if bad:
        return refuse(bad)
    bad = alloc_slot(sorted(selected, key=EXEC_ORDER.index), prof, allocs,
                     slot_name=a.slot, img_len=img_len, measured_end=ctr_end)
    if bad:
        return refuse(bad)

    # 零字节模块（carrier="none" 且 size==0）：不占地址，但照样进分配表
    for mid in selected:
        mm = load_manifest(mid)
        if mm.get("carrier") == "none" and int(mm.get("size", 0)) == 0:
            allocs.append(dict(id=mid, owner=mm.get("owner"), carrier="none", space="none",
                               size=0, start=None, end=None, zero_size=True,
                               gates=mm.get("gates", [])))

    # 缺陷 1 硬闸：被选中却一个都没分配 ⇒ REFUSE，并打印原因
    alloc_ids = {x["id"] for x in allocs}
    missing = [m for m in selected if m not in alloc_ids]
    if missing:
        for m in missing:
            mm = load_manifest(m)
            why = []
            if "size" not in mm and "need_bytes" not in mm:
                why.append("manifest 缺 size（旧名 need_bytes 已弃用）")
            if not mm.get("carrier"):
                why.append("manifest 缺 carrier（应为 bootstrap / arena / download / partition_slot）")
            elif mm.get("carrier") not in ("bootstrap", "arena", "download", "partition_slot"):
                why.append("carrier=%r 不是 bootstrap/arena/download/partition_slot"
                           % mm.get("carrier"))
            if mm.get("carrier") == "partition_slot":
                why.append("槽分配未成立（profile 缺 [[slot]] 或 check_placement 判红，见上方 REFUSE 行）")
            for need in mm.get("needs", []):
                if need not in {s_["name"] for s_ in prof.get("sym", [])}:
                    why.append("符号 UNKNOWN：%s" % need)
            if not why:
                why.append("alloc 阶段未落位（arena 不足或候选区间被占）")
            print("UNALLOCATED %-9s 原因：%s" % (m, "; ".join(why)))
        return refuse("被选中的模块有 %d 个未分配：%s" % (len(missing), ", ".join(missing)))

    # 未知字段：只警告不拒绝
    for m in selected:
        mm = load_manifest(m)
        unk = sorted(set(mm) - KNOWN_MANIFEST_KEYS)
        if unk:
            print("WARN %s manifest 含未知字段：%s" % (m, ", ".join(unk)))
        for old, new in FIELD_DEPRECATED.items():
            if old in mm:
                print("WARN %s 使用已弃用字段 %s（请改用 %s）" % (m, old, new))

    arena_mods = [x["id"] for x in allocs if x["carrier"] in ("arena", "download")]
    if arena_mods and "arena" not in prof:
        return refuse("profile 缺 [arena]，但模块 %s 需要 arena" % ", ".join(arena_mods))
    base = int(prof["arena"]["ram_va"]) if "arena" in prof else 0
    block = int(prof["arena"]["block"]) if "arena" in prof else 0
    plan = dict(profile=a.profile, image_sha256=prof["image"]["sha256"],
                exec_order=[x["id"] for x in allocs],
                allocs=allocs,
                make_exec=[dict(block=b, va=hex(base + b * block),
                                note="bootstrap 启动时对每个块调一次 core.make_exec")
                           for b in blocks])
    if a.json:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
    else:
        print("PLAN %s  (image %s…)" % (a.profile, prof["image"]["sha256"][:16]))
        print("  %-9s %-8s %-10s %6s  %s" % ("module", "carrier", "space", "bytes", "where"))
        for x in allocs:
            if x.get("zero_size"):
                print("  %-9s %-8s %-10s %6d  %s：zero-size，已满足，闸门 %s"
                      % (x["id"], x["carrier"], x["space"], 0, "n/a",
                         ", ".join(x.get("gates") or []) or "(none)"))
                continue
            if x["carrier"] == "partition_slot":
                # 坐标是 file（不是 bin）：写清楚前缀，免得后面有人按 bin 去减 0x200
                print("  %-9s %-13s %-10s %6d  file 0x%X..0x%X（槽 %s，窗口 0x%X，body 上限 0x%X，对齐 0x%X）"
                      % (x["id"], x["carrier"], x["space"], x["size"],
                         x["file_start"], x["file_end"], x["slot"], x["window"],
                         x["body_max"], x["align"]))
                continue
            print("  %-9s %-8s %-10s %6d  0x%X..0x%X%s"
                  % (x["id"], x["carrier"], x["space"], x["size"], x["start"], x["end"],
                     "" if x["carrier"] == "bootstrap" else "  (block %d)" % x["block"]))
        print("  make_exec（自动插入 bootstrap）：%s"
              % (", ".join("block %d @ 0x%X" % (b, base + b * block) for b in blocks)
                 or "无"))
        print("  OK：计划成立（未写任何镜像）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
