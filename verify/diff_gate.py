#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/diff_gate.py -- Generic data-driven image diff gate (replaces per-version copy-paste gates).

Usage:
  python verify/diff_gate.py --base <base.img> --img <prod.img> --declared <declared.tsv> [--selfcheck]
  python verify/diff_gate.py --selftest

TSV format (tab-separated, '#' comments and blank lines ignored):
  name <TAB> kind <TAB> coord <TAB> start <TAB> end [<TAB> note...]
  - coord: "bin" (file = start + 0x200) or "file" (raw file offset)
  - start, end: hex (0x...) or decimal byte offsets, half-open [start, end)
  - Header line starting with 'name\t' is skipped automatically.

Assertions:
  G1: Every byte that differs between base and img (plus non-zero appended bytes)
      MUST fall inside the union of declared intervals (outside_diff == 0).
  G2: Every declared interval MUST contain >= 1 changed/appended byte (no stale declarations).
  --selfcheck: Injects a 1-byte flip OUTSIDE all declared intervals in memory and
      asserts G1 turns RED (negative control).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PAYLOAD_FILE_OFF = 0x200


def parse_declared_tsv(path: Path) -> list[dict]:
    rows: list[dict] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if parts[0].lower() == "name":
            continue
        if len(parts) < 4:
            raise ValueError(f"{path}:{lineno}: expected >=4 tab-separated columns, got {len(parts)}")
        # Format A (explicit coord): name <TAB> kind <TAB> bin|file <TAB> start <TAB> end
        if len(parts) >= 5 and parts[2] in ("bin", "file"):
            name, kind, coord, s_raw, e_raw = parts[:5]
        else:
            # Format B (native V2/V21-DECLARED.tsv): name <TAB> start <TAB> end <TAB> kind [<TAB> source]
            name, s_raw, e_raw, kind = parts[:4]
            coord = "file" if kind == "append" else "bin"
        start = int(s_raw, 0)
        end = int(e_raw, 0)
        if coord == "bin":
            f_start = start + PAYLOAD_FILE_OFF
            f_end = end + PAYLOAD_FILE_OFF
        elif coord == "file":
            f_start = start
            f_end = end
        else:
            raise ValueError(f"{path}:{lineno}: unknown coord {coord!r} (want 'bin' or 'file')")
        if f_end <= f_start:
            raise ValueError(f"{path}:{lineno}: invalid range [{f_start:#x}, {f_end:#x})")
        rows.append({
            "name": name,
            "kind": kind,
            "coord": coord,
            "f_start": f_start,
            "f_end": f_end,
        })
    if not rows:
        raise ValueError(f"{path}: no declared intervals found")
    return rows


def evaluate(base: bytes, img: bytes, rows: list[dict]) -> dict:
    common = min(len(base), len(img))
    diff_offsets: list[int] = [i for i in range(common) if base[i] != img[i]]
    if len(img) > len(base):
        diff_offsets.extend(i for i in range(len(base), len(img)) if img[i] != 0)
    elif len(base) > len(img):
        diff_offsets.extend(range(len(img), len(base)))

    # Merge intervals for fast membership check
    intervals = sorted((r["f_start"], r["f_end"]) for r in rows)
    merged: list[tuple[int, int]] = []
    for s, e in intervals:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))

    def covered(off: int) -> bool:
        lo, hi = 0, len(merged) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            s, e = merged[mid]
            if s <= off < e:
                return True
            if off < s:
                hi = mid - 1
            else:
                lo = mid + 1
        return False

    outside = [off for off in diff_offsets if not covered(off)]
    per_row = []
    stale = []
    for r in rows:
        s, e = r["f_start"], r["f_end"]
        cnt = sum(1 for off in diff_offsets if s <= off < e)
        per_row.append((r["name"], cnt, e - s))
        if cnt == 0:
            stale.append(r["name"])

    return {
        "total_diff": len(diff_offsets),
        "outside": outside,
        "stale": stale,
        "per_row": per_row,
        "passed": (len(outside) == 0 and len(stale) == 0),
    }


def pick_outside_offset(img_len: int, rows: list[dict]) -> int:
    intervals = [(r["f_start"], r["f_end"]) for r in rows]
    for cand in range(PAYLOAD_FILE_OFF, img_len):
        if not any(s <= cand < e for s, e in intervals):
            return cand
    raise RuntimeError("no offset outside declared intervals available for negative control")


def run_synthetic_selftest() -> int:
    base = bytearray(4096)
    img = bytearray(4096)
    img[0x210:0x214] = b"\x1f\x20\x03\xd5"
    img[0x300:0x308] = b"LKFORGE\x00"
    rows = [
        {"name": "p1", "kind": "patch", "coord": "bin", "f_start": 0x210, "f_end": 0x214},
        {"name": "p2", "kind": "cave", "coord": "file", "f_start": 0x300, "f_end": 0x308},
    ]
    res_ok = evaluate(bytes(base), bytes(img), rows)
    if not res_ok["passed"] or res_ok["total_diff"] != 11:
        print("FAIL selftest positive control")
        return 1

    # Negative control 1: flip 1 byte outside union -> must fail
    bad1 = bytearray(img)
    bad1[0x250] ^= 0xFF
    res_n1 = evaluate(bytes(base), bytes(bad1), rows)
    if res_n1["passed"] or len(res_n1["outside"]) != 1:
        print("FAIL selftest negative control 1 (outside flip was not caught)")
        return 1

    # Negative control 2: stale declaration -> must fail
    rows_stale = rows + [{"name": "stale", "kind": "patch", "coord": "file", "f_start": 0x400, "f_end": 0x404}]
    res_n2 = evaluate(bytes(base), bytes(img), rows_stale)
    if res_n2["passed"] or "stale" not in res_n2["stale"]:
        print("FAIL selftest negative control 2 (stale declaration was not caught)")
        return 1

    print("PASS diff_gate selftest (pos=PASS, neg1_outside=TRUE-RED, neg2_stale=TRUE-RED)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generic data-driven LK image diff gate")
    ap.add_argument("--base", help="Base image path")
    ap.add_argument("--img", help="Product image path")
    ap.add_argument("--declared", help="Declared diff intervals TSV")
    ap.add_argument("--selfcheck", action="store_true", help="Run outside-union 1-byte flip negative control")
    ap.add_argument("--selftest", action="store_true", help="Run built-in synthetic positive + negative controls")
    a = ap.parse_args(argv)

    if a.selftest:
        return run_synthetic_selftest()

    if not (a.base and a.img and a.declared):
        print("ERROR: --base, --img, and --declared are required (or use --selftest)")
        return 2

    base = Path(a.base).read_bytes()
    img = Path(a.img).read_bytes()
    rows = parse_declared_tsv(Path(a.declared))
    res = evaluate(base, img, rows)

    print(f"BASE     {a.base} ({len(base)} B)")
    print(f"IMG      {a.img} ({len(img)} B)")
    print(f"DECLARED {a.declared} ({len(rows)} intervals)")
    print(f"DIFF     total={res['total_diff']} outside={len(res['outside'])} stale={len(res['stale'])}")
    for name, cnt, span in res["per_row"]:
        tag = "OK  " if cnt > 0 else "STALE"
        print(f"  {tag}  {name:<28s} changed={cnt:5d} / span={span:5d}")
    if res["outside"]:
        sample = ", ".join(f"0x{x:X}" for x in res["outside"][:10])
        print(f"FAIL outside-union diffs ({len(res['outside'])}): {sample}")

    if not res["passed"]:
        print("VERDICT: FAIL")
        return 1

    if a.selfcheck:
        off = pick_outside_offset(len(img), rows)
        mut = bytearray(img)
        mut[off] ^= 0xFF
        neg = evaluate(base, bytes(mut), rows)
        if neg["passed"] or off not in neg["outside"]:
            print(f"FAIL selfcheck: outside flip at file@0x{off:X} was NOT caught")
            return 1
        print(f"SELFCHECK TRUE-RED: outside 1-byte flip at file@0x{off:X} caught")

    print("VERDICT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
