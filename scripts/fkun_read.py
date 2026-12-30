#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/fkun_read.py -- Host-side parser for FKU1 32-byte runtime trace ring dumps.

Reads a partition slice containing FKU1 records (default 64 slots x 32 B) and validates
each record's CRC-32 using `probering_read.crc32_os3`.

Record layout (32 B, little-endian):
  +0x00  4B  magic        = b"FKU1"
  +0x04  4B  packed       = [seq (u8), status/stage (u8), state (u8), reserved (u8)]
                            status bit7=1 => L1 reach marker (stage = status & 0x7F)
                            status bit7=0 => L2 result code
  +0x08  4B  digest       = CRC-32 digest of traced input payload
  +0x0C  4B  tag          = 4-byte mode/build tag word
  +0x10  8B  reserved     = zero
  +0x18  4B  crc32        = crc32_os3(bytes[0x00:0x18])
  +0x1C  4B  reserved     = zero

Usage:
  python scripts/fkun_read.py --dump ring-dump.bin [--base 0x606000] [--slots 64] [--json]

Exit codes:
  0 = at least one CRC-valid FKU1 record found
  1 = no valid FKU1 records found
  2 = usage / unreadable input
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "scripts")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from probering_read import crc32_os3  # noqa: E402

FKU1 = b"FKU1"
RING_BASE = 0x606000
SLOTS = 64
REC_SIZE = 0x20
CRC_LEN = 24


def _harden_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def parse_rec(rec: bytes, slot: int) -> dict | None:
    """Parse one 32-byte FKU1 slot; return None if magic != FKU1."""
    if len(rec) < REC_SIZE or rec[:4] != FKU1:
        return None
    packed = struct.unpack_from("<I", rec, 4)[0]
    crc = struct.unpack_from("<I", rec, 0x18)[0]
    code = (packed >> 8) & 0xFF
    crc_calc = crc32_os3(rec[:CRC_LEN])
    return {
        "slot": slot,
        "seq": packed & 0xFF,
        "kind": "L1" if (code & 0x80) else "L2",
        "stage": (code & 0x7F) if (code & 0x80) else None,
        "code": code,
        "state": (packed >> 16) & 0xFF,
        "hi": (packed >> 24) & 0xFF,
        "digest": struct.unpack_from("<I", rec, 8)[0],
        "tag": struct.unpack_from("<I", rec, 0xC)[0],
        "zero10": struct.unpack_from("<I", rec, 0x10)[0],
        "zero14": struct.unpack_from("<I", rec, 0x14)[0],
        "crc": crc,
        "crc_calc": crc_calc,
        "crc_ok": (crc == crc_calc),
        "zero1c": struct.unpack_from("<I", rec, 0x1C)[0],
    }


def parse_dump(data: bytes, base_off: int = RING_BASE, slots: int = SLOTS) -> list[dict]:
    """Parse sequential 32-byte slots from a ring dump."""
    out: list[dict] = []
    for i in range(slots):
        rec = data[i * REC_SIZE : (i + 1) * REC_SIZE]
        if len(rec) < REC_SIZE:
            break
        parsed = parse_rec(rec, i)
        if parsed is not None:
            parsed["at"] = f"0x{base_off + i * REC_SIZE:x}"
            out.append(parsed)
    return out


def main(argv: list[str] | None = None) -> int:
    _harden_streams()
    ap = argparse.ArgumentParser(description="Parse FKU1 runtime trace ring dump (read-only)")
    ap.add_argument("--dump", required=True, help="Ring dump binary (at least slots * 32 B)")
    ap.add_argument("--base", default=f"0x{RING_BASE:x}", help="Partition offset corresponding to byte 0 of dump")
    ap.add_argument("--slots", type=int, default=SLOTS, help="Number of 32-byte slots (default: 64)")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    p = Path(args.dump)
    if not p.is_file():
        sys.stderr.write(f"ERROR: cannot read dump: {p}\n")
        return 2
    data = p.read_bytes()
    if len(data) < args.slots * REC_SIZE:
        sys.stderr.write(
            f"ERROR: dump is only {len(data)} B (< {args.slots} slots x {REC_SIZE} B)\n"
        )
        return 2

    recs = parse_dump(data, int(args.base, 0), args.slots)
    good = [r for r in recs if r["crc_ok"]]
    if args.json:
        print(json.dumps({"dump": str(p), "records": recs, "valid": len(good)}, indent=2))
    else:
        print(f"== fkun_read  {p}  {len(data)} B")
        if not recs:
            print("  0 FKU1 records in ring.")
        for r in recs:
            ok = "crc=OK" if r["crc_ok"] else f"crc=BAD(calc={r['crc_calc']:08x})"
            label = f"L1 stage={r['stage']}" if r["kind"] == "L1" else f"L2 code={r['code']}"
            print(
                f"  {r['at']}  slot={r['slot']:<2d} seq={r['seq']:<3d} {label:<12s} "
                f"state={r['state']} tag={r['tag']:08x} digest={r['digest']:08x}  {ok}"
            )
            if r["hi"] or r["zero10"] or r["zero14"] or r["zero1c"]:
                print(
                    f"      WARN non-zero reserved words (hi={r['hi']:02x} "
                    f"z10={r['zero10']:08x} z14={r['zero14']:08x} z1c={r['zero1c']:08x})"
                )
        if recs:
            l1_cnt = sum(1 for r in recs if r["kind"] == "L1")
            l2_cnt = sum(1 for r in recs if r["kind"] == "L2")
            print(
                f"  SUMMARY: total={len(recs)} (L1={l1_cnt}, L2={l2_cnt}), "
                f"crc_ok={len(good)}, seqs={[r['seq'] for r in recs]}"
            )
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
