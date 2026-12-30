#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/probering_read.py -- Host-side parser for FBU7 / FBU8 / ADBM runtime probe rings.

Reads a partition dump containing 32-byte probe ring records written by device-side
runtime diagnostics and verifies each record's IEEE-compatible CRC-32 (`crc32_os3`).

Record layout (32 B, little-endian):
  FBU7: +0x00 'FBU7' | +0x04 [seq+1, key, idx, old] | +0x08 calls | +0x0C frames
        | +0x10 fails | +0x14 0 | +0x18 crc32(bytes[0:24]) | +0x1C 0
  FBU8: +0x00 'FBU8' | +0x04 [seq+1, key, idx, 0]   | +0x08 ptr (u64)
        | +0x10 0 | +0x14 0 | +0x18 crc32(bytes[0:24]) | +0x1C 0
  ADBM: +0x00 'ADBM' | +0x04 [ev, aux, lid_lo, hid_lo] | +0x08 seq | +0x0C lid
        | +0x10 hid | +0x14 dlen | +0x18 tick | +0x1C 0 (no CRC)

Usage:
  python scripts/probering_read.py --dump slot.bin --ring 0x604000 [--slots 64] [--json]
  python scripts/probering_read.py --dump slot.bin --ring 0x602000 --slots 128 --family ADBM

Exit codes:
  0 = >= 1 valid record and 0 bad CRC records
  1 = no valid records or >= 1 CRC failure
  2 = usage / unreadable input
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

FBU7 = b"FBU7"
FBU8 = b"FBU8"
ADBM = b"ADBM"
REC_SIZE = 0x20


def _harden_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def crc32_os3(data: bytes) -> int:
    """Bit-reversed CRC-32 (init=0xFFFFFFFF, poly=0xEDB88320, xorout=0xFFFFFFFF)."""
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if (crc & 1) else 0)
    return crc ^ 0xFFFFFFFF


def parse_rec(rec: bytes) -> dict | None:
    """Parse one 32-byte ring slot; return None if magic is unrecognized."""
    if len(rec) < REC_SIZE:
        return None
    magic = rec[0:4]
    out: dict[str, object] = {"magic": magic.decode("latin-1")}
    if magic in (FBU7, FBU8):
        seq1, key, idx, old = rec[4], rec[5], rec[6], rec[7]
        crc_stored = struct.unpack_from("<I", rec, 0x18)[0]
        crc_calc = crc32_os3(rec[0:24])
        out.update(
            seq=seq1 - 1,
            key=key,
            idx=idx,
            old=old,
            crc_stored=crc_stored,
            crc_calc=crc_calc,
            crc_ok=(crc_stored == crc_calc),
        )
        if magic == FBU7:
            out.update(
                calls=struct.unpack_from("<I", rec, 8)[0],
                frames=struct.unpack_from("<I", rec, 0xC)[0],
                fails=struct.unpack_from("<I", rec, 0x10)[0],
            )
        else:
            out.update(ptr=struct.unpack_from("<Q", rec, 8)[0])
        return out
    if magic == ADBM:
        ev, aux, lid_lo, hid_lo = rec[4], rec[5], rec[6], rec[7]
        out.update(
            ev=ev,
            aux=aux,
            lid_lo=lid_lo,
            hid_lo=hid_lo,
            seq=struct.unpack_from("<I", rec, 8)[0],
            lid=struct.unpack_from("<I", rec, 0xC)[0],
            hid=struct.unpack_from("<I", rec, 0x10)[0],
            dlen=struct.unpack_from("<I", rec, 0x14)[0],
            tick=struct.unpack_from("<I", rec, 0x18)[0],
            crc_ok=None,
        )
        return out
    return None


def parse_ring(data: bytes, ring_off: int, slots: int = 64) -> list[dict]:
    """Parse all non-empty recognized records from a ring buffer slice."""
    records: list[dict] = []
    for i in range(slots):
        off = ring_off + i * REC_SIZE
        rec = data[off : off + REC_SIZE]
        if len(rec) < REC_SIZE or rec == b"\x00" * REC_SIZE:
            continue
        parsed = parse_rec(rec)
        if parsed is not None:
            parsed["slot"] = i
            parsed["off"] = f"0x{off:X}"
            records.append(parsed)
    return records


def main(argv: list[str] | None = None) -> int:
    _harden_streams()
    ap = argparse.ArgumentParser(description="Parse FBU7 / FBU8 / ADBM runtime probe ring dumps")
    ap.add_argument("--dump", required=True, help="Partition dump file path")
    ap.add_argument("--ring", required=True, type=lambda x: int(x, 0), help="Ring offset in dump (e.g. 0x604000)")
    ap.add_argument("--slots", type=int, default=64, help="Number of 32-byte slots (default: 64)")
    ap.add_argument("--family", default="FBU", choices=("FBU", "ADBM"), help="Expected ring family")
    ap.add_argument("--json", action="store_true", help="Emit JSON lines")
    args = ap.parse_args(argv)

    dump_path = Path(args.dump)
    if not dump_path.is_file():
        print(f"[FATAL] dump not found: {dump_path}", file=sys.stderr)
        return 2
    data = dump_path.read_bytes()
    if args.ring + args.slots * REC_SIZE > len(data):
        print(
            f"[FATAL] dump length {len(data)} B < required ring end 0x{args.ring + args.slots * REC_SIZE:X}",
            file=sys.stderr,
        )
        return 2

    valid = 0
    bad_crc = 0
    empty = 0
    for i in range(args.slots):
        off = args.ring + i * REC_SIZE
        rec = data[off : off + REC_SIZE]
        if rec == b"\x00" * REC_SIZE:
            empty += 1
            continue
        r = parse_rec(rec)
        if r is None:
            if not args.json:
                print(f"slot {i:2d} @0x{off:X}: unrecognized magic {rec[0:4]!r}")
            continue
        valid += 1
        if r["crc_ok"] is False:
            bad_crc += 1
        if args.json:
            print(json.dumps({"slot": i, "off": f"0x{off:X}", **r}))
        else:
            if r["magic"] in ("FBU7", "FBU8"):
                extra = (
                    f"calls={r['calls']} frames={r['frames']} fails={r['fails']}"
                    if r["magic"] == "FBU7"
                    else f"ptr=0x{r['ptr']:X}"
                )
                crc_str = (
                    "OK"
                    if r["crc_ok"]
                    else f"BAD(stored={r['crc_stored']:#010x} calc={r['crc_calc']:#010x})"
                )
                print(
                    f"slot {i:2d} @0x{off:X} {r['magic']} seq={r['seq']:<3d} "
                    f"key={r['key']} idx={r['idx']} old={r['old']} {extra} crc={crc_str}"
                )
            else:
                print(
                    f"slot {i:2d} @0x{off:X} ADBM ev={r['ev']} aux={r['aux']} "
                    f"seq={r['seq']} lid={r['lid']} hid={r['hid']} dlen={r['dlen']} tick={r['tick']:#x}"
                )

    if not args.json:
        sha = hashlib.sha256(data).hexdigest()[:16]
        print(
            f"-- valid={valid} bad_crc={bad_crc} empty={empty} "
            f"slots={args.slots} @0x{args.ring:X} (dump sha256={sha}...)"
        )
    if bad_crc:
        return 1
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
