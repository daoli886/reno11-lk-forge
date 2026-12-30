#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/slotfmt.py -- lk-forge SLTX slot module package format (32 B header + PIC body).

Layout (little-endian, stored at slot area e.g. lk_b@0x700000):
  +0x00  4B  magic       = b"SLTX" (0x58544C53)
  +0x04  4B  version     = 1
  +0x08  4B  flags       bit0: 0=raw, 1=compressed (reserved)
  +0x0C  4B  body_len    bytes (4 <= body_len <= 0x10000, 4-byte aligned)
  +0x10  4B  entry_off   byte offset inside body (< body_len, 4-byte aligned)
  +0x14  4B  body_crc32  IEEE CRC32 over body[0:body_len]
  +0x18  4B  hdr_crc32   IEEE CRC32 over header[0x00:0x18]
  +0x1C  4B  reserved    0
  +0x20  NB  body        position-independent ARM64 code (zero hardcoded LK addresses)
"""
from __future__ import annotations

import struct
import zlib

SLTX_MAGIC = b"SLTX"
SLTX_VERSION = 1
SLTX_HDR_SIZE = 32
SLTX_MAX_BODY = 0x10000
SLTX_DEFAULT_OFF = 0x700000
SLOT_SAFE_MIN_OFF = 0x300000   # Strictly beyond 2.77 MB LK mirror container
SLOT_SAFE_MAX_END = 0x1000000  # 16 MiB lk_b partition limit


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def pack_slot_module(body: bytes, entry_off: int = 0, flags: int = 0) -> bytes:
    if len(body) % 4 != 0:
        body = body + b"\x00" * (4 - (len(body) % 4))
    if not (4 <= len(body) <= SLTX_MAX_BODY):
        raise ValueError(f"body_len {len(body)} out of range [4, {SLTX_MAX_BODY}]")
    if entry_off < 0 or entry_off >= len(body) or entry_off % 4 != 0:
        raise ValueError(f"invalid entry_off {entry_off}")
    body_crc = crc32_ieee(body)
    hdr_prefix = struct.pack("<4sIIIII", SLTX_MAGIC, SLTX_VERSION, flags, len(body), entry_off, body_crc)
    hdr_crc = crc32_ieee(hdr_prefix)
    hdr = hdr_prefix + struct.pack("<II", hdr_crc, 0)
    assert len(hdr) == SLTX_HDR_SIZE
    return hdr + body


def verify_slot_package(pkg: bytes) -> dict:
    if len(pkg) < SLTX_HDR_SIZE:
        return {"valid": False, "reason": "short_hdr"}
    hdr = pkg[:SLTX_HDR_SIZE]
    magic, ver, flags, body_len, entry_off, body_crc, hdr_crc, _res = struct.unpack("<4sIIIIIII", hdr)
    if magic != SLTX_MAGIC:
        return {"valid": False, "reason": "magic"}
    if ver != SLTX_VERSION:
        return {"valid": False, "reason": "version"}
    if crc32_ieee(hdr[:0x18]) != hdr_crc:
        return {"valid": False, "reason": "hdr_crc"}
    if not (4 <= body_len <= SLTX_MAX_BODY) or (body_len % 4) != 0:
        return {"valid": False, "reason": "body_len"}
    if entry_off >= body_len or (entry_off % 4) != 0:
        return {"valid": False, "reason": "entry_off"}
    if len(pkg) < SLTX_HDR_SIZE + body_len:
        return {"valid": False, "reason": "short_body"}
    body = pkg[SLTX_HDR_SIZE : SLTX_HDR_SIZE + body_len]
    if crc32_ieee(body) != body_crc:
        return {"valid": False, "reason": "body_crc"}
    return {
        "valid": True,
        "reason": "ok",
        "flags": flags,
        "body_len": body_len,
        "entry_off": entry_off,
        "body": body,
    }


def selftest() -> None:
    body = b"\x00\x00\x80\x52\xc0\x03\x5f\xd6"  # mov w0,#0; ret
    pkg = pack_slot_module(body)
    v = verify_slot_package(pkg)
    assert v["valid"] and v["body"] == body

    bad_hdr = bytearray(pkg)
    bad_hdr[12] ^= 4
    assert verify_slot_package(bytes(bad_hdr))["reason"] == "hdr_crc"

    bad_body = bytearray(pkg)
    bad_body[SLTX_HDR_SIZE] ^= 1
    assert verify_slot_package(bytes(bad_body))["reason"] == "body_crc"


if __name__ == "__main__":
    selftest()
    print("PASS core/slotfmt.py selftest")
