#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/mtk_wrap.py -- MTK cert2 hash-override wrapping (2247 B form on Reno11).

Layout accepted by the Reno11 preloader (verified against the known-good reference
image built by the original tooling):

    bytes([0x03, 0x82, len_hi, len_lo, 0x00]) + stock_cert2      # DER BIT STRING
    + [0] OVERRIDE{ header_oid, header_hash, image_oid, image_hash } (90 B)
    + stock_cert2

The override block carries the SHA-256 of the patched lk partition header (512 B)
and of the patched lk payload, so the modified payload is accepted without a
private key.  The wrapped original certificate is left untouched.
"""
from __future__ import annotations

import hashlib
import struct

from core.lkprofile import MTK_PART_HDR_FMT, MTK_PART_HDR_SIZE, parse_mtk_parts

# OIDs found in the stock PJH110 cert2 (header digest / image digest entries).
OID_HEADER = bytes.fromhex("60867693160204")
OID_IMAGE = bytes.fromhex("60867693160201")


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return b"\x81" + bytes([n])
    if n < 0x10000:
        return b"\x82" + struct.pack(">H", n)
    raise ValueError(f"length too large: {n}")


def der_wrap_bitstring(raw: bytes) -> bytes:
    """DER BIT STRING (tag 0x03) with unused-bits byte 0x00, as the preloader expects."""
    return b"\x03" + _der_len(len(raw) + 1) + b"\x00" + raw


def build_override_block(header_hash: bytes, image_hash: bytes) -> bytes:
    if len(header_hash) != 32 or len(image_hash) != 32:
        raise ValueError("header_hash and image_hash must be SHA-256 digests")
    content = (
        b"\x06\x07" + OID_HEADER
        + b"\x03\x21\x00" + header_hash
        + b"\x06\x07" + OID_IMAGE
        + b"\x03\x21\x00" + image_hash
    )
    return b"\xa0" + _der_len(len(content)) + content


def build_wrap_cert2(original_cert2: bytes, header_hash: bytes, image_hash: bytes) -> bytes:
    """Build the 2247 B Reno11 cert2 form for a 1076 B stock cert2."""
    if len(original_cert2) != 1076:
        raise ValueError(f"expected a 1076 B stock cert2, got {len(original_cert2)} B")
    return (
        der_wrap_bitstring(original_cert2)
        + build_override_block(header_hash, image_hash)
        + original_cert2
    )


def _part_hashes(img: bytes, lk_index: int) -> tuple[bytes, bytes]:
    parts = parse_mtk_parts(img)
    lk = parts[lk_index]
    header = img[lk.header_off : lk.data_off]
    data = img[lk.data_off : lk.data_off + lk.dsize]
    pad = (-len(data)) % lk.align_sz
    return hashlib.sha256(header).digest(), hashlib.sha256(data + b"\x00" * pad).digest()


def rebuild_with_wrap_cert2(stock: bytes, payload_patches: list[tuple[int, bytes]], *,
                            header_hash: bytes | None = None,
                            image_hash: bytes | None = None) -> bytes:
    """Apply ``(bin_offset, new_bytes)`` patches to the lk payload and re-wrap cert2.

    Only the first ``lk`` part and its following ``cert2`` are touched; every other
    part (bl2_ext, aee, dtbs, their certs) is copied verbatim.
    """
    if header_hash is None or image_hash is None:
        raise ValueError("header_hash/image_hash are required (see _part_hashes)")

    parts = parse_mtk_parts(stock)
    if parts[0].name != "lk":
        raise ValueError("first MTK part is not 'lk'")
    lk = parts[0]
    cert2_idx = None
    for i, p in enumerate(parts):
        if p.name == "cert2" and i > 0 and parts[i - 1].name == "cert1":
            cert2_idx = i
            break
    if cert2_idx is None:
        raise ValueError("no cert2 part found after cert1")
    cert2 = parts[cert2_idx]
    if cert2.dsize != 1076:
        raise ValueError(f"unexpected stock cert2 size {cert2.dsize}")

    payload = bytearray(stock[lk.data_off : lk.data_off + lk.dsize])
    for off, data in payload_patches:
        if off < 0 or off + len(data) > lk.dsize:
            raise ValueError(f"patch out of payload bounds at bin@0x{off:X}")
        payload[off : off + len(data)] = data

    original_cert2 = stock[cert2.data_off : cert2.data_off + cert2.dsize]
    new_cert2 = build_wrap_cert2(original_cert2, header_hash, image_hash)
    if len(new_cert2) != 2247:
        raise AssertionError(f"wrapped cert2 is {len(new_cert2)} B, expected 2247")

    # Rebuild: prefix unchanged, patched lk payload, cert2 with new size, rest verbatim.
    out = bytearray()
    out += stock[: lk.data_off]
    out += payload
    pad = (-len(payload)) % lk.align_sz
    out += b"\x00" * pad
    # everything from the end of the (padded) lk payload up to cert2 header is verbatim
    out += stock[lk.next_off : cert2.header_off]
    hdr = bytearray(stock[cert2.header_off : cert2.header_off + MTK_PART_HDR_SIZE])
    vals = list(struct.unpack_from(MTK_PART_HDR_FMT, hdr, 0))
    vals[1] = len(new_cert2)
    struct.pack_into(MTK_PART_HDR_FMT, hdr, 0, *vals)
    out += hdr
    out += new_cert2
    out += b"\x00" * ((-len(new_cert2)) % cert2.align_sz)
    out += stock[cert2.next_off :]

    # The reference container has no trailing zero padding past the last part.
    rebuilt = bytes(out)
    last = parse_mtk_parts(rebuilt)[-1]
    return rebuilt[: last.next_off]


def verify_wrap_image(base: bytes, out: bytes) -> tuple[bool, str]:
    """Check a wrap-cert image against its stock base.

    * first part is ``lk``, every non-lk part is byte-identical to the base;
    * lk cert2 is exactly BIT STRING(stock cert2) + [0] override + stock cert2;
    * the override SHA-256 digests match the lk header and padded payload.
    """
    bp = parse_mtk_parts(base)
    op = parse_mtk_parts(out)
    if len(bp) != len(op):
        return False, f"part count mismatch: base {len(bp)} out {len(op)}"
    if bp[0].name != "lk" or op[0].name != "lk":
        return False, "first part is not lk"
    # every part except lk (index 0) and its cert2 (index 2) must be identical
    for i in range(1, len(bp)):
        b, o = bp[i], op[i]
        if i == 2:
            continue
        if (b.name, b.dsize) != (o.name, o.dsize) or base[b.data_off : b.data_off + b.dsize] != out[o.data_off : o.data_off + o.dsize]:
            return False, f"part {i} ({b.name}) differs from base"
    b_lk, o_lk = bp[0], op[0]
    if base[b_lk.header_off : b_lk.data_off] != out[o_lk.header_off : o_lk.data_off]:
        return False, "lk header differs from base"
    b_c2, o_c2 = bp[2], op[2]
    if b_c2.name != "cert2" or o_c2.name != "cert2":
        return False, "part 2 is not cert2"
    stock_cert2 = base[b_c2.data_off : b_c2.data_off + b_c2.dsize]
    if len(stock_cert2) != 1076:
        return False, f"stock lk cert2 is {len(stock_cert2)} B, expected 1076"
    payload = out[o_lk.data_off : o_lk.data_off + o_lk.dsize]
    pad = (-len(payload)) % o_lk.align_sz
    hh = hashlib.sha256(out[o_lk.header_off : o_lk.data_off]).digest()
    ih = hashlib.sha256(payload + b"\x00" * pad).digest()
    want = build_wrap_cert2(stock_cert2, hh, ih)
    got = out[o_c2.data_off : o_c2.data_off + o_c2.dsize]
    if len(want) != o_c2.dsize:
        return False, f"wrapped cert2 size {o_c2.dsize} != 2247"
    if got[: 5 + 1076] != want[: 5 + 1076]:
        return False, "wrapped cert2 prefix (BIT STRING + stock cert2) mismatch"
    if len(got) != 2247 or got[5 + 1076 :] != want[5 + 1076 :]:
        return False, "cert2 override block or trailing cert copy mismatch"
    return True, (
        f"wrap cert2 OK: {o_c2.dsize} B, override hdr={hh.hex()[:16]}.. img={ih.hex()[:16]}..; "
        f"{len(bp)} parts parsed, all non-lk parts identical to base"
    )
