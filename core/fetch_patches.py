#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fetch_patches.py -- Strict `0x`-prefixed fetch argument parser & protocol helpers.

Addresses two porting pitfalls in fastboot `fetch:` handling:
  1. Protocol boundary:
     - Stock `fastboot fetch` CLI requires `getvar:max-fetch-size` (and `zofs`
       on m4 frontends) before issuing chunked fetches. Without the m4 getvar
       frontend, stock CLI prints "Device does not support fetch command."
     - Private `fetch:<part>:0x<off>:0x<len>` reads directly, provided the host
       queries/honors `max-fetch-size` and ALWAYS sends `0x`-prefixed hex.
  2. Strict `^0x[0-9a-fA-F]+$` validation (fail-closed):
     - Legacy rev35b hex parser (`bin@0x04DC`, 72 B) skipped `'x'`/`'X'` anywhere
       and accepted bare decimal-looking hex (`fetch:lk_b:1000:1000`), bare `"0x"`,
       mid-token `'x'`, and ASCII `'@'`/`'\\x60'`. A mismatched byte count between
       host and device stalls the USB endpoint and wedges fastboot until power cycle.
     - `build_strict_hex_parser()` generates a drop-in, position-independent AArch64
       parser with the exact same register ABI (`x19` in/out ptr, `x8` parsed value,
       `w12` digit count where `0` => caller `cbz w12, FAIL`, scratch `w9..w11`)
       that enforces `^0x[0-9a-fA-F]{1,16}$` fail-closed.
"""
from __future__ import annotations

import re
import struct

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

# Legacy rev35b fetch handler reference coordinates (bin = file - 0x200)
REV35B_FETCH_BLOCK_BIN = 0x0338
REV35B_FETCH_CALLER_OFF_BL = 0x0368  # bl parse_hex (offset)
REV35B_FETCH_CALLER_LEN_BL = 0x0384  # bl parse_hex (length)
REV35B_LEGACY_PARSER_BIN = 0x04DC
REV35B_LEGACY_PARSER_SIZE = 72       # 18 instructions (0x04DC..0x0524)

STRICT_HEX_TOKEN_RE = re.compile(r"^0x[0-9a-fA-F]{1,16}$")
STRICT_FETCH_CMD_RE = re.compile(
    r"^fetch:([A-Za-z0-9_.-]+):(0x[0-9a-fA-F]{1,16}):(0x[0-9a-fA-F]{1,16})$"
)
PART_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def _asm(src: str, base_va: int = 0) -> bytes:
    enc, _ = _KS.asm(src, base_va)
    if not enc:
        raise RuntimeError(f"Keystone returned empty encoding for:\n{src}")
    return bytes(enc)


def _enc_bl(src_bin: int, dst_bin: int) -> bytes:
    off = dst_bin - src_bin
    if off % 4 != 0 or not (-(1 << 27) <= off < (1 << 27)):
        raise ValueError(f"bl out of range: 0x{src_bin:X} -> 0x{dst_bin:X}")
    imm26 = (off >> 2) & 0x03FFFFFF
    return struct.pack("<I", 0x94000000 | imm26)


def build_strict_hex_parser() -> bytes:
    """Assemble position-independent AArch64 strict `^0x[0-9a-fA-F]{1,16}$` hex parser.

    Register ABI (identical to rev35b `bin@0x04DC`):
      In:  x19 = pointer to token (terminated by `:` or `\\0`)
      Out: x8  = parsed 64-bit unsigned value (undefined when w12 == 0)
           w12 = parsed hex digit count (`0` => invalid; caller rejects via `cbz w12, FAIL`)
           x19 = pointer to first unconsumed byte (caller verifies `:` or `\\0`)
      Clobbers: w9, w10, w11 (no stack, no memory writes, strictly PIC).
    """
    src = """
        mov x8, xzr
        mov w12, wzr
        ldrb w9, [x19]
        cmp w9, #0x30
        b.ne ret_now
        ldrb w9, [x19, #1]
        cmp w9, #0x78
        b.ne ret_now
        add x19, x19, #2
    loop:
        ldrb w9, [x19]
        sub w10, w9, #0x30
        cmp w10, #9
        b.ls digit
        orr w11, w9, #0x20
        sub w10, w11, #0x61
        cmp w10, #5
        b.hi ret_now
        add w10, w10, #10
    digit:
        cmp w12, #16
        b.hs fail_overflow
        lsl x8, x8, #4
        orr x8, x8, x10
        add w12, w12, #1
        add x19, x19, #1
        b loop
    fail_overflow:
        mov w12, wzr
    ret_now:
        ret
    """
    blob = _asm(src)
    assert len(blob) % 4 == 0
    return blob


def build_fetch_strict_0x_patches(
    parser_cave_bin: int,
    *,
    caller_off_bl_bin: int = REV35B_FETCH_CALLER_OFF_BL,
    caller_len_bl_bin: int = REV35B_FETCH_CALLER_LEN_BL,
) -> dict[str, tuple[int, bytes]]:
    """Build patch map redirecting a rev35b-lineage fetch block to the strict 0x parser.

    Because the strict parser (108 B) exceeds the legacy 72 B slot at `0x04DC..0x0524`,
    callers pass a verified 4-byte-aligned free cave `parser_cave_bin` (e.g. from claims.json),
    and the two `bl parse_hex` instructions at `0x0368` and `0x0384` are redirected there.
    """
    if parser_cave_bin % 4 != 0:
        raise ValueError(f"parser_cave_bin 0x{parser_cave_bin:X} must be 4-byte aligned")
    parser = build_strict_hex_parser()
    return {
        "fetch_strict_hex_parser": (parser_cave_bin, parser),
        "fetch_caller_off_bl": (caller_off_bl_bin, _enc_bl(caller_off_bl_bin, parser_cave_bin)),
        "fetch_caller_len_bl": (caller_len_bl_bin, _enc_bl(caller_len_bl_bin, parser_cave_bin)),
    }


def format_fetch_cmd(
    part: str,
    offset: int,
    length: int,
    *,
    max_fetch_size: int | None = None,
) -> str:
    """Format a strict `fetch:<part>:0x<off>:0x<len>` command and validate bounds.

    Always emits lowercase `0x` prefixes so device and host agree on exact byte counts.
    When `max_fetch_size` is provided, refuses lengths exceeding it (or <= 0).
    """
    if not part or not PART_NAME_RE.fullmatch(part):
        raise ValueError(f"invalid partition name for fetch: {part!r}")
    if not isinstance(offset, int) or offset < 0 or offset > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"fetch offset out of u64 range: {offset!r}")
    if not isinstance(length, int) or length <= 0 or length > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"fetch length must be positive u64: {length!r}")
    if max_fetch_size is not None:
        if max_fetch_size <= 0:
            raise ValueError(f"max_fetch_size must be positive: {max_fetch_size!r}")
        if length > max_fetch_size:
            raise ValueError(
                f"fetch length 0x{length:x} ({length}) exceeds max-fetch-size "
                f"0x{max_fetch_size:x} ({max_fetch_size}); split into chunks <= max-fetch-size"
            )
    return f"fetch:{part}:0x{offset:x}:0x{length:x}"


def parse_strict_fetch_cmd(cmd: str) -> tuple[str, int, int]:
    """Parse and strictly validate `fetch:<part>:0x<off>:0x<len>`. Raises ValueError on bad syntax."""
    m = STRICT_FETCH_CMD_RE.fullmatch(cmd.strip())
    if not m:
        raise ValueError(
            f"invalid fetch command {cmd!r}; expected strict 'fetch:<part>:0x<hex>:0x<hex>'"
        )
    part, off_s, len_s = m.group(1), m.group(2), m.group(3)
    off = int(off_s, 16)
    length = int(len_s, 16)
    if length == 0:
        raise ValueError(f"fetch length must be non-zero in {cmd!r}")
    return part, off, length
