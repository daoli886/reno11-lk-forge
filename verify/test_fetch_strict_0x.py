#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/test_fetch_strict_0x.py -- Offline Unicorn ARM64 + host-tool verification for strict 0x fetch.

Verifies:
  1. Unicorn ARM64 simulation of `core.fetch_patches.build_strict_hex_parser()` wired to the exact
     rev35b two-argument caller sequence (`part:off:len` with `cbz w12, FAIL`, `:` check, `\\0` check):
     - Valid `0x`-prefixed offset/length pairs parse to exact 64-bit values (PASS).
     - Negative controls (bare hex `1000:1000`, partial `0x`, empty `0x`, mid-string `x`,
       non-hex chars, ASCII `@`/`\\x60`, uppercase `0X`, >64-bit 17-digit overflow, trailing junk)
       ALL fail-closed with FAIL (never silently parsed!).
  2. Patch relocation generator (`build_fetch_strict_0x_patches`) produces valid AArch64 BL encodings.
  3. Host-side `format_fetch_cmd` / `parse_strict_fetch_cmd` validation & max-fetch-size guard.
  4. Public `scripts/*.py` audit: no script emits bare `fetch:%s:%x:%x` without `0x`.
"""
from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.fetch_patches import (
    build_fetch_strict_0x_patches,
    build_strict_hex_parser,
    format_fetch_cmd,
    parse_strict_fetch_cmd,
)

_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

CODE_BASE = 0x10000000
DATA_BASE = 0x10100000
STACK_TOP = 0x101F0000
SENTINEL = 0x10080000


def _build_rev35b_caller_harness(parser_off: int) -> bytes:
    """Replicate rev35b `bin@0x0350..0x0398` argument dispatch calling `parser` at `CODE_BASE + parser_off`.

    In:  x19 = pointer to `<part>:<off>:<len>\\0` (after `"fetch:"` prefix stripped by fastboot)
    Out: x0  = 1 on PASS, 0 on FAIL
         x20 = parsed offset
         x21 = parsed length
    """
    src = f"""
        stp x29, x30, [sp, #-16]!
        mov x20, xzr
        mov x21, #-1
    scan_part:
        ldrb w9, [x19], #1
        cbz w9, fail_path
        cmp w9, #0x3a
        b.ne scan_part
        sturb wzr, [x19, #-1]
        bl #{parser_off}
        mov x20, x8
        cbz w12, fail_path
        ldrb w9, [x19]
        cmp w9, #0x3a
        b.ne fail_path
        add x19, x19, #1
        bl #{parser_off}
        mov x21, x8
        cbz w12, fail_path
        ldrb w9, [x19]
        cbnz w9, fail_path
        mov x0, #1
        ldp x29, x30, [sp], #16
        ret
    fail_path:
        mov x0, #0
        ldp x29, x30, [sp], #16
        ret
    """
    enc, _ = _KS.asm(src, 0)
    return bytes(enc)


def emu_run_fetch_args(arg_str: str, parser: bytes) -> tuple[bool, int, int]:
    parser_off = 0x200
    harness = _build_rev35b_caller_harness(parser_off)
    assert len(harness) <= parser_off

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(CODE_BASE, 0x100000)
    mu.mem_map(DATA_BASE, 0x100000)
    mu.mem_write(CODE_BASE, harness)
    mu.mem_write(CODE_BASE + parser_off, parser)
    mu.mem_write(DATA_BASE, arg_str.encode("ascii") + b"\x00" * 16)

    mu.reg_write(UC_ARM64_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
    mu.reg_write(UC_ARM64_REG_X19, DATA_BASE)
    mu.emu_start(CODE_BASE, SENTINEL, count=20000)

    ok = mu.reg_read(UC_ARM64_REG_X0) == 1
    off = mu.reg_read(UC_ARM64_REG_X20)
    length = mu.reg_read(UC_ARM64_REG_X21)
    return ok, off, length


def test_unicorn_strict_parser() -> None:
    parser = build_strict_hex_parser()
    print(f"[INFO] strict AArch64 hex parser size = {len(parser)} B ({len(parser)//4} insns)")

    positives = [
        ("lk_b:0x0:0x8000", 0x0, 0x8000),
        ("expdb:0x7e00000:0x200000", 0x7E00000, 0x200000),
        ("lk_a:0x1A2B:0x400", 0x1A2B, 0x400),
        ("lk_b:0x0000000000000001:0xffffffffffffffff", 1, 0xFFFFFFFFFFFFFFFF),
        ("boot_a:0xdeadbeef:0x1000", 0xDEADBEEF, 0x1000),
    ]
    for s, want_off, want_len in positives:
        ok, off, length = emu_run_fetch_args(s, parser)
        assert ok, f"positive case rejected: {s!r}"
        assert off == want_off and length == want_len, (
            f"wrong parse for {s!r}: got (0x{off:x}, 0x{length:x}), "
            f"want (0x{want_off:x}, 0x{want_len:x})"
        )
    print(f"  [PASS] Unicorn positive cases ({len(positives)}/{len(positives)})")

    negatives = [
        ("lk_b:1000:1000", "missing 0x on both (Pitfall #6 hang trigger)"),
        ("lk_b:0x0:1000", "missing 0x on length"),
        ("lk_b:1000:0x1000", "missing 0x on offset"),
        ("lk_b:0:0x1000", "single-digit bare 0"),
        ("lk_b:0x:0x1000", "bare 0x offset with zero digits"),
        ("lk_b:0x0:0x", "bare 0x length with zero digits"),
        ("lk_b:0x1x0:0x1000", "mid-token x"),
        ("lk_b:x100:0x1000", "leading x without 0"),
        ("lk_b:00x10:0x1000", "double leading zero before x"),
        ("lk_b:0X10:0x1000", "uppercase 0X prefix"),
        ("lk_b:0x1g:0x1000", "non-hex character g"),
        ("lk_b:0x@:0x1000", "ASCII '@' boundary bug"),
        ("lk_b:0x`:0x1000", "ASCII '`' boundary bug"),
        ("lk_b:0x10000000000000000:0x10", "17 hex digits (>64-bit overflow)"),
        ("lk_b:0x0:0x1000:extra", "trailing colon/junk"),
        ("lk_b::0x1000", "empty offset"),
        ("lk_b:0x0:", "empty length"),
        ("lk_b", "missing colons"),
    ]
    for s, why in negatives:
        ok, _, _ = emu_run_fetch_args(s, parser)
        assert not ok, f"NEGATIVE CONTROL FAILED (accepted invalid input): {s!r} ({why})"
    print(f"  [PASS] Unicorn negative controls ({len(negatives)}/{len(negatives)} rejected fail-closed)")


def test_patch_relocation() -> None:
    cave = 0x1B40
    patches = build_fetch_strict_0x_patches(cave)
    assert set(patches.keys()) == {
        "fetch_strict_hex_parser",
        "fetch_caller_off_bl",
        "fetch_caller_len_bl",
    }
    for name in ("fetch_caller_off_bl", "fetch_caller_len_bl"):
        src_bin, insn_bytes = patches[name]
        insn = struct.unpack("<I", insn_bytes)[0]
        assert (insn >> 26) == 0x25, f"{name} is not a BL instruction"
        imm26 = insn & 0x03FFFFFF
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        assert src_bin + imm26 * 4 == cave, f"{name} target mismatch"
    print("  [PASS] build_fetch_strict_0x_patches BL relocation math")


def test_host_helpers_and_script_audit() -> None:
    assert format_fetch_cmd("lk_b", 0, 0x8000, max_fetch_size=0x8000) == "fetch:lk_b:0x0:0x8000"
    assert parse_strict_fetch_cmd("fetch:expdb:0x7e00000:0x200000") == ("expdb", 0x7E00000, 0x200000)

    for bad in ("fetch:lk_b:1000:1000", "fetch:lk_b:0x0:1000", "fetch:lk_b:0x:0x10", "fetch:lk_b:0x0:0x0"):
        try:
            parse_strict_fetch_cmd(bad)
            raise AssertionError(f"parse_strict_fetch_cmd accepted {bad!r}")
        except ValueError:
            pass

    try:
        format_fetch_cmd("lk_b", 0, 0x10000, max_fetch_size=0x8000)
        raise AssertionError("format_fetch_cmd did not reject length > max_fetch_size")
    except ValueError as exc:
        assert "max-fetch-size" in str(exc)

    # Audit public scripts/ for any unprefixed fetch:%s:%x:%x pattern
    bad_fetch_re = re.compile(r"fetch:[^\"'\n]*:(?!0x)(?:%[xXd]|{[^{}]*:[xXd]})")
    for py in sorted((ROOT / "scripts").glob("*.py")):
        txt = py.read_text(encoding="utf-8", errors="replace")
        m = bad_fetch_re.search(txt)
        assert m is None, f"unprefixed fetch format found in {py.name}: {m.group(0)!r}"
    print("  [PASS] host format/parse helpers & scripts/ bare-hex fetch audit")


def main() -> int:
    print("verify/test_fetch_strict_0x.py")
    test_unicorn_strict_parser()
    test_patch_relocation()
    test_host_helpers_and_script_audit()
    print("RESULT: PASS (strict 0x fetch parser + negative controls + host audit)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
