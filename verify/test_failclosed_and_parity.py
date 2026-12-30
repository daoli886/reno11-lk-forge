#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/test_failclosed_and_parity.py -- Offline unit tests for modular fbui_pro,
fail-closed symbol validation, and v23/v24-vs-profile TOML parity.

Zero device dependency; runs completely offline and verifies:
  T1  Bit-for-bit 0-byte SLTX & raw regression across all 4 fbui_pro variants
      (both Z8_OS5_SYMBOLS default and profile-loaded symbols).
  T2  FbuiProSymbols fail-closed negative controls (missing keys, bad types,
      inverted staging bounds, incomplete TOML profile) + non-Z8 symbol injection.
  T3  core/m3_payloads.py fail-closed negative controls (no silent Z8 fallback in
      load_syms_from_profile; slotwrite/slotrun/uefi_launch reject missing symbols).
  T4  v23_patches + v24_patches vs profiles/z8-v24-public.toml 24/24 patch parity
      + true-red negative control on 1-byte TOML drift.
"""
from __future__ import annotations

import dataclasses
import hashlib
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.fbui_pro import (
    FbuiProSymbols,
    SymbolConfigError,
    Z8_OS5_SYMBOLS,
    build_fbui_pro_module,
)
from core.m3_payloads import (
    DEFAULT_DISP,
    MissingSymbolError,
    REQUIRED_SLOTRUN_SYMS,
    REQUIRED_SLOTWRITE_SYMS,
    REQUIRED_UEFI_LAUNCH_SYMS,
    build_slotrun_payload,
    build_slotwrite_payload,
    build_uefi_launch_payload,
    load_syms_from_profile,
)
from core.slotfmt import pack_slot_module
from core.v24_patches import assert_profile_patch_parity, verify_profile_patch_parity

PROFILE_V24 = ROOT / "profiles" / "z8-v24-public.toml"

# Pinned deterministic fbui_pro hashes (updated for runtime CAP_WRITE_GUARD Boot Config filtering).
PINNED_VARIANTS = {
    "default": (
        {},
        35784,
        "1562785efd8d74e3748dfb4df3483f529c396cf4e2de9bb887e6f3dbb18720da",
        35816,
        "9bc7632470e25e8adaadaac38e76181aa4040b1bb3bce9ef5231043abde21064",
    ),
    "interactive_0": (
        {"interactive_ms": 0},
        35784,
        "6ba544fcd7ab07a7445915c555d9165ea26663f7a40981e1608387ef7ca60918",
        35816,
        "71bf6e6cd06016adef5b7da17a0b9ff7b9fde4af3a4e5c25b170626d61f82bc4",
    ),
    "lkb_default": (
        {"work_slot": "lk_b"},
        35784,
        "5f087a6f6939125cf0de9ec5218fc2e9ba833a33e9eabf800e50cbb32c27bfdc",
        35816,
        "860b75e5c70cdf9c505cd88a128ffc5c1db401bc7d41e756150c097b2375053b",
    ),
    "demo_dialog": (
        {"interactive_ms": 0, "force_demo_dialog": True},
        35808,
        "e62d35ca151c61ce881ef898764fa40725cb621dc6b77fba7d962fabf1758caf",
        35840,
        "e18606f37ba7a8487463eaecbc9ab8450e42058687acca76de08ea59f09712d6",
    ),
}


def test_t1_zero_byte_sltx_regression() -> None:
    prof_syms = load_syms_from_profile(PROFILE_V24)
    from_prof = FbuiProSymbols.from_profile(PROFILE_V24)
    assert from_prof == Z8_OS5_SYMBOLS, "z8-v24-public.toml symbols differ from Z8_OS5_SYMBOLS"

    for name, (kw, rlen, rsha, plen, psha) in PINNED_VARIANTS.items():
        raw = build_fbui_pro_module(**kw)
        pkg = pack_slot_module(raw)
        assert len(raw) == rlen, f"{name}: raw len {len(raw)} != {rlen}"
        assert hashlib.sha256(raw).hexdigest() == rsha, f"{name}: raw sha256 mismatch"
        assert len(pkg) == plen, f"{name}: sltx len {len(pkg)} != {plen}"
        assert hashlib.sha256(pkg).hexdigest() == psha, f"{name}: sltx sha256 mismatch"

        # Building explicitly from profile-loaded dict must yield the exact same bytes.
        raw_p = build_fbui_pro_module(**kw, symbols=prof_syms)
        assert raw_p == raw, f"{name}: profile-driven symbols diverged from default bytes"
    print("[PASS] T1 zero-byte SLTX regression (4/4 variants + profile-driven exact match)")


def test_t2_fbui_symbols_fail_closed() -> None:
    # Missing symbols in custom dict -> SymbolConfigError naming all missing fields.
    try:
        build_fbui_pro_module(symbols={"mblock_alloc": 0x1000})
    except SymbolConfigError as exc:
        msg = str(exc)
        for required in ("vmm_alloc_physical", "avb_ops", "boot_jump", "efi_mailbox_va"):
            assert required in msg, f"missing field {required!r} not reported: {msg}"
    else:
        raise AssertionError("expected SymbolConfigError for incomplete custom symbols")

    # Non-integer / bool value rejected.
    bad_map = dataclasses.asdict(Z8_OS5_SYMBOLS)
    bad_map["boot_jump"] = True  # type: ignore[assignment]
    try:
        FbuiProSymbols.from_mapping(bad_map)
    except SymbolConfigError:
        pass
    else:
        raise AssertionError("expected SymbolConfigError for bool symbol value")

    # Inverted fb_boot staging range rejected.
    try:
        dataclasses.replace(Z8_OS5_SYMBOLS, fb_boot_stage_min=0x8000000, fb_boot_stage_max=0x6000000)
    except SymbolConfigError:
        pass
    else:
        raise AssertionError("expected SymbolConfigError for inverted stage bounds")

    # Incomplete TOML profile fails closed.
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "incomplete.toml"
        p.write_text(
            '[image]\nalias_base = 0xFFFF000080000000\n'
            '[[sym]]\nname = "mblock_alloc"\naddr = 0x14710\nkind = "func"\n',
            encoding="utf-8",
        )
        try:
            FbuiProSymbols.from_profile(p)
        except SymbolConfigError as exc:
            assert "avb_ops" in str(exc) and "boot_jump" in str(exc)
        else:
            raise AssertionError("expected SymbolConfigError for incomplete TOML profile")

    # Distinct non-Z8 symbol addresses actually change the assembled code (no hidden hardcoding).
    alt = dataclasses.replace(
        Z8_OS5_SYMBOLS,
        mblock_alloc=0xFFFF000090011110,
        avb_ops=0xFFFF000090022220,
        boot_jump=0xFFFF000090033330,
        efi_mailbox_va=0xFFFF00009F000000,
    )
    raw_default = build_fbui_pro_module()
    raw_alt = build_fbui_pro_module(symbols=alt)
    assert raw_alt != raw_default, "custom FbuiProSymbols did not affect emitted machine code"
    print("[PASS] T2 FbuiProSymbols fail-closed negative controls + custom target injection")


def test_t3_m3_payloads_fail_closed() -> None:
    # 1. load_syms_from_profile MUST NOT silently inject Z8 DEFAULT_DISP entries.
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "minimal.toml"
        p.write_text(
            '[image]\nalias_base = 0xFFFF000080000000\n'
            '[[sym]]\nname = "info"\naddr = 0x04F60\nkind = "func"\n',
            encoding="utf-8",
        )
        loaded = load_syms_from_profile(p)
        assert loaded == {"info": 0xFFFF000080004F60}, f"unexpected fallback symbols: {loaded}"
        for z8_name in DEFAULT_DISP:
            assert z8_name not in loaded, f"silent Z8 fallback leaked {z8_name}"

        try:
            load_syms_from_profile(p, required=REQUIRED_SLOTRUN_SYMS)
        except MissingSymbolError as exc:
            assert "wdt_base" in exc.missing and "gd_ptr" in exc.missing
        else:
            raise AssertionError("expected MissingSymbolError when required symbols are absent")

    # 2. Positive control: full z8-v24-public.toml satisfies all 3 payload builders.
    full_syms = load_syms_from_profile(PROFILE_V24)
    pl_w = build_slotwrite_payload(full_syms, 0x7F0000, b"\xAA" * 32)
    pl_r = build_slotrun_payload(full_syms)
    pl_u = build_uefi_launch_payload(full_syms, jump=False)
    assert pl_w.startswith(b"STG1RUN\x00")
    assert pl_r.startswith(b"STG1RUN\x00")
    assert pl_u.startswith(b"STG1RUN\x00")

    # 3. True-red negative controls: omitting any required symbol fails closed with MissingSymbolError.
    for fn, req, extra in (
        (build_slotwrite_payload, REQUIRED_SLOTWRITE_SYMS, (0x7F0000, b"\xAA" * 32)),
        (build_slotrun_payload, REQUIRED_SLOTRUN_SYMS, ()),
        (build_uefi_launch_payload, REQUIRED_UEFI_LAUNCH_SYMS, ()),
    ):
        probe_key = req[-1]  # includes wdt_base for slotrun & smc_boot_fid for uefi_launch
        trimmed = {k: v for k, v in full_syms.items() if k != probe_key}
        try:
            fn(trimmed, *extra)
        except MissingSymbolError as exc:
            assert probe_key in exc.missing, f"{fn.__name__}: missing {probe_key!r} not in {exc.missing}"
        else:
            raise AssertionError(f"{fn.__name__} silently succeeded without {probe_key!r}")

    print("[PASS] T3 core/m3_payloads.py fail-closed validation (no silent Z8 fallback)")


def test_t4_v23_v24_profile_parity() -> None:
    count = assert_profile_patch_parity(PROFILE_V24)
    assert count == 30, f"expected 30 verified Python-generated patches, got {count}"

    # True-red negative control: corrupt 1 byte in a temporary profile copy.
    orig_text = PROFILE_V24.read_text(encoding="utf-8")
    needle = 'name         = "flash_door_open"\ncontainer    = "lk"\nbody_off     = 0x0836C\nfile         = 0x0856C\nexpect_bytes = "8cfcff97"\nwrite_bytes  = "00008052"'
    assert needle in orig_text, "expected flash_door_open patch block in z8-v24-public.toml"
    mutated_text = orig_text.replace(needle, needle.replace('"00008052"', '"01008052"'), 1)
    with tempfile.TemporaryDirectory() as td:
        bad_prof = Path(td) / "drifted.toml"
        bad_prof.write_text(mutated_text, encoding="utf-8")
        mismatches = verify_profile_patch_parity(bad_prof)
        assert any("flash_door_open" in m for m in mismatches), f"drift missed: {mismatches}"
        try:
            assert_profile_patch_parity(bad_prof)
        except ValueError as exc:
            assert "flash_door_open" in str(exc)
        else:
            raise AssertionError("assert_profile_patch_parity failed to reject 1-byte drift")

    print(f"[PASS] T4 v23/v24 Python-vs-TOML parity ({count}/30 patches exact + negative control)")


def test_t5_slot_policy_and_write_guard_synthesis() -> None:
    import importlib.util
    import struct
    import tomllib
    from core.policy import CAP_WRITE_GUARD

    spec = importlib.util.spec_from_file_location("lk_forge_orchestrate", ROOT / "build" / "orchestrate.py")
    assert spec is not None and spec.loader is not None
    orch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(orch)
    synthesize_v24_patches = orch.synthesize_v24_patches

    import copy

    prof = tomllib.loads(PROFILE_V24.read_text(encoding="utf-8-sig"))

    def _synth(work: str, fb: str, wg: bool) -> dict[str, bytes]:
        pr = copy.deepcopy(prof)
        out_prof, _ = synthesize_v24_patches(pr, work, fb, wg)
        return {p["name"]: bytes.fromhex(p["write_bytes"]) for p in out_prof["patch"]}

    # 1. Default (work=lk_a, fallback=lk_b, write_guard=True)
    p_def = _synth("lk_a", "lk_b", True)
    assert b"lk_a\x00" in p_def["boot_slot_ui_0xC90"] and b"lk_b\x00" not in p_def["boot_slot_ui_0xC90"]
    assert b"lk_a\x00" in p_def["smart_fbgate_0x7D0"]
    assert b"lk_b\x00" in p_def["guard_body_0x22D8"] and b"lk_a\x00" in p_def["guard_body_0x22D8"]
    cap_on = struct.unpack_from("<H", p_def["l1_api_table_0x5B0"], 6)[0]
    assert (cap_on & CAP_WRITE_GUARD) == CAP_WRITE_GUARD

    # 2. --no-write-guard -> CAP_WRITE_GUARD=0 and Block 3A patches stripped
    p_off = _synth("lk_a", "lk_b", False)
    cap_off = struct.unpack_from("<H", p_off["l1_api_table_0x5B0"], 6)[0]
    assert (cap_off & CAP_WRITE_GUARD) == 0
    for wg_name in ("guard_policy_read_0x1880", "guard_body_0x22D8", "guard_flash_hook", "guard_erase_hook"):
        assert wg_name not in p_off, f"{wg_name} leaked when write_guard=False"

    # 3. Swapped [slot_policy] (work=lk_b, fallback=lk_a, write_guard=True)
    p_swp = _synth("lk_b", "lk_a", True)
    assert b"lk_b\x00" in p_swp["boot_slot_ui_0xC90"] and b"lk_a\x00" not in p_swp["boot_slot_ui_0xC90"]
    assert b"lk_b\x00" in p_swp["smart_fbgate_0x7D0"]
    assert b"lk_a\x00" in p_swp["guard_body_0x22D8"] and b"lk_b\x00" in p_swp["guard_body_0x22D8"]
    assert p_swp["guard_body_0x22D8"] != p_def["guard_body_0x22D8"]

    print("[PASS] T5 slot_policy swap + write_guard=on/off CAP_WRITE_GUARD synthesis")


def main() -> int:
    test_t1_zero_byte_sltx_regression()
    test_t2_fbui_symbols_fail_closed()
    test_t3_m3_payloads_fail_closed()
    test_t4_v23_v24_profile_parity()
    test_t5_slot_policy_and_write_guard_synthesis()
    print("ALL FAIL-CLOSED & PARITY TESTS PASSED (5/5)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
