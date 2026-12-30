#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/test_toolchain_pr2.py -- Offline unit tests for PR 2 toolchain improvements.

Covers:
  - core/slot_policy.py: merge_profile, load_merged_profile, --overlay swapping [slot_policy],
    actionable error when --work-slot collides with fallback without --overlay
  - core/m3_payloads.py: load_syms_from_profile with overlay overriding/adding [[sym]]
  - core/paths.py: resolve_fastboot (explicit ok, explicit missing, env var, missing everywhere)
    and env_with_fastboot PATH prepending
  - scripts/slot_ctl.py: --overlay CLI parsing, missing --overlay refusal, missing --fastboot refusal
  - scripts/forge_remote.py: missing --fastboot exits cleanly with code 2 (no uncaught traceback)
  - scripts/diag_expdb.py: missing --fastboot / --fetch-tool exits cleanly with code 2
  - build/claims.json: valid JSON containing two_zone_loader documentation (resident <=880 B + RAM slotrun)
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.m3_payloads import load_syms_from_profile
from core.paths import env_with_fastboot, resolve_fastboot
from core.slot_policy import (
    SlotPolicyError,
    load_merged_profile,
    load_slot_policy,
    merge_profile,
    resolve_work_slot,
)
from scripts import diag_expdb, forge_remote, slot_ctl


def test_overlay_slot_policy_and_syms() -> None:
    public_prof = ROOT / "profiles" / "z8-v24-public.toml"
    base_pol = load_slot_policy(public_prof)
    assert base_pol["work"] == "lk_a" and base_pol["fallback"] == "lk_b"

    # Without overlay, overriding --work-slot to lk_b must fail with actionable --overlay hint
    try:
        resolve_work_slot(public_prof, override="lk_b")
        raise AssertionError("expected SlotPolicyError when overriding onto fallback slot")
    except SlotPolicyError as exc:
        assert "--overlay" in str(exc), f"missing --overlay guidance in error: {exc}"

    with tempfile.TemporaryDirectory(prefix="pr2_ov_") as td:
        ov = Path(td) / "swap.overlay.toml"
        ov.write_text(
            '[slot_policy]\nwork = "lk_b"\nfallback = "lk_a"\n\n'
            '[[sym]]\nname = "info"\nkind = "func"\naddr = 0x12340\n\n'
            '[[sym]]\nname = "custom_extra_sym"\nkind = "raw"\naddr = 0x55AA\n',
            encoding="utf-8",
        )
        swapped = load_slot_policy(public_prof, overlay_path=ov)
        assert swapped["work"] == "lk_b" and swapped["fallback"] == "lk_a"
        assert resolve_work_slot(public_prof, override="lk_b", overlay_path=ov) == "lk_b"

        syms = load_syms_from_profile(public_prof, overlay_path=ov)
        assert syms["info"] == 0xFFFF000080012340, hex(syms["info"])
        assert syms["custom_extra_sym"] == 0x55AA

        # Missing overlay must fail-closed
        try:
            load_merged_profile(public_prof, Path(td) / "does-not-exist.toml")
            raise AssertionError("missing overlay should raise FileNotFoundError")
        except FileNotFoundError:
            pass

    # merge_profile list merge semantics
    merged = merge_profile(
        {"a": {"x": 1}, "sym": [{"name": "s1", "addr": 1}, {"name": "s2", "addr": 2}]},
        {"a": {"y": 2}, "sym": [{"name": "s1", "addr": 99}, {"name": "s3", "addr": 3}]},
    )
    assert merged["a"] == {"x": 1, "y": 2}
    assert {s["name"]: s["addr"] for s in merged["sym"]} == {"s1": 99, "s2": 2, "s3": 3}
    print("  [PASS] overlay merge_profile + slot_policy swap + overlaid [[sym]]")


def test_fastboot_resolution_and_cli_errors() -> None:
    with tempfile.TemporaryDirectory(prefix="pr2_fb_") as td:
        td_path = Path(td)
        fake_fb = td_path / "fastboot.exe"
        fake_fb.write_bytes(b"MZ")

        # Explicit existing path succeeds
        fb, err = resolve_fastboot(fake_fb)
        assert fb == fake_fb and err == ""

        # Explicit non-existent path fails immediately (no silent fallback)
        missing = td_path / "missing_fastboot.exe"
        fb_m, err_m = resolve_fastboot(missing)
        assert fb_m is None and "--fastboot" in err_m

        # env_with_fastboot prepends parent dir to PATH
        env = env_with_fastboot(fake_fb)
        assert env["PATH"].split(os.pathsep)[0] == str(td_path)
        assert env["LK_FORGE_FASTBOOT"] == str(fake_fb)

        # slot_ctl: explicit missing --fastboot returns exit 2 with ERROR
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = slot_ctl.main([
                "--serial", "MOCK_SN",
                "--fastboot", str(missing),
                "run",
            ])
        assert rc == 2 and "ERROR:" in out_buf.getvalue() and "--fastboot" in out_buf.getvalue()

        # slot_ctl: --overlay swaps work=lk_b fallback=lk_a before failing on missing fastboot
        ov = td_path / "swap.toml"
        ov.write_text('[slot_policy]\nwork = "lk_b"\nfallback = "lk_a"\n', encoding="utf-8")
        out_buf2 = io.StringIO()
        with redirect_stdout(out_buf2):
            rc2 = slot_ctl.main([
                "--serial", "MOCK_SN",
                "--overlay", str(ov),
                "--fastboot", str(missing),
                "run",
            ])
        txt2 = out_buf2.getvalue()
        assert rc2 == 2 and "work=lk_b fallback=lk_a" in txt2 and "overlay=swap.toml" in txt2, txt2

        # forge_remote: explicit missing --fastboot returns exit 2 cleanly (no traceback)
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_fr = forge_remote.main(["status", "--fastboot", str(missing)])
        assert rc_fr == 2 and "ERROR:" in err_buf.getvalue()

        # diag_expdb: explicit missing --fastboot returns exit 2 cleanly
        err_buf2 = io.StringIO()
        with redirect_stderr(err_buf2):
            rc_de = diag_expdb.main(["--fastboot", str(missing), "--fetch-tool", str(fake_fb)])
        assert rc_de == 2 and "ERROR:" in err_buf2.getvalue()

    print("  [PASS] unified --fastboot resolution & fail-closed CLI errors (slot_ctl/forge_remote/diag_expdb)")


def test_claims_two_zone_loader_metadata() -> None:
    claims = json.loads((ROOT / "build" / "claims.json").read_text(encoding="utf-8"))
    tz = claims.get("two_zone_loader")
    assert isinstance(tz, dict), "build/claims.json missing two_zone_loader"
    res = tz["resident_loader"]
    assert res["region"] == "s6_main" and res["capacity_bytes"] == 880
    assert res["measured_bytes_lk_a"] <= res["capacity_bytes"]
    stg = tz["host_staged_slotrun"]
    assert stg["mirror_cave"] is None and stg["measured_bytes_lk_a"] > 616
    assert any(r["name"] == "fku1_verify_ring" for r in tz["runtime_readback_exclusions"])
    print("  [PASS] build/claims.json two_zone_loader placement & FKU1 exclusion metadata")


def main() -> int:
    print("scripts/test_toolchain_pr2.py")
    test_overlay_slot_policy_and_syms()
    test_fastboot_resolution_and_cli_errors()
    test_claims_two_zone_loader_metadata()
    print("RESULT: PASS (PR 2 toolchain unit tests)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
