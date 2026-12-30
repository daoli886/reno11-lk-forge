#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/test_port_wizard.py -- Self-contained offline tests for PR 3:
  1. Three-tier profile loader (extends inheritance, named-array merge, cycle/missing detection,
     sha256 auto-matching, per-device out/<vendor>/<device>/<fw>/ archive path, Z8 parity)
  2. port_wizard.py CLI (doctor, list, init, scan read-only discipline, build-verify fail-closed)
  3. Sanitized general tools (scan_holes.py, check_placement.py positive & negative controls,
     probering_read.py FBU8/ADBM + CRC negative control, fkun_read.py FKU1 + CRC negative control)

Zero external disk dependency, zero device required.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.lkprofile import (
    CORE_REQUIRED_SYMS,
    FBUI_PRO_EXTRA_SYMS,
    MTK_PART_HDR_FMT,
    MTK_PART_HDR_SIZE,
    MTK_PART_MAGIC,
    MtkLkImage,
    REQUIRED_BUILD_SYMS,
    validate_profile,
)
from core.profile_loader import (
    ProfileCycleError,
    ProfileNotFoundError,
    default_artifact_dir,
    discover_profiles,
    find_profile_by_sha256,
    load_profile,
    load_profile_with_meta,
    resolve_profile_spec,
)
from scripts.check_placement import IMG_TYPE_CERT2, check_profile_placement, check_superset
from scripts.fkun_read import parse_dump as parse_fku1_dump
from scripts.probering_read import crc32_os3, parse_ring
from scripts.scan_holes import scan_zero_holes


def _pack_mtk_part(
    name: str,
    body: bytes,
    *,
    img_type: int = 0,
    img_list_end: int = 0,
    align_sz: int = 16,
) -> bytes:
    name_b = name.encode("ascii")[:32].ljust(32, b"\x00")
    hdr_core = struct.pack(
        MTK_PART_HDR_FMT,
        MTK_PART_MAGIC,
        len(body),
        name_b,
        0xFFFFFFFF,
        0xFFFFFFFF,
        MTK_PART_MAGIC,
        MTK_PART_HDR_SIZE,
        1,
        img_type,
        img_list_end,
        align_sz,
        0,
        0,
    )
    hdr = hdr_core.ljust(MTK_PART_HDR_SIZE, b"\x00")
    padded_len = ((len(body) + align_sz - 1) // align_sz) * align_sz
    return hdr + body + b"\x00" * (padded_len - len(body))


def _encode_adr(rd: int, pc: int, target: int) -> int:
    imm = target - pc
    assert -(1 << 20) <= imm < (1 << 20)
    imm_u = imm & ((1 << 21) - 1)
    immlo = imm_u & 0x3
    immhi = (imm_u >> 2) & 0x7FFFF
    return (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F)


def _encode_adrp(rd: int, pc: int, target: int) -> int:
    delta_pages = (target >> 12) - (pc >> 12)
    imm_u = delta_pages & ((1 << 21) - 1)
    immlo = imm_u & 0x3
    immhi = (imm_u >> 2) & 0x7FFFF
    return (1 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F)


def _encode_add_imm(rd: int, rn: int, imm12: int) -> int:
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _build_synthetic_mtk_lk() -> tuple[bytes, dict[str, int]]:
    """Build a valid synthetic MTK ARM64 LK image with known code shapes, strings, and caves."""
    # 0x4000 (16 KiB) payload filled with NOPs (0xD503201F) so caves are explicitly placed
    nop = struct.pack("<I", 0xD503201F)
    buf = bytearray(nop * (0x4000 // 4))

    def put_u32(off: int, val: int) -> None:
        struct.pack_into("<I", buf, off, val)

    def put_bytes(off: int, b: bytes) -> None:
        buf[off : off + len(b)] = b

    # Strings in page 0x3000
    str_okay = 0x3010
    str_info = 0x3020
    str_rb = 0x3040
    put_bytes(str_okay, b"OKAY\x00")
    put_bytes(str_info, b"INFO%s\x00")
    put_bytes(str_rb, b"reboot-bootloader\x00")

    # 1. Function `okay` at 0x0200: stp x29,x30,[sp,#-0x10]!; adrp x0, page; add x0, x0, off; ret
    fn_okay = 0x0200
    put_u32(fn_okay + 0, 0xA9BF7BFD)
    put_u32(fn_okay + 4, _encode_adrp(0, fn_okay + 4, str_okay))
    put_u32(fn_okay + 8, _encode_add_imm(0, 0, str_okay & 0xFFF))
    put_u32(fn_okay + 12, 0xD65F03C0)

    # 2. Function `info` at 0x0240 referencing "INFO%s"
    fn_info = 0x0240
    put_u32(fn_info + 0, 0xA9BF7BFD)
    put_u32(fn_info + 4, _encode_adrp(0, fn_info + 4, str_info))
    put_u32(fn_info + 8, _encode_add_imm(0, 0, str_info & 0xFFF))
    put_u32(fn_info + 12, 0xD65F03C0)

    # 3. `bio_read` at 0x0280: ldr x8, [x0, #0x68]; br x8
    fn_bio_read = 0x0280
    put_u32(fn_bio_read + 0, 0xF9403408)  # ldr x8, [x0, #0x68]
    put_u32(fn_bio_read + 4, 0xD61F0100)  # br x8

    # 4. `bio_write` at 0x02C0: ldr x9, [x0, #0x78]; br x9
    fn_bio_write = 0x02C0
    put_u32(fn_bio_write + 0, 0xF9403C09)  # ldr x9, [x0, #0x78]
    put_u32(fn_bio_write + 4, 0xD61F0120)  # br x9

    # 5. Hook anchor xref at 0x0300 -> "reboot-bootloader"
    hook_rb_site = 0x0300
    put_u32(hook_rb_site + 0, _encode_adrp(1, hook_rb_site, str_rb))
    put_u32(hook_rb_site + 4, _encode_add_imm(1, 1, str_rb & 0xFFF))

    # 6. Clean unreferenced all-zero cave: 0x1000..0x1400 (1024 B)
    clean_cave_lo, clean_cave_hi = 0x1000, 0x1400
    buf[clean_cave_lo:clean_cave_hi] = b"\x00" * (clean_cave_hi - clean_cave_lo)

    # 7. Referenced all-zero run: 0x1800..0x1A00 (512 B) with an `adr x2, 0x1820` at 0x0340
    ref_cave_lo, ref_cave_hi = 0x1800, 0x1A00
    buf[ref_cave_lo:ref_cave_hi] = b"\x00" * (ref_cave_hi - ref_cave_lo)
    put_u32(0x0340, _encode_adr(2, 0x0340, ref_cave_lo + 0x20))

    lk_part = _pack_mtk_part("lk", bytes(buf), img_type=0, img_list_end=0)
    cert2_part = _pack_mtk_part("cert2", b"\xAA" * 64, img_type=IMG_TYPE_CERT2, img_list_end=1)
    img_bytes = lk_part + cert2_part

    meta = {
        "fn_okay": fn_okay,
        "fn_info": fn_info,
        "fn_bio_read": fn_bio_read,
        "fn_bio_write": fn_bio_write,
        "hook_rb_site": hook_rb_site,
        "clean_cave_lo": clean_cave_lo,
        "clean_cave_hi": clean_cave_hi,
        "ref_cave_lo": ref_cave_lo,
        "ref_cave_hi": ref_cave_hi,
    }
    return img_bytes, meta


def _run_py(args: list[str], *, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def test_1_three_tier_profile_loader() -> None:
    flat_p = ROOT / "profiles" / "z8-v24-public.toml"
    tiered_p = ROOT / "profiles" / "devices" / "vivo" / "iqoo-z8" / "fw" / "os5-v24.toml"

    flat = load_profile(flat_p)
    tiered, chain = load_profile_with_meta(tiered_p)

    assert [p.name for p in chain] == ["mt6896.toml", "device.toml", "os5-v24.toml"], chain
    assert "extends" not in tiered

    # Exact parity on symbols, patches, image, slot_policy, features, arena, cave, fastboot, module
    flat_syms = {s["name"]: s for s in flat["sym"]}
    tier_syms = {s["name"]: s for s in tiered["sym"]}
    assert flat_syms == tier_syms, "Three-tier sym table diverges from flat z8-v24-public.toml"
    assert flat["patch"] == tiered["patch"], "Three-tier patch list diverges from flat z8-v24-public.toml"
    for sec in ("image", "slot_policy", "features", "arena", "cave", "fastboot", "module"):
        assert flat[sec] == tiered[sec], f"Section [{sec}] diverges between flat and tiered"

    # Per-device archive path isolation
    out_tiered = default_artifact_dir(tiered_p, tiered)
    assert out_tiered.as_posix().endswith("out/vivo/iqoo-z8/os5-v24"), out_tiered
    out_flat = default_artifact_dir(flat_p, flat)
    assert out_flat.as_posix().endswith("out/z8-v24-public"), out_flat

    # Discovery & SHA-256 matching
    entries = discover_profiles()
    tiered_ids = [e.full_id for e in entries if e.layout == "tiered"]
    assert "vivo/iqoo-z8/os5-v24" in tiered_ids, tiered_ids
    z8_sha = flat["image"]["sha256"]
    hits_pref = find_profile_by_sha256(z8_sha, prefer_tiered=True)
    assert len(hits_pref) == 1 and hits_pref[0].full_id == "vivo/iqoo-z8/os5-v24", hits_pref
    assert find_profile_by_sha256("0" * 64) == []

    # Cycle detection & missing extends negative controls + named-array override
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / "a.toml").write_text('extends = "b.toml"\n[x]\nk = 1\n', encoding="utf-8")
        (t / "b.toml").write_text('extends = "a.toml"\n[x]\nk = 2\n', encoding="utf-8")
        try:
            load_profile(t / "a.toml")
            raise AssertionError("Cyclic extends must raise ProfileCycleError")
        except ProfileCycleError:
            pass

        (t / "bad.toml").write_text('extends = "does-not-exist.toml"\n', encoding="utf-8")
        try:
            load_profile(t / "bad.toml")
            raise AssertionError("Missing extends must raise ProfileNotFoundError")
        except ProfileNotFoundError:
            pass

        (t / "base.toml").write_text(
            '[device]\nvendor = "v"\nmodel = "M0"\n[[sym]]\nname = "a"\naddr = 0x10\n[[sym]]\nname = "b"\naddr = 0x20\n',
            encoding="utf-8",
        )
        (t / "child.toml").write_text(
            'extends = "base.toml"\n[device]\nmodel = "M1"\n[[sym]]\nname = "b"\naddr = 0x200\n[[sym]]\nname = "c"\naddr = 0x300\n',
            encoding="utf-8",
        )
        m = load_profile(t / "child.toml")
        assert m["device"] == {"vendor": "v", "model": "M1"}, m["device"]
        assert {s["name"]: s["addr"] for s in m["sym"]} == {"a": 0x10, "b": 0x200, "c": 0x300}

    print("[PASS] 1. Three-tier profile loader (parity, extends merge, cycle/missing neg, sha256, out/ isolation)")


def test_2_port_wizard_cli_and_failclosed() -> None:
    wiz = str(ROOT / "scripts" / "port_wizard.py")

    # 2a. doctor
    p_doc = _run_py([wiz, "doctor", "--json"])
    assert p_doc.returncode == 0, p_doc.stdout + p_doc.stderr
    doc_j = json.loads(p_doc.stdout)
    assert doc_j["ok"] is True and doc_j["required_failures"] == 0, doc_j

    # 2b. list
    p_lst = _run_py([wiz, "list", "--json"])
    assert p_lst.returncode == 0, p_lst.stdout + p_lst.stderr
    lst_j = json.loads(p_lst.stdout)
    ids = {item["id"] for item in lst_j["profiles"]}
    assert "vivo/iqoo-z8/os5-v24" in ids and "z8-v24-public" in ids, ids

    # 2c. init + scan + fail-closed build-verify on synthetic MTK LK image
    synth_bytes, meta = _build_synthetic_mtk_lk()
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        stock_p = t / "synth-stock.img"
        stock_p.write_bytes(synth_bytes)

        pdir = t / "profiles"
        (pdir / "soc").mkdir(parents=True)
        shutil.copy2(ROOT / "profiles" / "soc" / "mt6896.toml", pdir / "soc" / "mt6896.toml")

        # Negative control: non-MTK garbage file refused by init
        bad_img = t / "not-mtk.img"
        bad_img.write_bytes(b"NOT_AN_MTK_IMAGE" * 64)
        p_bad = _run_py([
            wiz, "init", "--stock", str(bad_img),
            "--vendor", "acme", "--device", "x1", "--fw", "v1",
            "--profiles-dir", str(pdir),
        ])
        assert p_bad.returncode == 2, f"Expected exit 2 for non-MTK image, got {p_bad.returncode}"

        # Negative control: invalid slot_policy (work == fallback or preloader) refused by init
        p_bad_slot = _run_py([
            wiz, "init", "--stock", str(stock_p),
            "--vendor", "acme", "--device", "x1", "--fw", "v1",
            "--work-slot", "preloader", "--fallback-slot", "lk_b",
            "--profiles-dir", str(pdir),
        ])
        assert p_bad_slot.returncode == 2, p_bad_slot.stdout

        # Positive control: init scaffolds clean 3-tier device.toml + fw/v1.0.toml
        p_ini = _run_py([
            wiz, "init", "--stock", str(stock_p),
            "--vendor", "acme", "--device", "phone-x", "--fw", "v1.0",
            "--work-slot", "lk_b", "--fallback-slot", "lk_a",
            "--soc", "mt6896", "--model", "Acme Phone X",
            "--profiles-dir", str(pdir),
        ])
        assert p_ini.returncode == 0, p_ini.stdout + p_ini.stderr

        dev_toml = pdir / "devices" / "acme" / "phone-x" / "device.toml"
        fw_toml = pdir / "devices" / "acme" / "phone-x" / "fw" / "v1.0.toml"
        assert dev_toml.is_file() and fw_toml.is_file()

        fw_raw_before = fw_toml.read_text(encoding="utf-8")
        # Zero Z8 remnants check
        for forbidden in ("iqoo-z8", "d44c469afa341978", "0x5038", "0x6A48C"):
            assert forbidden.lower() not in fw_raw_before.lower(), f"Z8 remnant {forbidden!r} leaked into scaffold"

        merged, chain = load_profile_with_meta(fw_toml)
        assert [c.name for c in chain] == ["mt6896.toml", "device.toml", "v1.0.toml"], chain
        assert merged["slot_policy"] == {"work": "lk_b", "fallback": "lk_a"}

        # Every non-SoC symbol must be UNKNOWN (no `addr`)
        fw_only_doc = load_profile(fw_toml)
        # Check non-imm symbols (all from scaffold) have no addr
        for s in fw_only_doc["sym"]:
            if s.get("kind") != "imm":
                assert "addr" not in s, f"Scaffolded symbol {s['name']} unexpectedly has addr"

        # Clean 1024 B cave is present with exec_verified=false; referenced 512 B run is excluded
        caves = merged.get("cave") or []
        assert any(
            c["bin"] == meta["clean_cave_lo"]
            and c["end"] == meta["clean_cave_hi"]
            and c["exec_verified"] is False
            and c["status"] == "INFERRED"
            for c in caves
        ), caves
        assert not any(c["bin"] == meta["ref_cave_lo"] for c in caves), caves

        # 2d. scan (strictly read-only)
        p_scn = _run_py([wiz, "scan", "--stock", str(stock_p), "--profile", str(fw_toml), "--json"])
        assert p_scn.returncode == 0, p_scn.stdout + p_scn.stderr
        scn_j = json.loads(p_scn.stdout)
        assert scn_j["read_only"] is True
        sym_by_name = {s["name"]: s for s in scn_j["symbols"]}
        assert sym_by_name["okay"]["status"] == "UNIQUE" and sym_by_name["okay"]["candidates"] == [f"0x{meta['fn_okay']:X}"]
        assert sym_by_name["info"]["status"] == "UNIQUE" and sym_by_name["info"]["candidates"] == [f"0x{meta['fn_info']:X}"]
        assert sym_by_name["bio_read"]["status"] == "UNIQUE" and sym_by_name["bio_read"]["candidates"] == [f"0x{meta['fn_bio_read']:X}"]
        assert sym_by_name["bio_write"]["status"] == "UNIQUE" and sym_by_name["bio_write"]["candidates"] == [f"0x{meta['fn_bio_write']:X}"]
        hook_by_name = {h["name"]: h for h in scn_j["hooks"]}
        assert hook_by_name["reboot_bootloader_cmd"]["status"] == "UNIQUE"
        assert fw_toml.read_text(encoding="utf-8") == fw_raw_before, "scan modified profile file!"

        # 2e. build-verify fail-closed on UNKNOWN symbols
        p_bv_fail = _run_py([wiz, "build-verify", "--profile", str(fw_toml), "--stock", str(stock_p)])
        assert p_bv_fail.returncode == 1, f"Expected fail-closed exit 1, got {p_bv_fail.returncode}\n{p_bv_fail.stdout}"
        assert "REFUSE:" in p_bv_fail.stdout and "required symbol(s) UNKNOWN" in p_bv_fail.stdout

        # 2f. Fail-closed on unverified cave targeted by a patch
        prof_unver = copy.deepcopy(merged)
        prof_unver["sym"] = [{"name": nm, "addr": 0x1000 + i * 8, "kind": "func"} for i, nm in enumerate(REQUIRED_BUILD_SYMS)]
        prof_unver["patch"] = [{
            "name": "p_into_unver_cave",
            "container": "lk",
            "body_off": meta["clean_cave_lo"],
            "expect_bytes": "00000000",
            "write_bytes": "1f2003d5",
        }]
        vrep = validate_profile(prof_unver, require_patches=True)
        assert not vrep.ok and any("exec_verified=false" in e for e in vrep.errors), vrep.errors

    print("[PASS] 2. port_wizard.py CLI (doctor, list, init zero-remnant, scan read-only, build-verify fail-closed)")


def test_3_sanitized_general_tools() -> None:
    synth_bytes, meta = _build_synthetic_mtk_lk()
    img = MtkLkImage(synth_bytes, name="<synth>")

    # 3a. scan_holes.py
    holes = scan_zero_holes(img, min_len=256, check_pc_refs=True)
    by_bin = {h["bin"]: h for h in holes}
    assert meta["clean_cave_lo"] in by_bin and by_bin[meta["clean_cave_lo"]]["status"] == "INFERRED"
    assert by_bin[meta["clean_cave_lo"]]["exec_verified"] is False
    assert by_bin[meta["clean_cave_lo"]]["usable_bytes"] == 1024
    assert meta["ref_cave_lo"] in by_bin and by_bin[meta["ref_cave_lo"]]["status"] == "REFERENCED"
    assert by_bin[meta["ref_cave_lo"]]["usable_bytes"] == 0

    # Deduct occupied bytes inside clean cave
    holes_occ = scan_zero_holes(
        img, min_len=256, occupied=[(meta["clean_cave_lo"], meta["clean_cave_lo"] + 900, "test_occ")], check_pc_refs=True
    )
    h_clean_occ = next(h for h in holes_occ if h["bin"] == meta["clean_cave_lo"])
    assert h_clean_occ["status"] == "OCCUPIED" and h_clean_occ["usable_bytes"] == 124

    # 3b. check_placement.py positive + negative controls (overlap, out-of-bounds, expect mismatch, superset)
    z8_prof = load_profile(ROOT / "profiles" / "devices" / "vivo" / "iqoo-z8" / "fw" / "os5-v24.toml")
    assert check_profile_placement(z8_prof).ok

    base_prof = {
        "slot_policy": {"work": "lk_a", "fallback": "lk_b"},
        "features": {"write_guard": True},
        "image": {
            "sha256": img.sha256,
            "alias_base": 0xFFFF000080000000,
            "payload": {"bin": MTK_PART_HDR_SIZE, "size": img.payload_size},
            "allow_bin": [0x200, 0x3F00],
        },
        "patch": [
            {"name": "p1", "container": "lk", "body_off": 0x1000, "expect_bytes": "00000000", "write_bytes": "1f2003d5"},
            {"name": "p2", "container": "lk", "body_off": 0x1004, "expect_bytes": "00000000", "write_bytes": "c0035fd6"},
        ],
    }
    assert check_profile_placement(base_prof, img=img).ok

    # Overlap negative control
    ov_prof = copy.deepcopy(base_prof)
    ov_prof["patch"][1]["body_off"] = 0x1002
    r_ov = check_profile_placement(ov_prof, img=img)
    assert not r_ov.ok and any("overlap" in e.lower() for e in r_ov.errors), r_ov.errors

    # Capacity boundary negative control
    oob_prof = copy.deepcopy(base_prof)
    oob_prof["patch"][1]["body_off"] = 0x3F80
    r_oob = check_profile_placement(oob_prof, img=img)
    assert not r_oob.ok and any("allow_bin" in e for e in r_oob.errors), r_oob.errors

    # Expect mismatch negative control
    mis_prof = copy.deepcopy(base_prof)
    mis_prof["patch"][0]["expect_bytes"] = "deadbeef"
    r_mis = check_profile_placement(mis_prof, img=img)
    assert not r_mis.ok and any("expect_bytes mismatch" in e for e in r_mis.errors), r_mis.errors

    # Superset positive + negative control
    patched = bytearray(synth_bytes)
    patched[img.payload_off + 0x1000 : img.payload_off + 0x1004] = bytes.fromhex("1f2003d5")
    patched[img.payload_off + 0x1004 : img.payload_off + 0x1008] = bytes.fromhex("c0035fd6")
    ok_sup, fails_sup, _ = check_superset(synth_bytes, bytes(patched), prof=base_prof)
    assert ok_sup, fails_sup

    # Corrupt an undeclared non-zero byte (fn_okay) -> must fail V1
    bad_sup = bytearray(patched)
    bad_sup[img.payload_off + meta["fn_okay"]] ^= 0xFF
    ok_bad, fails_bad, _ = check_superset(synth_bytes, bytes(bad_sup), prof=base_prof)
    assert (not ok_bad) and any("V1" in f for f in fails_bad), fails_bad

    # 3c. probering_read.py (FBU8 valid + CRC negative control)
    ring_buf = bytearray(4 * 32)
    head0 = struct.pack("<4sBBBBQII", b"FBU8", 2, 0x11, 0, 0, 0xFFFF000080700000, 0, 0)
    struct.pack_into("<24sII", ring_buf, 0, head0, crc32_os3(head0), 0)
    head1 = struct.pack("<4sBBBBQII", b"FBU8", 3, 0x22, 1, 0, 0xFFFF000080710000, 0, 0)
    struct.pack_into("<24sII", ring_buf, 32, head1, crc32_os3(head1) ^ 0x1, 0)  # bad CRC
    recs = parse_ring(bytes(ring_buf), 0, 4)
    assert len(recs) == 2
    assert recs[0]["crc_ok"] is True and recs[0]["seq"] == 1 and recs[0]["ptr"] == 0xFFFF000080700000
    assert recs[1]["crc_ok"] is False and recs[1]["seq"] == 2

    # 3d. fkun_read.py (FKU1 valid + CRC negative control)
    fk_buf = bytearray(4 * 32)
    # packed = seq | ((0x80 | stage) << 8) | (state << 16)
    fk0 = struct.pack("<4sIIIII", b"FKU1", 7 | ((0x80 | 3) << 8) | (1 << 16), 0x12345678, 0x56310000, 0, 0)
    struct.pack_into("<24sII", fk_buf, 0, fk0, crc32_os3(fk0), 0)
    fk1 = struct.pack("<4sIIIII", b"FKU1", 8 | (2 << 8) | (0 << 16), 0xAABBCCDD, 0x56310000, 0, 0)
    struct.pack_into("<24sII", fk_buf, 32, fk1, crc32_os3(fk1) ^ 0xFF, 0)  # bad CRC
    fk_recs = parse_fku1_dump(bytes(fk_buf), base_off=0x606000, slots=4)
    assert len(fk_recs) == 2
    assert fk_recs[0]["crc_ok"] is True and fk_recs[0]["kind"] == "L1" and fk_recs[0]["stage"] == 3 and fk_recs[0]["seq"] == 7
    assert fk_recs[1]["crc_ok"] is False and fk_recs[1]["kind"] == "L2" and fk_recs[1]["code"] == 2

    print("[PASS] 3. Sanitized tools (scan_holes, check_placement pos/neg, probering_read, fkun_read)")


def _build_synthetic_armv7_mtk_lk() -> bytes:
    """Build a valid synthetic 32-bit ARMv7 MTK LK image with 10 zero caves of varying sizes."""
    # ARMv7 NOP (0xE1A00000 = mov r0, r0) body with 8-entry ARMv7 exception vector table at 0x0
    arm_nop = struct.pack("<I", 0xE1A00000)
    buf = bytearray(arm_nop * (0x8000 // 4))
    # Classic ARMv7 exception vector table: b +0x38, 7x ldr pc, [pc, #0x18]
    struct.pack_into("<I", buf, 0x00, 0xEA00000E)
    for off in range(0x04, 0x20, 4):
        struct.pack_into("<I", buf, off, 0xE59FF018)
    # Typical ARMv7 function prologues (`push {r4-r7, lr}` / `bx lr`)
    struct.pack_into("<I", buf, 0x40, 0xE92D40F0)
    struct.pack_into("<I", buf, 0x44, 0xE12FFF1E)

    # 10 distinct all-zero caves with unsorted sizes to verify descending sort + top-8 cap
    cave_specs = [
        (0x0800, 320),
        (0x0C00, 1200),
        (0x1400, 400),
        (0x1800, 2048),
        (0x2400, 512),
        (0x2800, 1600),
        (0x3400, 280),
        (0x3800, 900),
        (0x4000, 700),
        (0x4800, 1800),
    ]
    for lo, sz in cave_specs:
        buf[lo : lo + sz] = b"\x00" * sz

    lk_part = _pack_mtk_part("lk", bytes(buf), img_type=0, img_list_end=0)
    cert2_part = _pack_mtk_part("cert2", b"\xBB" * 64, img_type=IMG_TYPE_CERT2, img_list_end=1)
    return lk_part + cert2_part


def test_4_pr5_non_z8_claims_and_build_verify() -> None:
    """PR5 Fix 1 + 5: Non-Z8 ARM64 image runs init -> minimal config -> build-verify passing G0 without Z8 claims."""
    wiz = str(ROOT / "scripts" / "port_wizard.py")
    orch = str(ROOT / "build" / "orchestrate.py")
    synth_bytes, meta = _build_synthetic_mtk_lk()

    # Add an AArch64 `b +0x40` entry branch at payload@0 so arch explicitly detects arm64
    ba = bytearray(synth_bytes)
    struct.pack_into("<I", ba, MTK_PART_HDR_SIZE, 0x14000010)
    synth_arm64 = bytes(ba)
    img = MtkLkImage(synth_arm64, name="<synth-arm64>")
    assert img.arch == "arm64", img.arch_detail

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        stock_p = t / "acme-stock-lk.img"
        stock_p.write_bytes(synth_arm64)
        pdir = t / "profiles"
        out_dir = t / "out-acme"

        p_ini = _run_py([
            wiz, "init", "--stock", str(stock_p),
            "--vendor", "acme", "--device", "nova1", "--fw", "c10",
            "--profiles-dir", str(pdir),
        ])
        assert p_ini.returncode == 0, p_ini.stdout + p_ini.stderr

        fw_toml = pdir / "devices" / "acme" / "nova1" / "fw" / "c10.toml"
        claims_json = pdir / "devices" / "acme" / "nova1" / "fw" / "c10.claims.json"
        assert fw_toml.is_file() and claims_json.is_file(), "init must scaffold sibling <fw>.claims.json"
        fw_txt = fw_toml.read_text(encoding="utf-8")
        assert load_profile(fw_toml)["firmware"]["claims"] == "c10.claims.json"
        assert "# [[patch]]" in fw_txt and "expect_bytes" in fw_txt

        # Build a minimal valid non-Z8 fw TOML:
        # - all CORE_REQUIRED_SYMS filled with hits=1
        # - clean cave verified + targeted by 1 patch
        # - an extra UNUSED unverified cave left as exec_verified=false (must NOT false-fail!)
        syms_block = "\n".join(
            f'[[sym]]\nname = "{nm}"\nkind = "func"\naddr = 0x{0x200 + i * 4:X}\nhits = 1\n'
            for i, nm in enumerate(CORE_REQUIRED_SYMS)
        )
        fw_ready = f'''extends = "../device.toml"

[firmware]
version = "c10"
claims  = "c10.claims.json"

[image]
sha256     = "{img.sha256}"
alias_base = 0xFFFF000080000000
allow_bin  = [0x200, 0x3F00]

[image.payload]
bin  = 0x200
size = 0x{img.payload_size:X}

[[cave]]
name          = "clean_verified"
bin           = 0x{meta["clean_cave_lo"]:X}
end           = 0x{meta["clean_cave_hi"]:X}
usable_bytes  = {meta["clean_cave_hi"] - meta["clean_cave_lo"]}
status        = "VERIFIED"
exec_verified = true
provenance    = "synthetic offline regression test"

[[cave]]
name          = "unused_inferred"
bin           = 0x2000
end           = 0x2200
usable_bytes  = 512
status        = "INFERRED"
exec_verified = false
provenance    = "static scan; unused"

{syms_block}

[[patch]]
name         = "acme_smoke_nop"
container    = "lk"
body_off     = 0x{meta["clean_cave_lo"]:X}
file         = 0x{MTK_PART_HDR_SIZE + meta["clean_cave_lo"]:X}
expect_bytes = "00000000"
write_bytes  = "1f2003d5"
note         = "Synthetic non-Z8 ARM64 build-verify test patch"
'''
        fw_toml.write_text(fw_ready, encoding="utf-8")

        # Run port_wizard build-verify in strict offline mode (no mtksign, --allow-skip G5, no Z8 claims deadlock!)
        offline_env = {"LK_FORGE_MTKSIGN": str(t / "no-mtksign")}
        p_bv = _run_py([
            wiz, "build-verify",
            "--profile", str(fw_toml),
            "--stock", str(stock_p),
            "--out-dir", str(out_dir),
            "--skip-slots",
            "--skip-gates",
            "--allow-skip", "G5",
        ], extra_env=offline_env)
        assert p_bv.returncode == 0, f"Non-Z8 build-verify failed:\n{p_bv.stdout}\n{p_bv.stderr}"
        assert "BUILD-VERIFY: PASS" in p_bv.stdout, p_bv.stdout
        assert "G0  PASS" in p_bv.stdout, p_bv.stdout
        assert "G2  N/A" in p_bv.stdout, p_bv.stdout
        built_img = out_dir / "lk-forged.img"
        assert built_img.is_file()
        off_check = MTK_PART_HDR_SIZE + meta["clean_cave_lo"]
        assert built_img.read_bytes()[off_check : off_check + 4] == bytes.fromhex("1f2003d5")

        # Verify build/orchestrate.py --stock CLI alias directly
        direct_out = t / "direct-out.img"
        p_orch = _run_py([
            orch,
            "--profile", str(fw_toml),
            "--stock", str(stock_p),
            "--out", str(direct_out),
            "--allow-skip", "G5",
        ], extra_env=offline_env)
        assert p_orch.returncode == 0, p_orch.stdout + p_orch.stderr
        assert "G0  PASS" in p_orch.stdout and direct_out.is_file()

    print("[PASS] 4. PR5 non-Z8 ARM64 per-device claims, unused-cave pass, build-verify & orchestrate --stock")


def test_5_pr5_armv7_detection_and_ux() -> None:
    """PR5 Fix 2 + 5: ARMv7 auto-detection across init/scan/scan_holes/build-verify + cave top-8 sort."""
    wiz = str(ROOT / "scripts" / "port_wizard.py")
    sh = str(ROOT / "scripts" / "scan_holes.py")
    armv7_bytes = _build_synthetic_armv7_mtk_lk()
    img7 = MtkLkImage(armv7_bytes, name="<synth-armv7>")
    assert img7.arch == "armv7", img7.arch_detail

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        stock7 = t / "a58-synth-armv7.img"
        stock7.write_bytes(armv7_bytes)
        pdir = t / "profiles"

        # 5a. init on ARMv7 writes arch = "armv7", omits ARM64 alias_base, sorts top-8 caves desc
        p_ini = _run_py([
            wiz, "init", "--stock", str(stock7),
            "--vendor", "acme", "--device", "v7phone", "--fw", "c15",
            "--profiles-dir", str(pdir),
        ])
        assert p_ini.returncode == 0, p_ini.stdout + p_ini.stderr
        assert "ARMv7" in p_ini.stdout and "SLOT-C-GUIDE" in p_ini.stdout, p_ini.stdout

        dev_toml = pdir / "devices" / "acme" / "v7phone" / "device.toml"
        fw_toml = pdir / "devices" / "acme" / "v7phone" / "fw" / "c15.toml"
        dev_txt = dev_toml.read_text(encoding="utf-8")
        fw_txt = fw_toml.read_text(encoding="utf-8")
        assert 'arch   = "armv7"' in dev_txt, dev_txt
        assert "0xFFFF000080000000" not in fw_txt, "ARM64 alias_base must not be emitted on ARMv7"
        assert "showing top 8 of 10" in fw_txt.lower(), fw_txt

        merged7 = load_profile(fw_toml)
        caves7 = merged7.get("cave") or []
        assert len(caves7) == 8, f"Expected top-8 caves, got {len(caves7)}"
        sizes7 = [int(c["end"]) - int(c["bin"]) for c in caves7]
        assert sizes7 == sorted(sizes7, reverse=True), f"Caves not sorted desc: {sizes7}"
        assert sizes7[0] == 2048 and sizes7[1] == 1800, sizes7

        # 5b. scan on ARMv7 gives friendly notice (NOT 25/25 MISSING)
        p_scn = _run_py([wiz, "scan", "--stock", str(stock7)])
        assert p_scn.returncode == 0, p_scn.stdout + p_scn.stderr
        assert "UNSUPPORTED ARCH" in p_scn.stdout and "SLOT-C-GUIDE" in p_scn.stdout
        assert "MISSING=25" not in p_scn.stdout

        p_scn_j = _run_py([wiz, "scan", "--stock", str(stock7), "--json"])
        assert p_scn_j.returncode == 0, p_scn_j.stdout + p_scn_j.stderr
        scn_j = json.loads(p_scn_j.stdout)
        assert scn_j["arch"] == "armv7" and scn_j["supported"] is False and scn_j["symbols"] == []

        # 5c. scan_holes on ARMv7 skips AArch64 PC-ref scan and emits warning
        p_sh_j = _run_py([sh, "--stock", str(stock7), "--json"])
        assert p_sh_j.returncode == 0, p_sh_j.stdout + p_sh_j.stderr
        sh_j = json.loads(p_sh_j.stdout)
        assert sh_j["arch"] == "armv7" and sh_j["pc_refs_checked"] is False
        assert sh_j["candidate_count"] == 10 and sh_j["arch_warning"]

        # 5d. build-verify refuses ARMv7 cleanly
        p_bv7 = _run_py([wiz, "build-verify", "--profile", str(fw_toml), "--stock", str(stock7)])
        assert p_bv7.returncode == 1, p_bv7.stdout + p_bv7.stderr
        assert "armv7" in p_bv7.stdout.lower() and "SLOT-C-GUIDE" in p_bv7.stdout

    print("[PASS] 5. PR5 ARMv7 detection (init/scan/scan_holes/build-verify refusal + cave top-8 descending sort)")


def test_6_pr5_utf8_chinese_paths_and_ux_fixes() -> None:
    """PR5 Fix 3 + 4 + 5: Chinese UTF-8 paths, doctor env var hygiene, hits!=1 & 0-patch WARN."""
    wiz = str(ROOT / "scripts" / "port_wizard.py")
    cp_script = str(ROOT / "scripts" / "check_placement.py")
    synth_bytes, _meta = _build_synthetic_mtk_lk()

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        cn_dir = t / "品牌目录" / "A系列测试"
        cn_dir.mkdir(parents=True)
        cn_stock = cn_dir / "原厂线刷lk.img"
        cn_stock.write_bytes(synth_bytes)
        pdir = t / "profiles"

        # 6a. Chinese path printed cleanly in UTF-8 without \uXXXX escaping
        p_ini = _run_py([
            wiz, "init", "--stock", str(cn_stock),
            "--vendor", "acme", "--device", "cnpath", "--fw", "v1",
            "--profiles-dir", str(pdir),
        ])
        assert p_ini.returncode == 0, p_ini.stdout + p_ini.stderr
        assert "品牌目录" in p_ini.stdout and "A系列测试" in p_ini.stdout, p_ini.stdout
        assert "\\u54c1\\u724c" not in p_ini.stdout, "Chinese path must not be backslash-escaped"

        # 6b. check_placement warns clearly when 0 [[patch]] entries exist
        fw_toml = pdir / "devices" / "acme" / "cnpath" / "fw" / "v1.toml"
        p_cp = _run_py([cp_script, "--profile", str(fw_toml), "--stock", str(cn_stock)])
        assert p_cp.returncode == 0, p_cp.stdout + p_cp.stderr
        assert "no [[patch]] entries found (nothing checked)" in p_cp.stdout, p_cp.stdout

    # 6c. validate_profile: hits=0 reported clearly + full untruncated symbol list + core/fbui split
    prof_bad_hits = {
        "slot_policy": {"work": "lk_a", "fallback": "lk_b"},
        "image": {"sha256": "a" * 64, "payload": {"bin": 0x200, "size": 0x4000}},
        "sym": [{"name": "info", "addr": 0x1000, "hits": 0}],
        "patch": [{"name": "p1", "body_off": 0x200, "expect_bytes": "00000000", "write_bytes": "1f2003d5"}],
    }
    vrep_full = validate_profile(prof_bad_hits, require_patches=True, require_fbui_syms=True)
    assert not vrep_full.ok
    assert any("hits=0" in e and "info" in e for e in vrep_full.errors), vrep_full.errors
    # All missing core symbols listed without `(+N more)` truncation
    assert not any("more)" in e for e in vrep_full.errors), vrep_full.errors
    assert any("Mode 3/UEFI/fbui_pro" in e for e in vrep_full.errors), vrep_full.errors
    # With require_fbui_syms=False, fbui_pro extras become warnings rather than errors
    vrep_core = validate_profile(prof_bad_hits, require_patches=True, require_fbui_syms=False)
    assert not any("Mode 3/UEFI/fbui_pro" in e for e in vrep_core.errors), vrep_core.errors
    assert any("Mode 3/UEFI/fbui_pro" in w for w in vrep_core.warnings), vrep_core.warnings

    # 6d. doctor uses unified LK_FORGE_* env names and never leaks author workspace path in fix hints
    p_doc = _run_py([wiz, "doctor", "--json"])
    assert p_doc.returncode == 0
    doc_j = json.loads(p_doc.stdout)
    by_nm = {c["name"]: c for c in doc_j["checks"]}
    assert "LK_FORGE_FASTBOOT" in by_nm["fastboot"]["fix"]
    assert "LK_FORGE_STOCK_IMG" in by_nm[".env.local"]["fix"]
    assert "LK_FORGE_MTKSIGN" in by_nm["mtksign (G5)"]["fix"]
    for c in doc_j["checks"]:
        assert "iqooz8-uefi-2026-11-02" not in c["fix"], c

    print("[PASS] 6. PR5 UTF-8 Chinese paths, 0-patch WARN, hits!=1/untruncated syms & doctor env hygiene")


def main() -> int:
    test_1_three_tier_profile_loader()
    test_2_port_wizard_cli_and_failclosed()
    test_3_sanitized_general_tools()
    test_4_pr5_non_z8_claims_and_build_verify()
    test_5_pr5_armv7_detection_and_ux()
    test_6_pr5_utf8_chinese_paths_and_ux_fixes()
    print("RESULT: 6/6 PASS (test_port_wizard.py)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
