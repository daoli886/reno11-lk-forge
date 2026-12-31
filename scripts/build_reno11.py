#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/build_reno11.py -- Build the OPPO Reno11 (PJH110 / ossi) work-slot image.

Pipeline (all offline; orchestrate.py remains the only mirror writer):
  1. build/orchestrate.py  stock lk.img + profile [[patch]] -> container (wrap cert2)
  2. Classic fbui_pro SLTX (menu-only) -> slot_off
  3. POLICY page -> policy_off
  4. pad to the 5 MiB lk_a partition with 0xFF

Usage:
  python scripts/build_reno11.py --stock E:/.../lk.img --out-dir out/reno11
"""
from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.layout import SlotLayout
from core.lkprofile import MtkLkImage
from core.mtk_wrap import verify_wrap_image
from core.policy import (
    FLAG_BOOT_BANNER,
    FLAG_OVERLAY_ALL,
    FLAG_PROTECT_ALL,
    FLAG_SLOT_EXEC,
    encode_policy,
)
from core.profile_loader import load_profile
from core.slotfmt import pack_slot_module, verify_slot_package

PROFILE = ROOT / "profiles/devices/oppo/reno11/fw/pjh110-16.0.3.500.toml"
PARTITION_SIZE = 0x500000


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stock", required=True, type=Path)
    ap.add_argument("--out-dir", type=Path, default=ROOT / "out" / "reno11")
    ap.add_argument("--profile", type=Path, default=PROFILE)
    ap.add_argument("--no-write-guard", action="store_true")
    ap.add_argument("--rawboot-uefi", action="store_true",
                    help="启用已移植的 RAWBOOT-UEFI fastboot boot 路径（独立验证构建；默认关闭）")
    args = ap.parse_args(argv)

    prof = load_profile(args.profile)
    stock = MtkLkImage(args.stock)
    expect_sha = str(prof["image"]["sha256"])
    if stock.sha256 != expect_sha:
        raise SystemExit(f"stock sha256 {stock.sha256} != profile {expect_sha}")
    layout = SlotLayout.from_profile(prof).validate(partition_size=PARTITION_SIZE)
    feats = prof.get("features") or {}
    if feats.get("advanced_boot", True):
        raise SystemExit("build_reno11 expects [features].advanced_boot=false (menu-only build)")

    out = args.out_dir
    out.mkdir(parents=True, exist_ok=True)
    container_path = out / "mirror_container.img"
    cmd = [
        sys.executable,
        str(ROOT / "build" / "orchestrate.py"),
        "--profile",
        str(args.profile),
        "--base",
        str(args.stock),
        "--out",
        str(container_path),
        "--cert-mode",
        str(feats.get("cert_mode", "wrap")),
    ]
    if args.no_write_guard:
        cmd.append("--no-write-guard")
    if args.rawboot_uefi:
        cmd.append("--reno11-rawboot-uefi")
    rc = subprocess.run(cmd, cwd=str(ROOT)).returncode
    if rc != 0:
        raise SystemExit(f"orchestrate.py failed (exit {rc})")
    container = container_path.read_bytes()
    ok, why = verify_wrap_image(stock.data, container)
    if not ok:
        raise SystemExit(f"wrap verification failed: {why}")

    from core.fbui_ambient import build_ambient_asset_blob, build_fbui_ambient_module

    dev = prof.get("device") if isinstance(prof.get("device"), dict) else {}
    body = build_fbui_ambient_module(
        work_slot=prof["slot_policy"]["work"],
        policy_off=layout.policy_off,
        asset_off=layout.asset_off,
        device_model=str(dev.get("model", "OPPO Reno11 5G")),
        device_soc=str(dev.get("soc", "mt6896")).upper(),
        vol_up=int(dev.get("vol_up", 1)),
        vol_down=int(dev.get("vol_down", 6)),
        stride_align=int(dev.get("fb_stride_align", 32)),
        advanced=False,
        early_hold_ms=int(dev.get("fb_early_hold_ms", 0)),
        product_name=dev.get("product_name"),
    )
    pkg = pack_slot_module(body)
    chk = verify_slot_package(pkg)
    if not chk["valid"]:
        raise SystemExit(f"SLTX self-verify failed: {chk['reason']}")
    asset = build_ambient_asset_blob()

    flags = FLAG_SLOT_EXEC | FLAG_BOOT_BANNER | FLAG_OVERLAY_ALL | FLAG_PROTECT_ALL
    policy = encode_policy(flags=flags, active_slot=0)

    img = bytearray(b"\xff" * PARTITION_SIZE)
    if len(container) > layout.slot_off:
        raise SystemExit(f"container 0x{len(container):X} overlaps SLTX@0x{layout.slot_off:X}")
    img[: len(container)] = container
    if layout.slot_off + len(pkg) > layout.asset_off:
        raise SystemExit("SLTX overlaps the AMBA asset zone")
    img[layout.slot_off : layout.slot_off + len(pkg)] = pkg
    if layout.asset_off + len(asset) > layout.policy_off:
        raise SystemExit("AMBA asset overlaps POLICY")
    img[layout.asset_off : layout.asset_off + len(asset)] = asset
    img[layout.policy_off : layout.policy_off + len(policy)] = policy
    assert layout.policy_off + len(policy) <= PARTITION_SIZE

    (out / "lk_a_forge.img").write_bytes(bytes(img))
    (out / "fbui_ambient.sltx").write_bytes(pkg)
    (out / "ambient_assets.amba").write_bytes(asset)
    (out / "policy.bin").write_bytes(policy)
    print(f"container   {len(container)} B  {_sha(container)}")
    print(f"SLTX        {len(pkg)} B  {_sha(pkg)}  @0x{layout.slot_off:X}")
    print(f"AMBA        {len(asset)} B  {_sha(asset)}  @0x{layout.asset_off:X}")
    print(f"POLICY      {len(policy)} B  {_sha(policy)}  flags=0x{flags:X} @0x{layout.policy_off:X}")
    print(f"rawboot     {'enabled (UEFI only)' if args.rawboot_uefi else 'disabled'}")
    print(f"final       {len(img)} B  {_sha(bytes(img))}  {out / 'lk_a_forge.img'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
