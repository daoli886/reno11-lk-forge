#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/gen_manifest.py -- Reproducible release SHA-256 manifest generator & verifier.

Generates and verifies a fingerprint table mapping:
  - built mirror image(s) (and optional base image)
  - device profile TOML (and optional local --overlay TOML)
  - SLTX slot modules / C-slot artifacts / extra build outputs
  - declared [slot_policy] (work / fallback) and git commit metadata

Outputs:
  - JSON manifest (`--out-json`): structured machine-readable provenance & SHA-256 map
  - Standard `SHA256SUMS` (`--out-sums`): `<sha256>  <path>` compatible with `sha256sum -c`

Examples:
  python scripts/gen_manifest.py --profile profiles/z8-v24-public.toml \\
      --image out/z8-v24.img --sltx slot_c/out/slot_universal_arm64.sltx \\
      --out-json out/manifest.json --out-sums out/SHA256SUMS
  python scripts/gen_manifest.py --verify out/manifest.json
  python scripts/gen_manifest.py --selftest
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.paths import resolve_path
from core.slot_policy import load_slot_policy

MANIFEST_SCHEMA = 1


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _portable_label(path: Path, base_dir: Path) -> str:
    """Return a repo-relative POSIX path (never leak machine-specific drive letters)."""
    resolved = path.resolve()
    try:
        return resolved.relative_to(base_dir.resolve()).as_posix()
    except ValueError:
        return resolved.name


def _git_head(repo: Path) -> str:
    try:
        r = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except OSError:
        pass
    return "unknown"


def _file_record(role: str, path: Path, base_dir: Path) -> dict[str, object]:
    if not path.is_file():
        raise FileNotFoundError(f"{role} file not found: {path}")
    return {
        "role": role,
        "path": _portable_label(path, base_dir),
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def build_manifest(
    *,
    profile: Path | None = None,
    overlay: Path | None = None,
    image: Path | None = None,
    base_image: Path | None = None,
    sltx: list[Path] | None = None,
    artifacts: list[Path] | None = None,
    base_dir: Path = ROOT,
    include_git: bool = True,
) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    if image is not None:
        entries.append(_file_record("image", image, base_dir))
    if base_image is not None:
        entries.append(_file_record("base_image", base_image, base_dir))
    if profile is not None:
        entries.append(_file_record("profile", profile, base_dir))
    if overlay is not None:
        entries.append(_file_record("overlay", overlay, base_dir))
    for p in sltx or []:
        entries.append(_file_record("sltx", p, base_dir))
    for p in artifacts or []:
        entries.append(_file_record("artifact", p, base_dir))

    if not entries:
        raise ValueError("at least one file (--image/--profile/--sltx/--artifact) is required")

    slot_policy: dict[str, str] | None = None
    if profile is not None:
        slot_policy = load_slot_policy(profile, overlay_path=overlay)

    return {
        "schema": MANIFEST_SCHEMA,
        "git_commit": _git_head(base_dir) if include_git else "n/a",
        "slot_policy": slot_policy,
        "entries": entries,
    }


def format_sha256sums(manifest: dict[str, object]) -> str:
    lines: list[str] = []
    for item in manifest.get("entries", []):
        lines.append(f"{item['sha256']}  {item['path']}")
    return "\n".join(lines) + ("\n" if lines else "")


def verify_manifest(
    manifest_path: Path,
    *,
    base_dir: Path = ROOT,
) -> tuple[bool, list[str]]:
    """Recompute SHA-256 and size for every entry in a manifest JSON. Returns (ok, messages)."""
    if not manifest_path.is_file():
        return False, [f"manifest not found: {manifest_path}"]
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if data.get("schema") != MANIFEST_SCHEMA:
        return False, [f"unsupported manifest schema: {data.get('schema')!r}"]
    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        return False, ["manifest has no entries"]

    messages: list[str] = []
    ok = True
    manifest_dir = manifest_path.resolve().parent
    for item in entries:
        rel = str(item["path"])
        want_sha = str(item["sha256"]).lower()
        want_size = int(item["size"])
        role = str(item.get("role", "artifact"))

        cand = base_dir / rel
        if not cand.is_file():
            alt = manifest_dir / rel
            if alt.is_file():
                cand = alt
        if not cand.is_file():
            ok = False
            messages.append(f"[FAIL] {role} missing: {rel}")
            continue
        actual_size = cand.stat().st_size
        actual_sha = sha256_file(cand)
        if actual_size != want_size or actual_sha != want_sha:
            ok = False
            messages.append(
                f"[FAIL] {role} mismatch: {rel} "
                f"(size {actual_size} vs {want_size}, sha {actual_sha[:16]} vs {want_sha[:16]})"
            )
        else:
            messages.append(f"[PASS] {role}: {rel} ({actual_size} B, {actual_sha[:16]}...)")
    return ok, messages


def _resolve_input(raw: str) -> Path:
    p = resolve_path(raw)
    if p.is_file():
        return p
    cand = ROOT / raw
    return cand if cand.is_file() else p


def _run_selftest() -> int:
    print("gen_manifest.py --selftest")
    with tempfile.TemporaryDirectory(prefix="gen_manifest_test_") as td:
        td_path = Path(td)
        prof = td_path / "device.toml"
        prof.write_text('[slot_policy]\nwork = "lk_a"\nfallback = "lk_b"\n', encoding="utf-8")
        ov = td_path / "local.overlay.toml"
        ov.write_text('[slot_policy]\nwork = "lk_b"\nfallback = "lk_a"\n', encoding="utf-8")
        img = td_path / "mirror.img"
        img.write_bytes(b"MOCK_LK_IMAGE_BYTES_0123456789")
        sltx = td_path / "slot.sltx"
        sltx.write_bytes(b"SLTX" + b"\x00" * 28 + b"\x1f\x20\x03\xd5")

        m = build_manifest(
            profile=prof,
            overlay=ov,
            image=img,
            sltx=[sltx],
            base_dir=td_path,
            include_git=False,
        )
        assert m["slot_policy"]["work"] == "lk_b"
        assert m["slot_policy"]["fallback"] == "lk_a"
        assert len(m["entries"]) == 4

        out_json = td_path / "manifest.json"
        out_sums = td_path / "SHA256SUMS"
        out_json.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
        out_sums.write_text(format_sha256sums(m), encoding="utf-8")

        # T1: clean verification passes
        ok, msgs = verify_manifest(out_json, base_dir=td_path)
        assert ok and len(msgs) == 4, msgs
        print("  [PASS] T1 generate + verify manifest (4/4 entries + overlay slot_policy)")

        # T2: SHA256SUMS contains portable relative names (no drive letters)
        sums_text = out_sums.read_text(encoding="utf-8")
        assert "mirror.img" in sums_text and ":\\" not in sums_text
        print("  [PASS] T2 SHA256SUMS format is portable (no local drive letters)")

        # T3: negative control - tampered image fails verification
        img.write_bytes(b"MOCK_LK_IMAGE_BYTES_TAMPERED!!")
        ok_bad, msgs_bad = verify_manifest(out_json, base_dir=td_path)
        assert not ok_bad and any("mismatch" in x for x in msgs_bad), msgs_bad
        print("  [PASS] T3 tampered artifact rejected fail-closed")

        # T4: negative control - deleted file fails verification
        sltx.unlink()
        ok_miss, msgs_miss = verify_manifest(out_json, base_dir=td_path)
        assert not ok_miss and any("missing" in x for x in msgs_miss), msgs_miss
        print("  [PASS] T4 missing artifact rejected fail-closed")

    print("SELFTEST: PASS (4/4)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate or verify a reproducible lk-forge SHA-256 manifest")
    ap.add_argument("--selftest", action="store_true", help="Run built-in offline self-test")
    ap.add_argument("--verify", default=None, help="Verify all entries in an existing manifest JSON")
    ap.add_argument("--base-dir", default=str(ROOT), help="Base directory for relative paths")
    ap.add_argument("--profile", default=None, help="Device profile TOML")
    ap.add_argument("--overlay", default=None, help="Optional local overlay TOML")
    ap.add_argument("--image", default=None, help="Built mirror image path")
    ap.add_argument("--base-image", default=None, help="Base stock/input image path")
    ap.add_argument("--sltx", action="append", default=[], help="SLTX slot package path (repeatable)")
    ap.add_argument("--artifact", action="append", default=[], help="Additional artifact path (repeatable)")
    ap.add_argument("--out-json", default=None, help="Write JSON manifest to file")
    ap.add_argument("--out-sums", default=None, help="Write SHA256SUMS to file")
    a = ap.parse_args(argv)

    if a.selftest:
        return _run_selftest()

    base_dir = Path(a.base_dir).resolve()
    if a.verify:
        ok, msgs = verify_manifest(Path(a.verify), base_dir=base_dir)
        for line in msgs:
            print(line)
        print("MANIFEST-VERIFY:", "PASS" if ok else "FAIL")
        return 0 if ok else 1

    try:
        manifest = build_manifest(
            profile=_resolve_input(a.profile) if a.profile else None,
            overlay=_resolve_input(a.overlay) if a.overlay else None,
            image=_resolve_input(a.image) if a.image else None,
            base_image=_resolve_input(a.base_image) if a.base_image else None,
            sltx=[_resolve_input(x) for x in a.sltx],
            artifacts=[_resolve_input(x) for x in a.artifact],
            base_dir=base_dir,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    json_txt = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    sums_txt = format_sha256sums(manifest)

    if a.out_json:
        out_j = Path(a.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json_txt, encoding="utf-8")
        print(f"[manifest] wrote JSON: {out_j}")
    if a.out_sums:
        out_s = Path(a.out_sums)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        out_s.write_text(sums_txt, encoding="utf-8")
        print(f"[manifest] wrote SHA256SUMS: {out_s}")
    if not a.out_json and not a.out_sums:
        print(sums_txt, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
