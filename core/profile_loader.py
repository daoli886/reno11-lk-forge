#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/profile_loader.py -- Three-tier device/SoC/firmware profile loader & registry.

Supports both:
  1. Three-tier hierarchy:
       profiles/soc/<soc>.toml
       profiles/devices/<vendor>/<device>/device.toml      (extends -> soc)
       profiles/devices/<vendor>/<device>/fw/<ver>.toml    (extends -> ../device.toml)
  2. Legacy flat profiles:
       profiles/<name>.toml                                (100% backward compatible)

Inheritance rules (`extends` = string or list of relative/absolute TOML paths):
  - Multi-level recursive resolution with cycle detection (ProfileCycleError) and depth cap.
  - Dictionaries merge recursively (child overrides parent keys).
  - Named table arrays (`[[sym]]`, `[[patch]]`, `[[slot]]`, `[[trampoline]]`, `[[append]]`)
    merge by `name` (child entry with same `name` replaces parent; new entries append).
  - Scalars and all other lists: child completely overrides parent.
  - `extends` itself is stripped from the resolved profile dict.
"""
from __future__ import annotations

import copy
import hashlib
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.paths import LK_FORGE_ROOT, resolve_path

PROFILES_DIR = LK_FORGE_ROOT / "profiles"
NAMED_ARRAY_KEYS = frozenset({"sym", "patch", "slot", "trampoline", "append"})
MAX_EXTENDS_DEPTH = 16
SKIP_FLAT_NAMES = frozenset({"template-minimal.toml"})


class ProfileError(ValueError):
    """Base error for profile loading, inheritance, or discovery failures."""


class ProfileCycleError(ProfileError):
    """Raised when `extends` forms a cycle."""


class ProfileNotFoundError(ProfileError, FileNotFoundError):
    """Raised when a profile or an `extends` target cannot be found."""


@dataclass(frozen=True)
class ProfileEntry:
    path: Path
    layout: str                # "tiered" | "flat"
    vendor: str | None
    device: str | None
    fw: str | None
    sha256: str | None
    soc: str | None
    model: str | None
    work_slot: str
    fallback_slot: str
    chain: tuple[Path, ...]

    @property
    def device_id(self) -> str:
        if self.vendor and self.device:
            return f"{self.vendor}/{self.device}"
        return self.path.stem

    @property
    def full_id(self) -> str:
        if self.vendor and self.device and self.fw:
            return f"{self.vendor}/{self.device}/{self.fw}"
        return self.path.stem


def _is_named_dict_list(items: list[Any]) -> bool:
    return len(items) > 0 and all(isinstance(x, dict) and "name" in x for x in items)


def deep_merge_profile(parent: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    """Deep-merge two profile dicts (child overrides parent)."""
    out = copy.deepcopy(parent)
    out.pop("extends", None)
    for key, val in child.items():
        if key == "extends":
            continue
        if key not in out:
            out[key] = copy.deepcopy(val)
        elif isinstance(out[key], dict) and isinstance(val, dict):
            out[key] = deep_merge_profile(out[key], val)
        elif (
            key in NAMED_ARRAY_KEYS
            and isinstance(out[key], list)
            and isinstance(val, list)
            and _is_named_dict_list(out[key])
            and _is_named_dict_list(val)
        ):
            merged_list = copy.deepcopy(out[key])
            idx_by_name = {item["name"]: i for i, item in enumerate(merged_list)}
            for item in val:
                nm = item["name"]
                if nm in idx_by_name:
                    merged_list[idx_by_name[nm]] = copy.deepcopy(item)
                else:
                    idx_by_name[nm] = len(merged_list)
                    merged_list.append(copy.deepcopy(item))
            out[key] = merged_list
        else:
            out[key] = copy.deepcopy(val)
    return out


def _resolve_extends_target(base_file: Path, raw_ref: str) -> Path:
    ref = str(raw_ref).strip()
    if not ref:
        raise ProfileError(f"Empty `extends` target in {base_file}")
    # Check relative to current profile file first.
    cand = (base_file.parent / ref).resolve()
    if cand.is_file():
        return cand
    # Allow placeholders / absolute paths / repo-relative paths.
    alt = resolve_path(ref)
    if alt.is_file():
        return alt.resolve()
    # Allow profiles-dir-relative shorthand (e.g. "soc/mt6896.toml").
    alt2 = (PROFILES_DIR / ref).resolve()
    if alt2.is_file():
        return alt2
    raise ProfileNotFoundError(
        f"Profile {base_file} extends {ref!r}, but target was not found "
        f"(checked {cand})"
    )


def _load_recursive(
    path: Path,
    stack: list[Path],
    chain_out: list[Path],
) -> dict[str, Any]:
    resolved = path.resolve()
    if resolved in stack:
        cycle = " -> ".join(p.name for p in stack[stack.index(resolved):] + [resolved])
        raise ProfileCycleError(f"Cyclic profile `extends` detected: {cycle}")
    if len(stack) >= MAX_EXTENDS_DEPTH:
        raise ProfileCycleError(
            f"Profile `extends` depth exceeded limit ({MAX_EXTENDS_DEPTH}) at {resolved}"
        )
    if not resolved.is_file():
        raise ProfileNotFoundError(f"Profile not found: {path}")

    try:
        raw_doc = tomllib.loads(resolved.read_text(encoding="utf-8-sig"))
    except tomllib.TOMLDecodeError as exc:
        raise ProfileError(f"Invalid TOML in {resolved}: {exc}") from exc

    extends_val = raw_doc.get("extends")
    parents: list[str] = []
    if isinstance(extends_val, str):
        parents = [extends_val]
    elif isinstance(extends_val, list):
        if not all(isinstance(x, str) for x in extends_val):
            raise ProfileError(f"`extends` list in {resolved} must contain only strings")
        parents = list(extends_val)
    elif extends_val is not None:
        raise ProfileError(f"`extends` in {resolved} must be a string or list of strings")

    merged: dict[str, Any] = {}
    next_stack = stack + [resolved]
    for ref in parents:
        parent_path = _resolve_extends_target(resolved, ref)
        parent_doc = _load_recursive(parent_path, next_stack, chain_out)
        merged = deep_merge_profile(merged, parent_doc)

    merged = deep_merge_profile(merged, raw_doc)
    if resolved not in chain_out:
        chain_out.append(resolved)
    return merged


def resolve_profile_file(path: Path | str) -> Path:
    """Resolve a profile file path (absolute, placeholder, or repo-relative)."""
    p = resolve_path(path)
    if p.is_file():
        return p.resolve()
    cand = (LK_FORGE_ROOT / str(path)).resolve()
    if cand.is_file():
        return cand
    cand2 = (PROFILES_DIR / str(path)).resolve()
    if cand2.is_file():
        return cand2
    raise ProfileNotFoundError(f"Profile file not found: {path}")


def load_profile_with_meta(path: Path | str) -> tuple[dict[str, Any], list[Path]]:
    """Load a TOML profile with recursive `extends` resolution; return (merged_dict, chain)."""
    p = resolve_profile_file(path)
    chain: list[Path] = []
    doc = _load_recursive(p, [], chain)
    return doc, chain


def load_profile(path: Path | str) -> dict[str, Any]:
    """Load a TOML profile (supports both three-tier `extends` and legacy flat profiles)."""
    doc, _chain = load_profile_with_meta(path)
    return doc


def parse_profile_identity(
    path: Path,
    prof: dict[str, Any] | None = None,
) -> dict[str, str | None]:
    """Infer (layout, vendor, device, fw) from tiered path or profile metadata."""
    resolved = path.resolve()
    parts = resolved.parts
    vendor: str | None = None
    device: str | None = None
    fw: str | None = None
    layout = "flat"

    # Match .../devices/<vendor>/<device>/fw/<fw>.toml
    for i in range(len(parts) - 4):
        if parts[i] == "devices" and parts[i + 3] == "fw":
            vendor = parts[i + 1]
            device = parts[i + 2]
            fw = resolved.stem
            layout = "tiered"
            break

    if prof:
        dev_sec = prof.get("device") or {}
        fw_sec = prof.get("firmware") or {}
        if isinstance(dev_sec, dict):
            vendor = vendor or (str(dev_sec["vendor"]).strip() if dev_sec.get("vendor") else None)
            device = device or (str(dev_sec["device"]).strip() if dev_sec.get("device") else None)
        if isinstance(fw_sec, dict):
            fw = fw or (str(fw_sec["version"]).strip() if fw_sec.get("version") else None)
        if vendor and device and fw and layout == "flat":
            layout = "tiered"

    return {"layout": layout, "vendor": vendor, "device": device, "fw": fw}


def default_artifact_dir(
    profile_path: Path,
    prof: dict[str, Any] | None = None,
    *,
    root: Path | None = None,
) -> Path:
    """Return isolated artifact directory: out/<vendor>/<device>/<fw>/ for tiered profiles."""
    base_root = root if root is not None else LK_FORGE_ROOT
    ident = parse_profile_identity(profile_path, prof)
    if ident["vendor"] and ident["device"] and ident["fw"]:
        return base_root / "out" / ident["vendor"] / ident["device"] / ident["fw"]
    return base_root / "out" / profile_path.stem


def _make_entry(path: Path) -> ProfileEntry:
    prof, chain = load_profile_with_meta(path)
    ident = parse_profile_identity(path, prof)
    img = prof.get("image") if isinstance(prof.get("image"), dict) else {}
    dev = prof.get("device") if isinstance(prof.get("device"), dict) else {}
    soc_sec = prof.get("soc") if isinstance(prof.get("soc"), dict) else {}
    sp = prof.get("slot_policy") if isinstance(prof.get("slot_policy"), dict) else {}

    raw_sha = img.get("sha256")
    sha = str(raw_sha).strip().lower() if isinstance(raw_sha, str) and raw_sha.strip() else None
    if sha and sha == "unknown":
        sha = None

    soc_name = None
    if dev.get("soc"):
        soc_name = str(dev["soc"]).strip()
    elif soc_sec.get("name"):
        soc_name = str(soc_sec["name"]).strip()

    model = str(dev["model"]).strip() if dev.get("model") else None
    work_slot = str(sp.get("work", "lk_a")).strip()
    fallback_slot = str(sp.get("fallback", "lk_b")).strip()

    return ProfileEntry(
        path=path.resolve(),
        layout=str(ident["layout"]),
        vendor=ident["vendor"],
        device=ident["device"],
        fw=ident["fw"],
        sha256=sha,
        soc=soc_name,
        model=model,
        work_slot=work_slot,
        fallback_slot=fallback_slot,
        chain=tuple(chain),
    )


def discover_profiles(
    profiles_dir: Path | None = None,
    *,
    include_flat: bool = True,
) -> list[ProfileEntry]:
    """Discover registered three-tier profiles and (optionally) legacy flat profiles."""
    pdir = (profiles_dir or PROFILES_DIR).resolve()
    entries: list[ProfileEntry] = []

    devices_dir = pdir / "devices"
    if devices_dir.is_dir():
        for fw_file in sorted(devices_dir.glob("*/*/fw/*.toml")):
            if fw_file.is_file():
                entries.append(_make_entry(fw_file))

    if include_flat and pdir.is_dir():
        for flat_file in sorted(pdir.glob("*.toml")):
            if flat_file.name in SKIP_FLAT_NAMES or not flat_file.is_file():
                continue
            entries.append(_make_entry(flat_file))

    return entries


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def find_profile_by_sha256(
    sha256: str,
    profiles_dir: Path | None = None,
    *,
    include_flat: bool = True,
    prefer_tiered: bool = False,
) -> list[ProfileEntry]:
    """Find profile(s) matching `sha256` across profiles/devices/**/fw/*.toml (and optionally flat)."""
    want = sha256.strip().lower()
    if len(want) != 64:
        return []
    entries = discover_profiles(profiles_dir, include_flat=include_flat)
    tiered = [e for e in entries if e.layout == "tiered" and e.sha256 == want]
    if prefer_tiered and tiered:
        return tiered
    flat = [e for e in entries if e.layout == "flat" and e.sha256 == want]
    return tiered + flat


def resolve_profile_spec(
    *,
    profile: str | Path | None = None,
    device: str | None = None,
    fw: str | None = None,
    stock_path: str | Path | None = None,
    profiles_dir: Path | None = None,
) -> tuple[Path, dict[str, Any], ProfileEntry]:
    """Resolve a profile from --profile, --device + --fw, or --stock sha256 auto-discovery."""
    pdir = (profiles_dir or PROFILES_DIR).resolve()

    if profile is not None:
        p = resolve_profile_file(profile)
        prof, _ = load_profile_with_meta(p)
        return p, prof, _make_entry(p)

    if device is not None:
        parts = [s for s in device.strip().replace("\\", "/").split("/") if s]
        if len(parts) != 2:
            raise ProfileError(
                f"--device must be '<vendor>/<device>' (e.g. 'vivo/iqoo-z8'), got {device!r}"
            )
        vendor, dev_name = parts
        fw_dir = pdir / "devices" / vendor / dev_name / "fw"
        if not fw_dir.is_dir():
            raise ProfileNotFoundError(
                f"Device '{vendor}/{dev_name}' not found under {pdir / 'devices'}"
            )
        if fw is not None:
            cand = fw_dir / (fw if fw.endswith(".toml") else f"{fw}.toml")
            if not cand.is_file():
                avail = sorted(f.stem for f in fw_dir.glob("*.toml"))
                raise ProfileNotFoundError(
                    f"Firmware {fw!r} not found for {vendor}/{dev_name} "
                    f"(available: {', '.join(avail) or 'none'})"
                )
            p = cand.resolve()
        else:
            cands = sorted(fw_dir.glob("*.toml"))
            if len(cands) == 0:
                raise ProfileNotFoundError(f"No firmware profiles found in {fw_dir}")
            if len(cands) > 1:
                avail = ", ".join(f.stem for f in cands)
                raise ProfileError(
                    f"Multiple firmware profiles exist for {vendor}/{dev_name} ({avail}); "
                    "pass --fw <version>"
                )
            p = cands[0].resolve()
        prof, _ = load_profile_with_meta(p)
        return p, prof, _make_entry(p)

    if stock_path is not None:
        sp = resolve_path(stock_path)
        if not sp.is_file():
            raise ProfileNotFoundError(f"Stock LK image not found: {stock_path}")
        digest = sha256_file(sp)
        hits = find_profile_by_sha256(
            digest, profiles_dir=pdir, include_flat=True, prefer_tiered=True
        )
        if not hits:
            raise ProfileNotFoundError(
                f"No registered profile matches stock sha256={digest}. "
                f"Run `python scripts/port_wizard.py init --stock \"{sp}\" "
                "--vendor <vendor> --device <device> --fw <version>` to scaffold one."
            )
        if len(hits) > 1:
            names = ", ".join(str(h.path) for h in hits)
            raise ProfileError(
                f"Ambiguous sha256 match ({len(hits)} profiles match {digest[:16]}...): {names}. "
                "Specify --profile explicitly."
            )
        entry = hits[0]
        prof, _ = load_profile_with_meta(entry.path)
        return entry.path, prof, entry

    raise ProfileError("Specify --profile <path>, --device <vendor/device> [--fw <ver>], or --stock <lk.img>")
