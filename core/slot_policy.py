#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Per-device A/B slot policy for lk-forge host tools and payload builders.

Default recommendation:
  work slot     = lk_a
  fallback slot = lk_b

A profile (and optional local --overlay TOML) may override both names under
[slot_policy]. The work slot and fallback slot must be different, and neither
may be preloader.
"""
from __future__ import annotations

from pathlib import Path

from core.profile_loader import load_profile

DEFAULT_WORK_SLOT = "lk_a"
DEFAULT_FALLBACK_SLOT = "lk_b"
ALLOWED_SLOTS = ("lk_a", "lk_b")


class SlotPolicyError(ValueError):
    """Raised when a profile or override declares an illegal slot pair."""


def merge_profile(base: dict, overlay: dict) -> dict:
    """Merge a public TOML profile with a local overlay (same semantics as build/orchestrate.py).

    Overlay keys win; nested tables are shallow-merged; list-of-table arrays such as
    [[sym]] or [[patch]] merge by matching `name` and append new entries.
    """
    out = dict(base)
    for k, v in overlay.items():
        if k not in out:
            out[k] = v
        elif isinstance(out[k], dict) and isinstance(v, dict):
            merged_d = dict(out[k])
            merged_d.update(v)
            out[k] = merged_d
        elif isinstance(out[k], list) and isinstance(v, list):
            merged_l = list(out[k])
            idx_by_name = {
                item.get("name"): i
                for i, item in enumerate(merged_l)
                if isinstance(item, dict) and "name" in item
            }
            for item in v:
                if isinstance(item, dict) and "name" in item and item["name"] in idx_by_name:
                    merged_l[idx_by_name[item["name"]]] = item
                else:
                    merged_l.append(item)
            out[k] = merged_l
        else:
            out[k] = v
    return out


def load_merged_profile(
    profile_path: Path,
    overlay_path: Path | None = None,
) -> dict:
    """Load a TOML profile (3-tier or flat) and optionally merge a local overlay TOML (fail-closed)."""
    if not profile_path.is_file():
        raise FileNotFoundError(f"profile not found: {profile_path}")
    prof = load_profile(profile_path)
    if overlay_path is not None:
        if not overlay_path.is_file():
            raise FileNotFoundError(f"overlay not found: {overlay_path}")
        ov = load_profile(overlay_path)
        prof = merge_profile(prof, ov)
    return prof


def normalize_slot(name: str) -> str:
    slot = str(name).strip().lower()
    if slot not in ALLOWED_SLOTS:
        raise SlotPolicyError(f"unsupported slot {name!r}; expected lk_a or lk_b")
    return slot


def slot_letter(slot: str) -> str:
    return normalize_slot(slot)[-1]


def validate_pair(work: str, fallback: str) -> tuple[str, str]:
    work_slot = normalize_slot(work)
    fallback_slot = normalize_slot(fallback)
    if work_slot == fallback_slot:
        raise SlotPolicyError("work slot and fallback slot must be different")
    return work_slot, fallback_slot


def load_slot_policy(
    profile_path: Path | None = None,
    overlay_path: Path | None = None,
) -> dict[str, str]:
    work = DEFAULT_WORK_SLOT
    fallback = DEFAULT_FALLBACK_SLOT
    prof: dict | None = None
    if profile_path is not None and profile_path.is_file():
        prof = load_merged_profile(profile_path, overlay_path)
    elif overlay_path is not None:
        if not overlay_path.is_file():
            raise FileNotFoundError(f"overlay not found: {overlay_path}")
        prof = load_profile(overlay_path)
    if prof is not None:
        block = prof.get("slot_policy") or {}
        if not isinstance(block, dict):
            raise SlotPolicyError("[slot_policy] must be a table")
        if "work" in block:
            work = str(block["work"])
        if "fallback" in block:
            fallback = str(block["fallback"])
    work_slot, fallback_slot = validate_pair(work, fallback)
    return {
        "work": work_slot,
        "fallback": fallback_slot,
        "work_letter": slot_letter(work_slot),
        "fallback_letter": slot_letter(fallback_slot),
    }


def resolve_work_slot(
    profile_path: Path | None = None,
    override: str | None = None,
    overlay_path: Path | None = None,
) -> str:
    policy = load_slot_policy(profile_path, overlay_path=overlay_path)
    if override:
        want = normalize_slot(override)
        if want == policy["fallback"]:
            raise SlotPolicyError(
                f"work slot override {want!r} conflicts with declared fallback slot "
                f"{policy['fallback']!r}; pass --overlay <overlay.toml> with an updated "
                "[slot_policy] table (work/fallback) instead of overriding onto the fallback slot"
            )
        work_slot, _fallback = validate_pair(want, policy["fallback"])
        return work_slot
    return policy["work"]


def refuse_fallback_write(target: str, fallback: str) -> None:
    if normalize_slot(target) == normalize_slot(fallback):
        raise SlotPolicyError(
            f"refusing to write fallback slot {fallback}; "
            "use --overlay <overlay.toml> if this device declares a swapped [slot_policy]"
        )
