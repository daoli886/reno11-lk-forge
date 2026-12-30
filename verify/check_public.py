#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/check_public.py -- Cross-platform public-repo hygiene & leak guard (ASCII output).

Checks:
  1. Deny-list token & personal device serial SHA-1 fingerprints in text files
  2. Deny-list token & personal device serial SHA-1 fingerprints in file/directory paths
  3. Non-public address SHA-1 fingerprints
  4. private/ directory must not exist in the public repository
  5. Zero legacy machine hardcoded paths in code/config
"""
from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# SHA-1[:16] fingerprints of restricted ASCII (lowercased) and CJK tokens excluded from this repo.
DENY_TOKEN_SHA1 = {
    "8ec4981102569463",
    "9376ef40488c1de2",
    "6f3b6ed5e2bba070",
    "2078f3c79427919a",
    "91c3106c35bb47dd",
    "a93309c7f8083182",
    "eb7cf7b71a5fe3a2",
    "3a6e607f0c8dbc96",
    "528152111d98a0b2",
}
_DENY_ASCII_LENS = (4, 6, 9, 10)
_DENY_CJK_LENS = (2, 3)

ASCII_RUN_RE = re.compile(r"[A-Za-z]{4,}")
CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")

# Neutral Windows absolute user/workspace path pattern plus SHA-1[:16] legacy drive-root dir names.
OLD_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z]:[/\\](?:Users|work|Desktop|Documents|Downloads)[/\\]",
    re.IGNORECASE,
)
DRIVE_ROOT_DIR_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[/\\]([A-Za-z0-9._-]{3,32})")
DENY_PATH_DIR_SHA1 = {
    "e274eeff768c6396",
    "235132c4ebc8ba4d",
    "87101ba2142d22ad",
    "a00f58d0cf5e0ec5",
}

HEX_RE = re.compile(r"0x[0-9a-fA-F]{3,8}\b")
SERIAL_TOKEN_RE = re.compile(r"(?<![0-9A-Za-z])[0-9A-Za-z]{12,20}(?![0-9A-Za-z])")
# SHA-1[:16] fingerprints of non-public hook addresses excluded from this repository.
DENY_ADDR_SHA1 = {"fe9080e969f8aca4", "291a940e5106b0be", "7e9c46733afcc9c3"}
# SHA-1[:16] fingerprints of personal device serial numbers excluded from this repository.
DENY_SERIAL_SHA1 = {"09e0fe062c239d3f"}

PRUNE_DIRS = {".git", "__pycache__", "logs", "tmp-assets", "out"}
EXEMPT_WORD_FILES = {"LICENSE"}
EXEMPT_FP_FILES = {"check_public.py"}
BIN_EXTS = {".img", ".bin", ".elf", ".pyc", ".i64", ".idb", ".id0", ".id1", ".id2", ".nam", ".til", ".zip", ".gz"}
CODE_EXTS = {".py", ".toml", ".sh", ".ps1", ".json"}


def _sha1_16(token: str) -> str:
    return hashlib.sha1(token.encode("utf-8")).hexdigest()[:16]


def find_deny_token_hashes(text: str, _ok_cache: set[str] | None = None) -> list[str]:
    """Return sorted unique SHA-1[:16] digests from DENY_TOKEN_SHA1 matched in `text`."""
    hits: set[str] = set()
    ok = _ok_cache if _ok_cache is not None else set()

    for run in set(ASCII_RUN_RE.findall(text.lower())):
        rlen = len(run)
        for n in _DENY_ASCII_LENS:
            if rlen < n:
                continue
            for i in range(rlen - n + 1):
                sub = run[i : i + n]
                if sub in ok:
                    continue
                h = _sha1_16(sub)
                if h in DENY_TOKEN_SHA1:
                    hits.add(h)
                else:
                    ok.add(sub)

    for run in set(CJK_RUN_RE.findall(text)):
        rlen = len(run)
        for n in _DENY_CJK_LENS:
            if rlen < n:
                continue
            for i in range(rlen - n + 1):
                sub = run[i : i + n]
                if sub in ok:
                    continue
                h = _sha1_16(sub)
                if h in DENY_TOKEN_SHA1:
                    hits.add(h)
                else:
                    ok.add(sub)

    return sorted(hits)


def has_old_path(text: str) -> bool:
    """Return True if `text` contains a legacy/personal Windows absolute path."""
    if OLD_PATH_RE.search(text):
        return True
    for seg in set(DRIVE_ROOT_DIR_RE.findall(text)):
        if _sha1_16(seg.lower()) in DENY_PATH_DIR_SHA1:
            return True
    return False


class _DenyTokenMatcher:
    """Backward-compatible search/findall facade backed by DENY_TOKEN_SHA1."""

    def search(self, text: str) -> list[str] | None:
        hits = find_deny_token_hashes(text)
        return hits if hits else None

    def findall(self, text: str) -> list[str]:
        return find_deny_token_hashes(text)


DENY_WORDS_RE = _DenyTokenMatcher()


def main(root: Path | None = None) -> int:
    target_root = root if root is not None else ROOT
    fail = 0
    word_hits: list[str] = []
    path_hits: list[str] = []
    fp_hits: list[str] = []
    oldpath_hits: list[str] = []
    ok_cache: set[str] = set()

    for dp, dn, fn in os.walk(target_root):
        dn[:] = [d for d in dn if d not in PRUNE_DIRS and not d.startswith("out-")]
        for f in fn:
            if f == ".env.local":
                continue
            p = Path(dp) / f
            rel = p.relative_to(target_root).as_posix()

            if f not in EXEMPT_WORD_FILES:
                if find_deny_token_hashes(rel, ok_cache) or any(
                    _sha1_16(tok.lower()) in DENY_SERIAL_SHA1
                    for tok in SERIAL_TOKEN_RE.findall(rel)
                ):
                    path_hits.append(rel)

            if p.suffix.lower() in BIN_EXTS:
                continue
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if f not in EXEMPT_WORD_FILES:
                hits_in_file: list[str] = []
                tok_hashes = find_deny_token_hashes(txt, ok_cache)
                if tok_hashes:
                    hits_in_file.extend(f"token-sha1:{h}" for h in tok_hashes[:4])
                if any(
                    _sha1_16(tok.lower()) in DENY_SERIAL_SHA1
                    for tok in set(SERIAL_TOKEN_RE.findall(txt))
                ):
                    hits_in_file.append("device-serial-sha1")
                if hits_in_file:
                    word_hits.append(f"{rel} ({', '.join(hits_in_file)})")

            if f not in EXEMPT_FP_FILES:
                for hx in set(HEX_RE.findall(txt)):
                    if _sha1_16(hx.lower()) in DENY_ADDR_SHA1:
                        fp_hits.append(f"{rel}: {hx}")

            if p.suffix.lower() in CODE_EXTS and f != "check_public.py":
                if has_old_path(txt):
                    oldpath_hits.append(rel)

    priv_hits: list[str] = []
    priv_dir = target_root / "private"
    if priv_dir.exists():
        priv_hits.append("private/ directory is forbidden in public repo")
        if priv_dir.is_dir():
            for entry in sorted(priv_dir.rglob("*")):
                priv_hits.append(entry.relative_to(target_root).as_posix())

    def report(title: str, hits: list[str]) -> None:
        nonlocal fail
        if hits:
            fail = 1
            print(f"[FAIL] {title}: {len(hits)} hit(s)")
            for h in hits[:20]:
                print(f"       - {h}")
        else:
            print(f"[PASS] {title}: clean")

    print(f"check_public.py -- root: {target_root}")
    report("1. deny-token hashes in content", word_hits)
    report("2. deny-token hashes in paths", path_hits)
    report("3. non-public addr fingerprints", fp_hits)
    report("4. no private/ directory in public repo", priv_hits)
    report("5. zero hardcoded old-machine paths in code/config", oldpath_hits)
    print("PUBLIC-GUARD:", "PASS" if fail == 0 else "FAIL")
    return fail


if __name__ == "__main__":
    sys.exit(main())
