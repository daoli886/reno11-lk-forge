#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/plat.py -- Temporarily rebind the code-generator address globals to another port.

The v23/v24 generators keep their Z8 (iQOO Z8 / OS5) addresses in module globals.
Rather than threading a platform object through every assembler template, a port
provides a ``{module_name: {global_name: value}}`` mapping and the generators read
the rebound globals at call time.  Restoring is guaranteed, so the Z8 default path
stays byte-identical outside the context.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager

from core import v23_patches, v24_patches

_MODULES = {"v23": v23_patches, "v24": v24_patches}


@contextmanager
def platform_addrs(overrides: Mapping[str, Mapping[str, int]]) -> Iterator[None]:
    """Bind ``{module: {name: value}}`` for the duration of the block."""
    saved: list[tuple[object, dict[str, object]]] = []
    try:
        for key, values in overrides.items():
            mod = _MODULES[key]
            missing = [n for n in values if not hasattr(mod, n)]
            if missing:
                raise AttributeError(f"{key} has no such address globals: {missing}")
            saved.append((mod, {n: getattr(mod, n) for n in values}))
            for n, v in values.items():
                setattr(mod, n, v)
        yield
    finally:
        for mod, old in saved:
            for n, v in old.items():
                setattr(mod, n, v)
