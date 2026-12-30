#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""emu_fbboot_avb.py -- EVT_FASTBOOT_BOOT mblock + AvbOps->get_preloaded_partition gate.

Verifies real compiled ARM64 bytes from build_fbui_pro_module() in Unicorn:
  - T1: LK heap memalign is called ONLY once for the 32 B free()-shim header
        (never for the 96 MiB boot image), and [stage_va - 0x10] holds the exact
        mirrored miniheap (chunk_ptr, chunk_size) pair so boot_linux_fdt's
        unconditional free(get_bootimg_load_addr()) cannot fault at FAR 0x10.
  - T2: mblock_alloc + vmm_alloc_physical are called with stage_size + 0x1000,
        the downloaded payload is copied to stage_va (raw_va + 0x1000), tail
        bytes are zero-filled, and (stage_va, dl_size, stage_cap) is stored at
        arena+0x200100.
  - T3: AvbOps+0x20 (get_preloaded_partition) is patched; "boot_a"/"boot_b"/"boot"
        return stage_va with exact num_bytes, while "vendor_boot_a", "boot_para",
        and oversize requests return NULL (true-red negative controls).
  - T4: Clobbering dl_base[0..8] (simulating free(download_base)) does NOT corrupt
        stage_va[0..8], and ram_bdev_read still serves b"ANDROID!" (UAF guard).
  - T5: mblock_alloc failure (returns 0) fails closed (w0 == 0) without patching
        AvbOps+0x20 (negative control).
  - T6: Bare Android boot image gets valid AVB0 + AvbHashDescriptor + AVBf
        synthesized at stage_size-0x2000 and stage_size-0x40 with exact BE64
        fields, and ram_bdev_read serves those synthesized tail blocks.
  - T7: Image that already has "AVBf" at stage_size-0x40 is left byte-for-byte
        untouched.
  - T8: Oversized bare image (dl_size > stage_size - 0x2000) does not corrupt
        payload bytes or emit a stray AVBf footer.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks  # noqa: E402
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_W4,
    UC_ARM64_REG_W6,
    UC_ARM64_REG_W7,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X28,
)

from core.fbui_pro import (  # noqa: E402
    FB_BOOT_STAGE_MIN,
    VA_AVB_OPS,
    VA_KERNEL_ASPACE,
    VA_MBLOCK_ALLOC,
    VA_VMM_ALLOC_PHYS,
    build_fbui_pro_module,
)

KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

# Map resident slot arena at a 2 MiB-aligned base so PIC masking resolves to ARENA_ADDR.
ARENA_ADDR = 0x2000_0000
ARENA_MAP_SIZE = 0x0040_0000       # covers code (+0..+0x20000) and RW scratch (+0x200000)
TABLE_ADDR = 0x2040_0000
STUB_ADDR = 0x2041_0000
BIO_STUB_ADDR = 0x2041_0100
BDEV_ADDR = 0x2042_0000
STACK_ADDR = 0x2048_0000
SCRATCH_ADDR = 0x2049_0000
DL_ADDR = 0x4000_0000
STAGE_PA = 0x0000_0001_4000_0000
RAW_STAGE_VA = 0x3000_0000
STAGE_VA = RAW_STAGE_VA + 0x1000   # +4 KiB header page so [STAGE_VA - 0x10] is mapped
STAGE_MAP_SIZE = 0x0640_0000       # 100 MiB (>= FB_BOOT_STAGE_MIN + 0x1000)
DUMMY_HEAP_CHUNK = 0x204A_0000
DUMMY_HEAP_PTR = DUMMY_HEAP_CHUNK + 0x10
DUMMY_HEAP_SIZE = 0x40
SENTINEL = 0x2041_0F00

KERN_BASE = 0xFFFF_0000_8000_0000
KERN_SIZE = 0x0024_0000            # covers VA_MBLOCK_ALLOC, VA_VMM_ALLOC_PHYS, VA_AVB_OPS, VA_KERNEL_ASPACE

API_BIO_OPEN_OFF = 0x10
API_MEMALIGN_OFF = 0xC0
RW_STATE_OFF = 0x200100


def _asm(src: str) -> bytes:
    enc, _ = KS.asm(src)
    return bytes(enc)


def _find_evt5_entry(blob: bytes) -> int:
    mov_x20 = _asm("mov x20, x0")
    pos = 0
    while True:
        idx = blob.find(mov_x20, pos)
        if idx < 0:
            raise RuntimeError("evt_fastboot_boot entry signature (mov x20, x0 + cbz x28) not found")
        w = struct.unpack_from("<I", blob, idx + 4)[0]
        if (w & 0xFF00001F) == 0xB400001C:  # cbz x28, <label>
            return idx
        pos = idx + 4


def _read_cstr(mu: Uc, addr: int, max_len: int = 64) -> str:
    raw = bytes(mu.mem_read(addr, max_len))
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def _setup_uc(blob: bytes, *, mblock_pa: int = STAGE_PA) -> tuple[Uc, dict]:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ARENA_ADDR, ARENA_MAP_SIZE)
    mu.mem_map(TABLE_ADDR, 0x0010_0000)   # TABLE/STUB/BDEV/STACK/SCRATCH
    mu.mem_map(DL_ADDR, STAGE_MAP_SIZE)   # up to 100 MiB download buffer
    mu.mem_map(RAW_STAGE_VA, STAGE_MAP_SIZE)
    mu.mem_map(KERN_BASE, KERN_SIZE)

    mu.mem_write(ARENA_ADDR, blob)
    mu.mem_write(ARENA_ADDR + RW_STATE_OFF, b"\x00" * 32)
    mu.mem_write(VA_AVB_OPS, b"\x00" * 0x70)

    # Seed stage memory with non-zero poison to verify tail zero-fill.
    mu.mem_write(RAW_STAGE_VA, b"\x00" * 0x1000)
    mu.mem_write(STAGE_VA, b"\xCC" * 0x8000)
    mu.mem_write(STAGE_VA + FB_BOOT_STAGE_MIN - 0x2000, b"\xCC" * 0x2000)

    # Seed mock LK miniheap chunk header at [DUMMY_HEAP_PTR - 0x10] = (chunk_ptr, chunk_size).
    mu.mem_write(DUMMY_HEAP_CHUNK, struct.pack("<QQ", DUMMY_HEAP_CHUNK, DUMMY_HEAP_SIZE))

    # API table: bio_open -> BIO_STUB_ADDR, memalign -> STUB_ADDR
    tbl = bytearray(0x100)
    struct.pack_into("<Q", tbl, API_BIO_OPEN_OFF, BIO_STUB_ADDR)
    struct.pack_into("<Q", tbl, API_MEMALIGN_OFF, STUB_ADDR)
    mu.mem_write(TABLE_ADDR, bytes(tbl))

    ret_insn = _asm("ret")
    mu.mem_write(STUB_ADDR, ret_insn)
    mu.mem_write(BIO_STUB_ADDR, ret_insn)
    mu.mem_write(VA_MBLOCK_ALLOC, ret_insn)
    mu.mem_write(VA_VMM_ALLOC_PHYS, ret_insn)
    mu.mem_write(SENTINEL, ret_insn)

    state: dict = {
        "memalign": [],
        "mblock_calls": [],
        "vmm_calls": [],
        "bio_opens": [],
    }

    def on_code(uc: Uc, addr: int, _size: int, _user: object) -> None:
        if addr == STUB_ADDR:
            align = uc.reg_read(UC_ARM64_REG_X0)
            size = uc.reg_read(UC_ARM64_REG_X1)
            state["memalign"].append((align, size))
            uc.reg_write(UC_ARM64_REG_X0, DUMMY_HEAP_PTR if size <= 64 else 0)
        elif addr == VA_MBLOCK_ALLOC:
            state["mblock_calls"].append({
                "size": uc.reg_read(UC_ARM64_REG_X0),
                "align": uc.reg_read(UC_ARM64_REG_X1),
                "limit": uc.reg_read(UC_ARM64_REG_X2),
                "addr": uc.reg_read(UC_ARM64_REG_X3),
                "mapping": uc.reg_read(UC_ARM64_REG_W4),
                "name": _read_cstr(uc, uc.reg_read(UC_ARM64_REG_X5)),
            })
            uc.reg_write(UC_ARM64_REG_X0, mblock_pa)
        elif addr == VA_VMM_ALLOC_PHYS:
            va_out_ptr = uc.reg_read(UC_ARM64_REG_X3)
            state["vmm_calls"].append({
                "aspace": uc.reg_read(UC_ARM64_REG_X0),
                "name": _read_cstr(uc, uc.reg_read(UC_ARM64_REG_X1)),
                "size": uc.reg_read(UC_ARM64_REG_X2),
                "align_log2": uc.reg_read(UC_ARM64_REG_W4),
                "paddr": uc.reg_read(UC_ARM64_REG_X5),
                "vmm_flags": uc.reg_read(UC_ARM64_REG_W6),
                "mmu_flags": uc.reg_read(UC_ARM64_REG_W7),
            })
            uc.mem_write(va_out_ptr, struct.pack("<Q", RAW_STAGE_VA))
            uc.reg_write(UC_ARM64_REG_W0, 0)
        elif addr == BIO_STUB_ADDR:
            part = _read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            idx = len(state["bio_opens"])
            state["bio_opens"].append(part)
            bdev = BDEV_ADDR + idx * 0x100
            uc.mem_write(bdev, b"\x00" * 0x100)
            uc.reg_write(UC_ARM64_REG_X0, bdev)

    mu.hook_add(UC_HOOK_CODE, on_code)
    return mu, state


def _run_evt5(mu: Uc, entry: int, dl_size: int, payload: bytes) -> int:
    mu.mem_write(DL_ADDR, payload)
    boot_args = STACK_ADDR + 0x800
    mu.mem_write(boot_args, struct.pack("<QQ", DL_ADDR, dl_size))

    # Match build_fbui_pro_module prologue: sp is already subtracted by 0x340,
    # saved LR at [sp, #8] returns to SENTINEL.
    sp = STACK_ADDR - 0x340
    mu.mem_write(sp, struct.pack("<QQ", sp, SENTINEL))
    mu.reg_write(UC_ARM64_REG_SP, sp)
    mu.reg_write(UC_ARM64_REG_X0, ARENA_ADDR)
    mu.reg_write(UC_ARM64_REG_X19, TABLE_ADDR)
    mu.reg_write(UC_ARM64_REG_X28, boot_args)
    mu.emu_start(ARENA_ADDR + entry, SENTINEL)
    return mu.reg_read(UC_ARM64_REG_W0)


def _call_preloaded(mu: Uc, fn_addr: int, part: str, num_bytes: int) -> tuple[int, int, int]:
    part_addr = SCRATCH_ADDR
    out_ptr_addr = SCRATCH_ADDR + 0x100
    out_bytes_addr = SCRATCH_ADDR + 0x108
    mu.mem_write(part_addr, part.encode("ascii") + b"\x00")
    mu.mem_write(out_ptr_addr, struct.pack("<Q", 0xDEAD_BEEF_DEAD_BEEF))
    mu.mem_write(out_bytes_addr, struct.pack("<Q", 0xDEAD_BEEF_DEAD_BEEF))

    mu.reg_write(UC_ARM64_REG_SP, STACK_ADDR)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, VA_AVB_OPS)
    mu.reg_write(UC_ARM64_REG_X1, part_addr)
    mu.reg_write(UC_ARM64_REG_X2, num_bytes)
    mu.reg_write(UC_ARM64_REG_X3, out_ptr_addr)
    mu.reg_write(UC_ARM64_REG_X4, out_bytes_addr)
    mu.emu_start(fn_addr, SENTINEL, count=2000)

    rc = mu.reg_read(UC_ARM64_REG_W0)
    out_ptr = struct.unpack("<Q", mu.mem_read(out_ptr_addr, 8))[0]
    out_bytes = struct.unpack("<Q", mu.mem_read(out_bytes_addr, 8))[0]
    return rc, out_ptr, out_bytes


def main() -> int:
    blob = build_fbui_pro_module()
    entry = _find_evt5_entry(blob)

    dl_size = 0x4005  # unaligned size to exercise 16 B + byte copy/zero tails
    payload = b"ANDROID!" + bytes(range(256)) * 64 + b"\x5A\xA5\x11\x22\x33"
    payload = payload[:dl_size]

    mu, state = _setup_uc(blob, mblock_pa=STAGE_PA)
    ret_w0 = _run_evt5(mu, entry, dl_size, payload)

    # T1: LK heap memalign called ONLY once for the 32 B free()-shim header, and
    # [STAGE_VA - 0x10] carries the mirrored (chunk_ptr, chunk_size) pair.
    assert ret_w0 == 1, f"evt_fastboot_boot returned {ret_w0}, expected 1"
    assert state["memalign"] == [(16, 32)], f"unexpected memalign calls: {state['memalign']}"
    hdr_ptr, hdr_sz = struct.unpack("<QQ", mu.mem_read(STAGE_VA - 0x10, 16))
    assert (hdr_ptr, hdr_sz) == (DUMMY_HEAP_CHUNK, DUMMY_HEAP_SIZE), (hex(hdr_ptr), hex(hdr_sz))
    print("[PASS] T1 evt_fastboot_boot uses only a 32 B heap shim and mirrors [stage_va - 0x10]")

    # T2: mblock_alloc + vmm_alloc_physical ABI (stage_size + 0x1000) + payload copy + tail zero-fill.
    assert len(state["mblock_calls"]) == 1, state["mblock_calls"]
    mc = state["mblock_calls"][0]
    assert mc == {
        "size": FB_BOOT_STAGE_MIN + 0x1000,
        "align": 0x1000,
        "limit": 0xFFFF_FFFF_FFFF_FFFF,
        "addr": 0,
        "mapping": 0,
        "name": "fb_boot",
    }, mc
    assert len(state["vmm_calls"]) == 1, state["vmm_calls"]
    vc = state["vmm_calls"][0]
    assert vc == {
        "aspace": VA_KERNEL_ASPACE,
        "name": "fb_boot",
        "size": FB_BOOT_STAGE_MIN + 0x1000,
        "align_log2": 12,
        "paddr": STAGE_PA,
        "vmm_flags": 0,
        "mmu_flags": 0,
    }, vc

    stage_va, stored_dl, stored_cap = struct.unpack("<QQQ", mu.mem_read(ARENA_ADDR + RW_STATE_OFF, 24))
    assert (stage_va, stored_dl, stored_cap) == (STAGE_VA, dl_size, FB_BOOT_STAGE_MIN)
    assert bytes(mu.mem_read(STAGE_VA, dl_size)) == payload
    assert bytes(mu.mem_read(STAGE_VA + dl_size, 0x1000)) == b"\x00" * 0x1000
    assert bytes(mu.mem_read(STAGE_VA + FB_BOOT_STAGE_MIN - 0x1000, 0x1000 - 0x40)) == b"\x00" * (0x1000 - 0x40)
    print("[PASS] T2 mblock_alloc + vmm_alloc_physical staged payload and zero-filled tail")

    # T3: AvbOps->get_preloaded_partition (+0x20) hooked for boot* only.
    pre_fn = struct.unpack("<Q", mu.mem_read(VA_AVB_OPS + 0x20, 8))[0]
    assert ARENA_ADDR <= pre_fn < ARENA_ADDR + len(blob), f"bad AvbOps+0x20 ptr {pre_fn:#x}"

    for part in ("boot_a", "boot_b", "boot"):
        rc, ptr, nbytes = _call_preloaded(mu, pre_fn, part, FB_BOOT_STAGE_MIN)
        assert (rc, ptr, nbytes) == (0, STAGE_VA, FB_BOOT_STAGE_MIN), (part, rc, ptr, nbytes)
    rc, ptr, nbytes = _call_preloaded(mu, pre_fn, "boot_a", 0x1535000)
    assert (rc, ptr, nbytes) == (0, STAGE_VA, 0x1535000)

    # True-red negative controls: non-boot partitions and oversize requests must return NULL.
    for part in ("vendor_boot_a", "vendor_boot_b", "boot_para", "boot_ab", "vbmeta_a", ""):
        rc, ptr, nbytes = _call_preloaded(mu, pre_fn, part, 0x10000)
        assert (rc, ptr, nbytes) == (0, 0, 0), f"negative control failed for {part!r}: {(rc, ptr, nbytes)}"
    rc, ptr, nbytes = _call_preloaded(mu, pre_fn, "boot_a", FB_BOOT_STAGE_MIN + 1)
    assert (rc, ptr, nbytes) == (0, 0, 0), "oversize negative control failed"
    print("[PASS] T3 AvbOps+0x20 returns stage_va for boot* and NULL for vendor_boot_a / oversize")

    # T4: UAF negative control -- clobbering dl_base[0..8] simulates free(download_base).
    mu.mem_write(DL_ADDR, struct.pack("<Q", 0x0800_0018))
    assert bytes(mu.mem_read(STAGE_VA, 8)) == b"ANDROID!"
    ram_read_fn = struct.unpack("<Q", mu.mem_read(BDEV_ADDR + 0x68, 8))[0]
    assert ARENA_ADDR <= ram_read_fn < ARENA_ADDR + len(blob), f"bad bdev->read {ram_read_fn:#x}"

    out_buf = SCRATCH_ADDR + 0x200
    mu.mem_write(out_buf, b"\x00" * 16)
    mu.reg_write(UC_ARM64_REG_SP, STACK_ADDR)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, BDEV_ADDR)
    mu.reg_write(UC_ARM64_REG_X1, out_buf)
    mu.reg_write(UC_ARM64_REG_X2, 0)
    mu.reg_write(UC_ARM64_REG_X3, 8)
    mu.emu_start(ram_read_fn, SENTINEL, count=2000)
    assert bytes(mu.mem_read(out_buf, 8)) == b"ANDROID!"
    print("[PASS] T4 clobbering dl_base does not corrupt stage_va or ram_bdev_read (UAF guard)")

    # T5: mblock_alloc OOM (returns 0) fails closed without touching AvbOps+0x20.
    mu2, state2 = _setup_uc(blob, mblock_pa=0)
    ret_oom = _run_evt5(mu2, entry, dl_size, payload)
    assert ret_oom == 0, f"expected fail-closed 0 on mblock OOM, got {ret_oom}"
    assert state2["memalign"] == []
    assert struct.unpack("<Q", mu2.mem_read(VA_AVB_OPS + 0x20, 8))[0] == 0
    print("[PASS] T5 mblock_alloc OOM fails closed without patching AvbOps+0x20")

    # T6: Bare image gets valid AVB0 + AvbHashDescriptor + AVBf synthesized at
    #     stage_size - 0x2000 and stage_size - 0x40, and ram_bdev_read serves them.
    vb_off = FB_BOOT_STAGE_MIN - 0x2000
    ftr_off = FB_BOOT_STAGE_MIN - 0x40
    vb = bytes(mu.mem_read(STAGE_VA + vb_off, 0x1000))
    ftr = bytes(mu.mem_read(STAGE_VA + ftr_off, 0x40))

    f_magic, f_maj, f_min, f_orig, f_vboff, f_vbsz = struct.unpack(">4sIIQQQ", ftr[:36])
    assert (f_magic, f_maj, f_min, f_orig, f_vboff, f_vbsz) == (
        b"AVBf", 1, 0, dl_size, vb_off, 0x1000
    ), (f_magic, f_maj, f_min, hex(f_orig), hex(f_vboff), hex(f_vbsz))
    assert ftr[36:] == b"\x00" * 28

    (v_magic, v_maj, v_min, auth_sz, aux_sz, alg_type,
     h_off, h_sz, s_off, s_sz, pk_off, pk_sz, pkm_off, pkm_sz,
     d_off, d_sz, rb_idx, v_flags, rb_loc, rel_str, v_res) = struct.unpack(
        ">4sIIQQIQQQQQQQQQQQII48s80s", vb[:256]
    )
    assert (v_magic, v_maj, v_min, auth_sz, aux_sz, alg_type) == (b"AVB0", 1, 0, 0, 0x100, 0)
    assert (h_off, h_sz, s_off, s_sz, pk_off, pk_sz, pkm_off, pkm_sz) == (0,) * 8
    assert (d_off, d_sz, rb_idx, v_flags, rb_loc) == (0, 0xA8, 0, 0, 0)
    assert rel_str == b"\x00" * 48 and v_res == b"\x00" * 80

    desc = vb[0x100 : 0x100 + 0xA8]
    tag, nb, img_sz, halg, pn_len, salt_len, dig_len, h_flags, h_res = struct.unpack(
        ">QQQ32sIIII60s", desc[:0x84]
    )
    assert (tag, nb, img_sz, pn_len, salt_len, dig_len, h_flags) == (2, 0x98, dl_size, 4, 0, 32, 0)
    assert halg == b"sha256" + b"\x00" * 26 and h_res == b"\x00" * 60
    assert desc[0x84:0x88] == b"boot"
    assert desc[0x88:0xA8] == b"\x00" * 32
    assert vb[0x1A8:] == b"\x00" * (0x1000 - 0x1A8)

    # Verify ram_bdev_read serves the synthesized AVBf and AVB0 blocks (offset >= dl_size).
    def _call_ram_read(off: int, length: int) -> bytes:
        mu.mem_write(out_buf, b"\xEE" * length)
        mu.reg_write(UC_ARM64_REG_SP, STACK_ADDR)
        mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
        mu.reg_write(UC_ARM64_REG_X0, BDEV_ADDR)
        mu.reg_write(UC_ARM64_REG_X1, out_buf)
        mu.reg_write(UC_ARM64_REG_X2, off)
        mu.reg_write(UC_ARM64_REG_X3, length)
        mu.emu_start(ram_read_fn, SENTINEL, count=100000)
        return bytes(mu.mem_read(out_buf, length))

    assert _call_ram_read(ftr_off, 0x40) == ftr, "ram_bdev_read failed to serve synthesized AVBf"
    assert _call_ram_read(vb_off, 0x1A8) == vb[:0x1A8], "ram_bdev_read failed to serve synthesized AVB0"
    assert _call_ram_read(FB_BOOT_STAGE_MIN, 16) == b"\x00" * 16, "ram_bdev_read past stage_size must zero"
    print("[PASS] T6 bare image synthesizes valid AVB0 + AVBf served by ram_bdev_read")

    # T7: Image that already has "AVBf" at stage_size - 0x40 is left byte-for-byte untouched.
    mu3, _ = _setup_uc(blob, mblock_pa=STAGE_PA)
    signed_img = bytearray(FB_BOOT_STAGE_MIN)
    signed_img[:8] = b"ANDROID!"
    sentinel_vb = b"\x5A\xA5" * 0x800
    signed_img[vb_off : vb_off + 0x1000] = sentinel_vb
    custom_ftr = struct.pack(">4sIIQQQ", b"AVBf", 1, 0, 0x1535000, 0x1535000, 0x640) + b"\x77" * 28
    signed_img[ftr_off : ftr_off + 0x40] = custom_ftr
    ret_signed = _run_evt5(mu3, entry, len(signed_img), bytes(signed_img))
    assert ret_signed == 1, f"signed image evt5 returned {ret_signed}"
    assert bytes(mu3.mem_read(STAGE_VA + ftr_off, 0x40)) == custom_ftr, "existing AVBf was modified"
    assert bytes(mu3.mem_read(STAGE_VA + vb_off, 0x1000)) == sentinel_vb, "existing tail block was modified"
    print("[PASS] T7 image with existing AVBf footer is preserved byte-for-byte")

    # T8: Oversized bare image (dl_size > stage_size - 0x2000) does not corrupt payload.
    mu4, _ = _setup_uc(blob, mblock_pa=STAGE_PA)
    over_sz = FB_BOOT_STAGE_MIN - 0x1000  # extends past stage_size - 0x2000
    over_img = bytearray(over_sz)
    over_img[:8] = b"ANDROID!"
    guard_bytes = bytes((i * 13 + 7) & 0xFF for i in range(0x1000))
    over_img[vb_off : vb_off + 0x1000] = guard_bytes
    ret_over = _run_evt5(mu4, entry, over_sz, bytes(over_img))
    assert ret_over == 1, f"oversized image evt5 returned {ret_over}"
    assert bytes(mu4.mem_read(STAGE_VA + vb_off, 0x1000)) == guard_bytes, "oversized payload was corrupted"
    assert bytes(mu4.mem_read(STAGE_VA + ftr_off, 4)) == b"\x00\x00\x00\x00", "stray AVBf written on oversize"
    print("[PASS] T8 oversized bare image preserves payload without synthesizing AVBf")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
