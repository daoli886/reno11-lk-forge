#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/reno11_rawboot.py -- LK-side ``fastboot boot`` (RAWBOOT) payload for Reno11.

Ported from the hardware-verified UniXNU-PJH110 ``lk-fastboot-boot`` work
(``lk-v2-o87.img``): the stock fastboot handler becomes our RAWBOOT handler,
which boots a downloaded RAWBOOT- image through the stock
``load_bootinfo -> mt_boot -> handoff`` chain while normal ANDROID! images keep
the original path.

Only the fastboot-boot logic is kept: the o86/o87 DSI/DISP register experiments
and probe prints were removed because they ran on every normal boot and broke it.

The payload is position-independent inside the LK image: all absolute targets
are bin offsets resolved as ``ALIAS + offset`` at run time, so the same source
(``core/reno11_rawboot.S``) re-links cleanly at another code cave.  Here it
lives at bin 0x1C40 (753 B inside the free zero run
0xEC280..0xED002, unreferenced by stock).

Regenerate (needs aarch64-linux-gnu-as/ld/objcopy on the host):

    aarch64-linux-gnu-as -o p.o core/reno11_rawboot.S
    printf 'ENTRY(boot_handler)\nSECTIONS { . = 0x1C40; .text { *(.text) *(.rodata*) } }\n' > p.ld
    aarch64-linux-gnu-ld -T p.ld --defsym=G_BOOTINFO=0x115000 --defsym=G_HDR=0x114000 -o p.elf p.o
    aarch64-linux-gnu-objcopy -O binary -j .text p.elf p.bin

The committed blob below is exactly that output.
"""
from __future__ import annotations

import struct

RAWBOOT_BASE = 0x1c40
RAWBOOT_SIZE = 753
RAWBOOT_SYMS = {'boot_handler': 0, 'p_ho': 480, 'load_wrapper': 528, 'h1': 540, 'h2': 580, 'h3': 592, 'h4': 632}

RAWBOOT_BLOB_HEX = (
    "fd7bbaa9fd030091f35301a9f55b02a9f30301aaf40302aab30b00b4680240f929c889d28948aaf2e929c9f28928e4f2"
    "1f0109ebc10a0054681a40f9492a88d2e94aa8f2e9e9c9f289aae5f21f0109eb41060054780a40b9750e40b9772240b9"
    "e00313aa0100009021103b91690000b029510c9120013fd660090035690000d02901099120013fd6a808009008010091"
    "0961663949090034e00313aae10313aae20313aa690000d02971069120013fd6880800f008010091494a88d2092aa6f2"
    "092101f9152501f9152901f9172d01f9183101f9133501f92900805209d501b90000009000003c914900009029e12391"
    "20013fd6890000b029011b9120013fd60000009000503c91490000902961269120013fd62f000014880800f008010091"
    "1fd501b91f2101f9e00313aa0100009021103b91690000b029510c9120013fd620030035880800f00801009129008052"
    "09d501b90000009000243b914900009029e1239120013fd6890000b029011b9120013fd60000009000dc3b9149000090"
    "2961269120013fd61200001400000090007c3b91490000902961269120013fd60c00001400000090009c3b9149000090"
    "2961269120013fd6060000140000009000bc3b91490000902961269120013fd6f35341a9f55b42a9fd7bc6a8c0035fd6"
    "880800f00801009109d541b93f050071a1000054093541f9690000b429012091e00309aa0901009029613f9120011fd6"
    "090300d029111a9120011fd6880800f00801009108d541b91f0500716100005400008052c0035fd6c90000d029e11791"
    "20011fd6490300b029e1269120011fd6880800f00801009108d541b91f0500716100005400008052c0035fd6690000d0"
    "29313d9120011fd6490300b029e1269120011fd6626f6f74004255494c44204f38342064756d702d61742d70686f006f"
    "38305f696d67006f38305f686472006f38305f766c64006f38305f6261636b00524220726177626f6f74206465746563"
    "74656400444e206f38302072657475726e65642066726f6d206d745f626f6f7400"
)
RAWBOOT_BLOB = bytes.fromhex(RAWBOOT_BLOB_HEX)

# Stock sites redirected into the payload.
RAWB_NAME_OFF = 0xC06DB          # "oem ultraflash_en" -> "boot" (registers the handler)
RAWB_NAME_OLD = b"oem ultraflash_en"
RAWB_NAME_NEW = b"boot" + b"\x00" * (len(RAWB_NAME_OLD) - 4)
RAWB_ADR_OFF = 0xC280            # adr x1, 0xC75C (cmd table entry) -> boot_handler
RAWB_ADR_OLD = bytes.fromhex("e1260010")
RAWBOOT_BL_SITES = (
    # body_off, stock word (hex le), payload symbol
    (0x11DCC, "0b260094", "h1"),            # mblock_sanity_check -> gate skip
    (0x11E74, "d1620194", "h2"),            # fdt_setprop (linux,initrd-start) #1
    (0x11E84, "32f8ff97", "h3"),            # bootconfig builder (0xFF4C)
    (0x11EB0, "c2620194", "h4"),            # fdt_setprop (linux,initrd-start) #2
    (0x11FF0, "fa3f0094", "p_ho"),          # handoff call -> RAWBOOT trampoline
    (0x12708, "df430194", "load_wrapper"),  # storage_image_loader call #1
    (0x12720, "d9430194", "load_wrapper"),  # storage_image_loader call #2
)


def _enc_bl(at: int, tgt: int) -> int:
    off = (tgt - at) >> 2
    assert -(1 << 25) <= off < (1 << 25)
    return 0x94000000 | (off & 0x03FFFFFF)


def _enc_adr(rd: int, at: int, tgt: int) -> int:
    imm = tgt - at
    assert -(1 << 20) <= imm < (1 << 20)
    u = imm & 0x1FFFFF
    return 0x10000000 | ((u & 3) << 29) | (((u >> 2) & 0x7FFFF) << 5) | (rd & 31)


def emit_rawboot_patches() -> dict[str, dict]:
    """Return ``{name: patch_spec}`` applying the RAWBOOT fastboot-boot handler."""
    out: dict[str, dict] = {}

    out["rawboot_payload_0x1C40"] = {
        "body_off": RAWBOOT_BASE,
        "file": RAWBOOT_BASE + 0x200,
        "expect_bytes": "00" * RAWBOOT_SIZE,
        "write_bytes": RAWBOOT_BLOB.hex(),
        "kind": "cave",
    }
    out["rawboot_cmdname_0xC06DB"] = {
        "body_off": RAWB_NAME_OFF,
        "file": RAWB_NAME_OFF + 0x200,
        "expect_bytes": RAWB_NAME_OLD.hex(),
        "write_bytes": RAWB_NAME_NEW.hex(),
        "kind": "patch",
    }
    out["rawboot_adr_0xC280"] = {
        "body_off": RAWB_ADR_OFF,
        "file": RAWB_ADR_OFF + 0x200,
        "expect_bytes": RAWB_ADR_OLD.hex(),
        "write_bytes": struct.pack("<I", _enc_adr(1, RAWB_ADR_OFF, RAWBOOT_BASE + RAWBOOT_SYMS["boot_handler"])).hex(),
        "kind": "patch",
    }
    for off, stock_word, sym in RAWBOOT_BL_SITES:
        tgt = RAWBOOT_BASE + RAWBOOT_SYMS[sym]
        out[f"rawboot_bl_{off:#x}_{sym}"] = {
            "body_off": off,
            "file": off + 0x200,
            "expect_bytes": stock_word,
            "write_bytes": struct.pack("<I", _enc_bl(off, tgt)).hex(),
            "kind": "patch",
        }
    return out
