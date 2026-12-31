#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Reno11 的 fastboot boot（RAWBOOT-UEFI）静态补丁生成器。

机制取自已真机验证的 UniXNU-PJH110 lk-fastboot-boot o87，并做了两项安全收敛：
  * DSI/DISP 上电写只在完整 RAWBOOT 状态命中时执行，普通启动不写这些寄存器；
  * 普通 ANDROID! 路径不置 GATE，boot_linux_from_storage 内的钩子全部原样透传。

可执行载荷由 core/reno11_rawboot.S 用 LLVM 重编，默认落点是 bin 0x1C40。
原厂在该区间为零；它位于已声明可执行的 loader cave 内，结束地址必须早于
video_printf stub 的 bin 0x1F80。

重编并核对本文件的常量：
    python scripts/build_reno11_rawboot.py --verify
"""
from __future__ import annotations

import struct

RAWBOOT_BASE = 0x1C40
RAWBOOT_LIMIT = 0x1F80
RAWBOOT_SIZE = 713
RAWBOOT_SHA256 = "90d3876f8145fda45cb090cd90e33bdbaa3ea84ad17535baa8e184585d8b62e1"
RAWBOOT_SYMS = {'boot_handler': 0, 'p_ho': 0x174, 'load_wrapper': 0x1D4, 'h1': 0x1D8,
                 'h2': 0x230, 'h3': 0x234, 'h4': 0x268}

RAWBOOT_BLOB_HEX = (
    "fd7bb9a9fd030091f35301a9f55b02a9f76303a9f30301aaf40302aa880800f0080100911fd501b91f2101f91f3501f93308"
    "00b4680240f929c889d28948aaf2e929c9f28928e4f21f0109eb41070054681a40f9492a88d2e94aa8f2e9e9c9f289aae5f2"
    "1f0109ebc1040054780a40b9750e40b9772240b9e00313aa0100009021b03a9194310094e00500355d350094a80800900801"
    "009109616639c9050034e00313aae10313aae20313aa2c350094880800f008010091494a8852092aa672094102b9152501f9"
    "152901f9172d01f9183101f9133501f92900805209d501b90000009000a83b91f41e0094654200940000009000d43b91181f"
    "009419000014e00313aa0100009021b03a9172310094a00100350000009000c43a91e71e00945842009400000090006c3b91"
    "0b1f00940c0000140000009000e43a91071f0094080000140000009000103b91031f00940400001400000090003c3b91ff1e"
    "0094f76343a9f55b42a9f35341a9fd7bc7a8c0035fd6880800f00801009109d541b93f05007161020054094142b94a4a8852"
    "0a2aa6723f010a6bc1010054093541f9890100b40a80a2d2eafffff22b0080524ba501b90b028ed22b80a2f2ebfffff24c00"
    "80526c0100b929012091e00309aa728000141c860114880800f00801009109d541b93f05007121020054094142b94a4a8852"
    "0a2aa6723f010a6b810100540a80a2d2eafffff22b0080524ba501b90b028ed22b80a2f2ebfffff24c0080526c0100b90000"
    "8052c0035fd6e3650014d2a20114880800f00801009109d541b93f05007101010054094142b94a4a88520a2aa6723f010a6b"
    "6100005400008052c0035fd62a380014c4a20114626f6f7400524220706173730052422062616420696d6700524220626164"
    "206864720052422062616420696e666f005242206d742072657475726e656400524220726177626f6f740052422072617762"
    "6f6f742072657475726e656400"
)
RAWBOOT_BLOB = bytes.fromhex(RAWBOOT_BLOB_HEX)
assert len(RAWBOOT_BLOB) == RAWBOOT_SIZE
assert RAWBOOT_BASE + RAWBOOT_SIZE <= RAWBOOT_LIMIT

# 接管 fastboot 命令表的两个原厂补丁点。
RAWB_NAME_OFF = 0xC06DB          # "oem ultraflash_en" -> "boot"（注册 handler）
RAWB_NAME_OLD = b"oem ultraflash_en"
RAWB_NAME_NEW = b"boot" + b"\x00" * (len(RAWB_NAME_OLD) - 4)
RAWB_ADR_OFF = 0xC280            # adr x1, 原 handler -> boot_handler
RAWB_ADR_OLD = bytes.fromhex("e1260010")
RAWBOOT_BL_SITES = (
    # (原厂 BL 所在 bin 偏移, 原指令小端字节, 载荷符号)
    (0x11DCC, "0b260094", "h1"),            # mblock_sanity_check
    (0x11E74, "d1620194", "h2"),            # fdt_setprop，linux,initrd-start #1
    (0x11E84, "32f8ff97", "h3"),            # bootconfig builder
    (0x11EB0, "c2620194", "h4"),            # fdt_setprop，linux,initrd-start #2
    (0x11FF0, "fa3f0094", "p_ho"),          # handoff 调用点
    (0x12708, "df430194", "load_wrapper"),  # storage_image_loader #1
    (0x12720, "d9430194", "load_wrapper"),  # storage_image_loader #2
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
    """返回 RAWBOOT-UEFI 的 10 条镜像补丁：1 个 cave、2 个注册点、7 个钩子。"""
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
