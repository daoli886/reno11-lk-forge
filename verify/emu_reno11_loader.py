#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_reno11_loader.py -- Unicorn run of the Reno11 early-boot slot loader.

Exercises the emitted ``boot_slot_ui`` early_boot_entry with:
  * stock bio_* RPCs stubbed to serve a synthetic POLICY (at the 5 MiB layout offset)
    and a synthetic SLTX package (header + body) at the SLTX offset;
  * the memalign shim + a stub malloc whose result is 2 MiB-aligned;
  * a synthetic TTBR1_EL1 page table whose L2 block describes the arena, so the
    loader's page-table walk flips the block and reaches the slot_entry dispatch.

Checks: POLICY/SLTX read offsets, CRC verification, arena alignment (2 MiB), page
table block flipped to RO+X (AP[2]=1, PXN/UXN cleared) while G1 stays a table, the
UI_STATE commit and the EVT_EARLY_INIT (x3=1) dispatch with x2 = &api_table.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_TTBR1_EL1,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
)

from core.layout import SlotLayout  # noqa: E402
from core.policy import FLAG_SLOT_EXEC, encode_policy  # noqa: E402
from core.reno11_addrs import RENO11_ALIAS as ALIAS, RENO11_V24  # noqa: E402
from core.reno11_patches import emit_reno11_patches  # noqa: E402
from core.slotfmt import pack_slot_module  # noqa: E402

PL = 0xFFFF0000A0000000
ARENA = 0xFFFF000090000000          # 2 MiB-aligned region returned by our malloc stub
L1_PA = 0x40100000
L2_PA = 0x40200000
L1_VA = 0xFFFF000000000000 + L1_PA
L2_VA = 0xFFFF000000000000 + L2_PA


class LoaderMachine:
    def __init__(self, code: bytes, layout: SlotLayout):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.layout = layout
        self.uc.mem_map(ALIAS, 0x200000, UC_PROT_ALL)
        self.uc.mem_write(ALIAS, code.ljust(0x200000, b"\x00"))
        self.uc.mem_map(0xFFFF000090000000, 0x400000, UC_PROT_ALL)   # arena + low page
        self.uc.mem_map(0xFFFF0000A0000000, 0x10000, UC_PROT_ALL)     # scratch stack
        self.uc.mem_map(L1_VA, 0x1000, UC_PROT_ALL)
        self.uc.mem_map(L2_VA, 0x1000, UC_PROT_ALL)
        self.uc.reg_write(UC_ARM64_REG_SP, PL + 0x8000)
        self.uc.reg_write(UC_ARM64_REG_TTBR1_EL1, L1_PA)
        # Unicorn has no TCR_EL1 register: the `mrs x2, tcr_el1` instruction is
        # intercepted in _hook and replaced by x2 = T1SZ(25) << 16 (starts at L1).
        self.policy = encode_policy(flags=FLAG_SLOT_EXEC, active_slot=0)
        self.body = bytes(0x100)
        self.pkg = pack_slot_module(self.body, entry_off=0)
        self.reads: list[tuple[int, int, int]] = []
        self.slot_calls: list[tuple[int, int, int, int]] = []
        self.drv_ret = 0x1234
        # page table: L1 entry -> L2 table; L2 entry -> block.  The shim returns the
        # 2 MiB-aligned pointer above the raw malloc address, i.e. ARENA + 0x200000.
        l1_idx = ((ARENA + 0x200000) >> 30) & 0x1FF
        l2_idx = ((ARENA + 0x200000) >> 21) & 0x1FF
        self.l1_idx, self.l2_idx = l1_idx, l2_idx
        self.uc.mem_write(L1_VA + l1_idx * 8, struct.pack("<Q", L2_PA | 3))
        self.block_orig = 0x09000000 | 0x1 | (1 << 53) | (1 << 54)  # valid block, UXN/PXN set
        self.uc.mem_write(L2_VA + l2_idx * 8, struct.pack("<Q", self.block_orig))
        self.uc.hook_add(UC_HOOK_CODE, self._hook)
        self.sys_mrs = self._find_sys_mrs(code)
        if "tcr" not in self.sys_mrs or "ttbr1" not in self.sys_mrs:
            raise SystemExit(f"loader emulation: mrs sites not found: {self.sys_mrs}")

    @staticmethod
    def _find_sys_mrs(code: bytes) -> dict[str, int]:
        """Locate the two system-register reads Unicorn does not emulate (it returns 0)."""
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        out: dict[str, int] = {}
        for ins in md.disasm(bytes(code[0x1788:0x1CC0]), ALIAS + 0x1788):
            if ins.mnemonic == "mrs" and "tcr_el1" in ins.op_str:
                out["tcr"] = ins.address
            elif ins.mnemonic == "mrs" and "ttbr1_el1" in ins.op_str:
                out["ttbr1"] = ins.address
        return out

    def _ret(self, uc, value: int | None = None):
        if value is not None:
            uc.reg_write(UC_ARM64_REG_X0, value)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def _hook(self, uc, address, size, _ud):
        if address == self.sys_mrs["tcr"]:
            # loader does `ubfx x2, x2, #16, #6` next: supply T1SZ = 25 (start at L1)
            uc.reg_write(UC_ARM64_REG_X2, 25 << 16)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
            return
        if address == self.sys_mrs["ttbr1"]:
            uc.reg_write(UC_ARM64_REG_X1, L1_PA)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
            return
        v24 = RENO11_V24
        off = address - ALIAS
        if off == v24["BIN_VINIT_ORIG"]:
            self._ret(uc, self.drv_ret)
        elif off == v24["BIN_BIO_OPEN"]:
            self._ret(uc, 0xFFFF0000A0000100)
        elif off == v24["BIN_BIO_READ"]:
            buf = uc.reg_read(UC_ARM64_REG_X1)
            pos = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            self.reads.append((pos, ln, buf))
            if pos == self.layout.policy_off:
                data = self.policy[:ln]
            elif pos == self.layout.slot_off:
                data = self.pkg[:ln]
            elif pos == self.layout.slot_off + 32:
                data = self.pkg[32 : 32 + ln]
            else:
                data = b""
            uc.mem_write(buf, data)
            self._ret(uc, len(data))
        elif off == v24["BIN_BIO_CLOSE"]:
            self._ret(uc)
        elif off == v24["BIN_MEMALIGN"]:
            pass
        elif off == 0x7EE28:
            uc.reg_write(UC_ARM64_REG_X0, ARENA + 0x100)
            self._ret(uc)
        elif address == ARENA + 0x200000:
            self.slot_calls.append(
                (
                    uc.reg_read(UC_ARM64_REG_X0),
                    uc.reg_read(UC_ARM64_REG_X1),
                    uc.reg_read(UC_ARM64_REG_X2),
                    uc.reg_read(UC_ARM64_REG_X3),
                )
            )
            self._ret(uc, 0)

    def run(self) -> int:
        ret = PL + 0x9000
        self.uc.reg_write(UC_ARM64_REG_LR, ret)
        self.uc.emu_start(ALIAS + RENO11_V24["BIN_CAVE"], ret, count=6_000_000)
        return self.uc.reg_read(UC_ARM64_REG_X0)


def main() -> int:
    layout = SlotLayout.for_5mib()
    patches = emit_reno11_patches(work_slot="lk_a", fallback_slot="lk_b", layout=layout)
    code = bytearray(0x200000)
    for spec in patches.values():
        o = int(spec["body_off"])
        b = bytes.fromhex(spec["write_bytes"])
        code[o : o + len(b)] = b
    m = LoaderMachine(bytes(code), layout)
    x0 = m.run()
    ok = True

    # 1) reads hit the 5 MiB layout offsets
    pol = [r for r in m.reads if r[0] == layout.policy_off]
    slc = [r for r in m.reads if r[0] == layout.slot_off]
    body = [r for r in m.reads if r[0] == layout.slot_off + 32]
    good = bool(pol and slc and body)
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] reads: POLICY@0x{layout.policy_off:X}, "
          f"SLTX hdr@0x{layout.slot_off:X}, body@+32")

    # 2) page table: L2 block flipped to RO (AP[2] bit 7), PXN/UXN cleared; L1 still table
    l1 = struct.unpack("<Q", m.uc.mem_read(L1_VA + m.l1_idx * 8, 8))[0]
    l2 = struct.unpack("<Q", m.uc.mem_read(L2_VA + m.l2_idx * 8, 8))[0]
    want = (m.block_orig & ~((1 << 53) | (1 << 54))) | 0x80
    good = l1 == (L2_PA | 3) and l2 == want
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] L2 block 0x{m.block_orig:016X} -> 0x{l2:016X} "
          f"(AP[2]=1, PXN/UXN cleared); L1 entry untouched")

    # 3) slot_entry dispatch with EVT_EARLY_INIT at the arena base
    good = (
        len(m.slot_calls) == 1
        and m.slot_calls[0][0] == ARENA + 0x200000
        and m.slot_calls[0][1] == len(m.body)
        and m.slot_calls[0][2] == ALIAS + RENO11_V24["BIN_API_TBL"]
        and m.slot_calls[0][3] == 1
    )
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] slot_entry(x0=arena, w1=body_len, x2=&api, w3=1): "
          f"{[hex(v) for v in m.slot_calls[0]] if m.slot_calls else None}")

    # 4) UI_STATE committed and drv_video_init return value preserved
    st = RENO11_V24["VA_UI_STATE"]
    loaded, = struct.unpack("<I", m.uc.mem_read(st, 4))
    base, = struct.unpack("<Q", m.uc.mem_read(st + 0x20, 8))
    ent, = struct.unpack("<Q", m.uc.mem_read(st + 0x28, 8))
    ln, = struct.unpack("<I", m.uc.mem_read(st + 0x30, 4))
    good = (loaded == 1 and base == ARENA + 0x200000 and ent == ARENA + 0x200000
            and ln == len(m.body) and x0 == m.drv_ret)
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] UI_STATE loaded=1 base=arena entry=arena len={ln}; "
          f"x0 (drv_video_init ret) preserved={x0 == m.drv_ret}")

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
