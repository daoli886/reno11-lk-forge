#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_pro_parts/fb_boot.py -- EVT_FASTBOOT_BOOT, RAM bdev, AVB preloaded hook, EFI1 mailbox."""
from __future__ import annotations

from core.fbui_pro_parts.symbols import (
    API_BIO_OPEN,
    API_INFO,
    API_MEMALIGN,
    FbuiProSymbols,
    mov64,
)


def emit_fb_boot_stub() -> str:
    """Menu-only build: keep the dispatcher labels but fail closed on boot events.

    Used when the platform symbols for RAM ``fastboot boot`` / AVB / EFI1 are not
    ported yet: EVT_FASTBOOT_BOOT returns 0 (caller runs ``fastboot_fail``) and
    EVT_ISSUE_TICKET is a no-op.  EVT_FASTBOOT_LOGO still claims the screen.
    """
    return """
finish_drawn:
    adr x0, s_pro_drawn
    ldr x9, [x19, #{API_INFO}]
    blr x9
finish_clean:
    mov w0, #0
    b epilogue

evt_fb_logo:
    mov w0, #1
    b epilogue

evt_fastboot_boot:
    b finish_clean

evt_issue_ticket:
    b finish_clean

    .balign 4
s_combo_hit: .asciz "COMBO:TICKET_ISSUED"
    .balign 4
"""


def emit_fb_boot(syms: FbuiProSymbols, work_slot: str) -> str:
    """Emit EVT_FASTBOOT_LOGO, EVT_FASTBOOT_BOOT, RAM bdev, AVB hook, and EVT_ISSUE_TICKET."""
    return f"""
finish_drawn:
    adr x0, s_pro_drawn
    ldr x9, [x19, #{API_INFO}]
    blr x9
finish_clean:
    mov w0, #0
    b epilogue

evt_fb_logo:
    // Tell boot_slot_loader: skip stock vivo fastboot logo (fbui_pro owns screen!)
    mov w0, #1
    b epilogue

// ============================================================================
// EVT_FASTBOOT_BOOT (x3=5): Platform-independent ABL-style `fastboot boot`!
//   Input: x0 = arena_base, x19 = L1 API table, x28 = & (u64 dl_base, u64 dl_size)
//   Returns: w0 = 1 on success (mirror tail-jumps to cmd_continue), 0 on invalid image.
// ============================================================================
evt_fastboot_boot:
    mov x20, x0                        // x20 = arena_base
    cbz x28, fb_boot_fail
    ldp x21, x22, [x28]                // x21 = dl_base, x22 = dl_size
    cmp x22, #0x100
    b.lo fb_boot_fail
    // Check if PE/COFF .efi ("MZ" = 0x5A4D)
    ldrh w8, [x21]
    movz w9, #0x5A4D
    cmp w8, w9
    b.eq fb_boot_efi

    cmp x22, #0x1000
    b.lo fb_boot_fail
    ldr w8, [x21]
    movz w9, #0x4E41                   // "AN"
    movk w9, #0x5244, lsl #16          // "DR"
    cmp w8, w9
    b.ne fb_boot_fail

    // Stage the downloaded boot image into mblock (outside LK's 352 MiB PMM) and
    // map it via vmm_alloc_physical, then hook AvbOps->get_preloaded_partition so
    // AVB skips avb_malloc(96 MiB) for boot_a/boot_b/boot.
    //
    // Why mblock + get_preloaded_partition instead of heap memalign or raw dl_base:
    //   1) fastboot_entry allocates download_base (128 MiB) from LK heap and keeps
    //      it live across cmd_continue -> notify_boot_linux().
    //   2) In avb_slot_verify, boot_a (96 MiB) + vendor_boot_a (128 MiB) + 128 MiB
    //      download_base = 352 MiB == the entire PMM arena -> vendor_boot_a hits
    //      heap_grow(0x8001000) OOM even with zero-copy!
    //   3) Serving boot_a from an mblock buffer via get_preloaded_partition drops
    //      LK heap demand by 96 MiB (leaving ~96 MiB PMM headroom) and avoids UAF
    //      if download_base is freed.
    {mov64('x8', syms.fb_boot_stage_max)}
    cmp x22, x8
    b.hi fb_boot_fail
    add x26, x22, #0xFFF
    and x26, x26, #~0xFFF              // page-aligned dl_size
    {mov64('x8', syms.fb_boot_stage_min)}
    cmp x26, x8
    csel x26, x8, x26, lo              // x26 = stage_size (96..128 MiB, 4 KiB aligned)

    // Reserve 1 extra 4 KiB header page before stage_va so [stage_va - 0x10] is
    // mapped RW while keeping stage_va 4 KiB-aligned.
    add x25, x26, #0x1000              // x25 = alloc_size = stage_size + 0x1000

    // mblock_alloc(size=x25, align=0x1000, limit=-1, addr=0, mapping=0, name="fb_boot")
    mov x0, x25
    mov x1, #0x1000
    mov x2, #-1
    mov x3, xzr
    mov w4, wzr
    adr x5, s_fb_mblock
    {mov64('x9', syms.mblock_alloc)}
    blr x9
    cbz x0, fb_boot_fail
    mov x27, x0                        // x27 = stage_pa (outside LK PMM)

    // vmm_alloc_physical(kernel_aspace, "fb_boot", alloc_size, &va_out, 12, stage_pa, 0, 0)
    str xzr, [sp, #0x60]
    {mov64('x0', syms.kernel_aspace)}
    adr x1, s_fb_mblock
    mov x2, x25
    add x3, sp, #0x60
    mov w4, #12
    mov x5, x27
    mov w6, wzr
    mov w7, wzr
    {mov64('x9', syms.vmm_alloc_physical)}
    blr x9
    cbnz w0, fb_boot_fail
    ldr x23, [sp, #0x60]               // x23 = raw_va
    cbz x23, fb_boot_fail
    add x23, x23, #0x1000              // x23 = stage_va (4 KiB-aligned, header page at -0x1000)

    // Mirror a 32 B real LK miniheap chunk header at [stage_va - 0x10].
    // boot_linux_fdt unconditionally calls free(get_bootimg_load_addr())
    // after decompress_kernel() without checking is_preloaded. LK's free() loads
    // (chunk_ptr, chunk_size) from [x0, #-0x10] and frees chunk_ptr directly, so
    // copying a 32 B memalign chunk header turns free(stage_va) into a clean
    // 32 B miniheap free with zero heap corruption and zero FAR 0x10 fault.
    ldr x8, [x19, #{API_MEMALIGN}]
    cbz x8, fb_boot_fail
    mov x0, #16
    mov x1, #32
    blr x8
    cbz x0, fb_boot_fail
    ldp x8, x9, [x0, #-0x10]
    stp x8, x9, [x23, #-0x10]

    // Copy dl_base[0..dl_size) -> stage_va[0..dl_size) (16 B loop + byte tail)
    mov x8, x21                        // src
    mov x9, x23                        // dst
    lsr x10, x22, #4
    cbz x10, fb_copy_tail
fb_copy_16:
    ldp x11, x12, [x8], #16
    stp x11, x12, [x9], #16
    subs x10, x10, #1
    b.ne fb_copy_16
fb_copy_tail:
    and x10, x22, #15
    cbz x10, fb_zero_init
fb_copy_b:
    ldrb w11, [x8], #1
    strb w11, [x9], #1
    subs x10, x10, #1
    b.ne fb_copy_b

    // Zero-fill stage_va[dl_size..stage_size) so AVB reads past dl_size see clean zeros
fb_zero_init:
    sub x10, x26, x22
    cbz x10, fb_zero_done
fb_zero_head:
    tst x9, #15
    b.eq fb_zero_16_chk
    strb wzr, [x9], #1
    subs x10, x10, #1
    b.ne fb_zero_head
    b fb_zero_done
fb_zero_16_chk:
    lsr x11, x10, #4
    cbz x11, fb_zero_tail
fb_zero_16:
    stp xzr, xzr, [x9], #16
    subs x11, x11, #1
    b.ne fb_zero_16
fb_zero_tail:
    and x10, x10, #15
    cbz x10, fb_zero_done
fb_zero_b:
    strb wzr, [x9], #1
    subs x10, x10, #1
    b.ne fb_zero_b
fb_zero_done:

    // Auto-synthesize a minimal AVB0 + AVBf hash footer for bare boot images
    // (e.g. raw mkbootimg outputs) so libavb's CHAIN_PARTITION verification on
    // boot_a returns a non-NULL slot_data instead of faulting at FAR 0x10.
    // Images that already carry "AVBf" at stage_size - 64 stay untouched, and
    // oversized payloads (dl_size > stage_size - 0x2000) are never overwritten.
    add x8, x23, x26                   // x8 = stage_end = stage_va + stage_size
    sub x9, x8, #0x40                  // x9 = footer_va = stage_end - 64
    ldr w10, [x9]
    movz w11, #0x5641                  // "AV"
    movk w11, #0x6642, lsl #16         // "Bf"
    cmp w10, w11
    b.eq fb_avb_done

    sub x10, x26, #0x2000              // x10 = vbmeta_off = stage_size - 0x2000
    cmp x22, x10
    b.hi fb_avb_done

    // AVB0 header at vbmeta_va = stage_end - 0x2000 (4 KiB, already zero-filled;
    // algorithm_type=0 NONE, flags=0, release_string="" NUL-terminated).
    sub x12, x8, #0x2000               // x12 = vbmeta_va
    movz w11, #0x5641                  // "AV"
    movk w11, #0x3042, lsl #16         // "B0"
    str w11, [x12, #0x00]              // magic = "AVB0"
    mov w11, #1
    rev w11, w11
    str w11, [x12, #0x04]              // required_libavb_version_major = 1 (BE32)
    mov x11, #0x100
    rev x11, x11
    stur x11, [x12, #0x14]             // auxiliary_data_block_size = 0x100 (BE64)
    mov x11, #0xA8
    rev x11, x11
    str x11, [x12, #0x68]              // descriptors_size = 0xA8 (BE64)

    // Single AvbHashDescriptor at vbmeta_va + 0x100 (total 168 B = 0xA8):
    //   tag=2 (HASH), num_bytes_following=0x98 (0x74 + 4 + 0 + 32),
    //   image_size=dl_size, hash_algorithm="sha256", partition_name="boot",
    //   salt_len=0, digest_len=32 (32 zero bytes; tolerated under ALLOW_VERIFICATION_ERROR).
    add x13, x12, #0x100               // x13 = desc_va
    mov x11, #2
    rev x11, x11
    str x11, [x13, #0x00]              // tag = AVB_DESCRIPTOR_TAG_HASH (BE64)
    mov x11, #0x98
    rev x11, x11
    str x11, [x13, #0x08]              // num_bytes_following = 152 (BE64)
    rev x14, x22                       // x14 = be64(dl_size)
    str x14, [x13, #0x10]              // image_size = dl_size (BE64)
    movz x11, #0x6873                  // "sh"
    movk x11, #0x3261, lsl #16         // "a2"
    movk x11, #0x3635, lsl #32         // "56" (NUL-padded)
    str x11, [x13, #0x18]              // hash_algorithm = "sha256"
    mov w11, #4
    rev w11, w11
    str w11, [x13, #0x38]              // partition_name_len = 4 (BE32)
    mov w11, #32
    rev w11, w11
    str w11, [x13, #0x40]              // digest_len = 32 (BE32)
    movz w11, #0x6F62                  // "bo"
    movk w11, #0x746F, lsl #16         // "ot"
    str w11, [x13, #0x84]              // partition_name = "boot"

    // 64 B AVBf footer at footer_va = stage_end - 0x40
    movz w11, #0x5641                  // "AV"
    movk w11, #0x6642, lsl #16         // "Bf"
    str w11, [x9, #0x00]               // magic = "AVBf"
    mov w11, #1
    rev w11, w11
    str w11, [x9, #0x04]               // version_major = 1 (BE32; version_minor = 0)
    stur x14, [x9, #0x0C]              // original_image_size = dl_size (BE64)
    rev x11, x10
    stur x11, [x9, #0x14]              // vbmeta_offset = stage_size - 0x2000 (BE64)
    mov x11, #0x1000
    rev x11, x11
    stur x11, [x9, #0x1C]              // vbmeta_size = 0x1000 (BE64)
fb_avb_done:

    // Persist (stage_va, dl_size, stage_size) into slot exclusive RW area: arena + 0x200100
    add x8, x20, #0x200, lsl #12
    add x8, x8, #0x100
    stp x23, x22, [x8]
    str x26, [x8, #0x10]

    adr x24, ram_bdev_read
    adr x25, ram_bdev_read_block

    // Hook boot_a, boot_b, and boot (A/B + non-A/B universal!)
    adr x0, s_fb_boot_a
    bl fb_boot_hook_part
    adr x0, s_fb_boot_b
    bl fb_boot_hook_part
    adr x0, s_fb_boot_plain
    bl fb_boot_hook_part

    // Hook AvbOps->get_preloaded_partition (+0x20) so load_full_partition skips avb_malloc for boot*
    {mov64('x8', syms.avb_ops)}
    adr x9, avb_get_preloaded_boot
    str x9, [x8, #0x20]

    mov w0, #1
    b fb_boot_ret

// PE/COFF .efi path: stage .efi into isolated RAM, write EFI1 mailbox,
// then load the resident UEFI bootimg from the work slot at 0x800000 into RAM bdev and continue!
fb_boot_efi:
    ldr x8, [x19, #{API_MEMALIGN}]
    cbz x8, fb_boot_fail
    mov x0, #0x1000
    mov x1, x22
    blr x8
    cbz x0, fb_boot_fail
    mov x23, x0                        // x23 = isolated .efi VA
    mov x8, x21
    mov x9, x23
    mov x10, x22
fb_efi_copy:
    ldrb w11, [x8], #1
    strb w11, [x9], #1
    subs x10, x10, #1
    b.ne fb_efi_copy

    // Write EFI1 mailbox @ syms.efi_mailbox_va
    {mov64('x12', syms.efi_mailbox_va)}
    movz w8, #0x4645                   // "EF"
    movk w8, #0x3149, lsl #16          // "I1"
    mov w9, #1
    and x10, x23, #0xFFFFFFFF          // PA = VA & 0xFFFFFFFF (1:1 LK DRAM window)
    stp w8, w9, [x12, #0]
    stp x10, x22, [x12, #8]

    // Reuse the exact same resident UEFI launcher as the `Boot UEFI` menu item!
    bl uefi_launch
    b fb_boot_fail

fb_boot_hook_part:
    stp x29, x30, [sp, #-0x10]!
    ldr x8, [x19, #{API_BIO_OPEN}]
    blr x8
    cbz x0, fb_boot_hook_done
    stp x24, x25, [x0, #0x68]
fb_boot_hook_done:
    ldp x29, x30, [sp], #0x10
    ret

fb_boot_fail:
    mov w0, #0
fb_boot_ret:
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp]
    add sp, sp, #0x340
    ret

// RAM bdev reader (100% PIC: derives arena_base by masking PC down to 2 MiB boundary!)
ram_bdev_read:
    adr x9, ram_bdev_read
    and x9, x9, #~0x1FFFFF             // x9 = 2 MiB-aligned arena_base!
    add x9, x9, #0x200, lsl #12
    add x9, x9, #0x100
    ldr x4, [x9, #0]                   // x4 = stage_va
    ldr x5, [x9, #0x10]                // x5 = stage_size (includes zero tail + synthesized AVB0/AVBf)
    mov x6, #0
ram_r_loop:
    cmp x6, x3
    b.hs ram_r_done
    add x7, x2, x6
    cmp x7, x5
    b.hs ram_r_zero
    ldrb w8, [x4, x7]
    b ram_r_store
ram_r_zero:
    mov w8, #0
ram_r_store:
    strb w8, [x1, x6]
    add x6, x6, #1
    b ram_r_loop
ram_r_done:
    mov x0, x3
    ret

ram_bdev_read_block:
    lsl x2, x2, #12
    lsl x3, x3, #12
    b ram_bdev_read

// AvbIOResult avb_get_preloaded_boot(ops=x0, part=x1, num_bytes=x2, out_ptr=x3, out_bytes=x4)
// Matches exact "boot", "boot_a", or "boot_b"; returns *out_ptr=NULL for all other partitions.
avb_get_preloaded_boot:
    str xzr, [x3]
    str xzr, [x4]
    cbz x1, avb_pre_miss
    ldrb w8, [x1, #0]
    cmp w8, #0x62                      // 'b'
    b.ne avb_pre_miss
    ldrb w8, [x1, #1]
    cmp w8, #0x6F                      // 'o'
    b.ne avb_pre_miss
    ldrb w8, [x1, #2]
    cmp w8, #0x6F                      // 'o'
    b.ne avb_pre_miss
    ldrb w8, [x1, #3]
    cmp w8, #0x74                      // 't'
    b.ne avb_pre_miss
    ldrb w8, [x1, #4]
    cbz w8, avb_pre_hit                // exact "boot"
    cmp w8, #0x5F                      // '_'
    b.ne avb_pre_miss
    ldrb w8, [x1, #5]
    cmp w8, #0x61                      // 'a'
    b.eq avb_pre_chk_nul
    cmp w8, #0x62                      // 'b'
    b.ne avb_pre_miss
avb_pre_chk_nul:
    ldrb w8, [x1, #6]
    cbnz w8, avb_pre_miss              // exact "boot_a" or "boot_b"
avb_pre_hit:
    adr x9, avb_get_preloaded_boot
    and x9, x9, #~0x1FFFFF             // x9 = 2 MiB-aligned arena_base
    add x9, x9, #0x200, lsl #12
    add x9, x9, #0x100
    ldr x10, [x9, #0]                  // x10 = stage_va
    ldr x11, [x9, #0x10]               // x11 = stage_cap
    cbz x10, avb_pre_miss
    cmp x2, x11
    b.hi avb_pre_miss
    str x10, [x3]
    str x2, [x4]
avb_pre_miss:
    mov w0, #0                         // AVB_IO_RESULT_OK
    ret

s_fb_boot_a:     .asciz "boot_a"
s_fb_boot_b:     .asciz "boot_b"
s_fb_boot_plain: .asciz "boot"
s_fb_mblock:     .asciz "fb_boot"
s_fb_uefi_part:  .asciz "{work_slot}"
s_combo_hit:     .asciz "COMBO:TICKET_ISSUED"
    .balign 4

evt_issue_ticket:
    // Called by reboot-fastboot / reboot-recovery mirror hook before halt
    bl issue_boot_ticket
    b finish_clean
"""
