// core/reno11_rawboot.S -- LK-side fastboot boot (RAWBOOT) payload for Reno11.
//
// Derived from the hardware-verified UniXNU-PJH110 lk-fastboot-boot work
// (payload-o87.S): the stock "oem ultraflash_en" fastboot command is renamed to
// "boot" and its handler registers this payload. Two image kinds are accepted:
//
//   * ANDROID! header  -> stock android path (load_bootinfo -> mt_boot)
//   * ANDROID! header with name[16] starting "RAWBOOT-"
//        -> remember download_base / kernel_addr / tags_addr / size in G_HDR
//           slots, arm GATE=1, then run the normal mt_boot chain so every
//           mapping exists by the time the handoff call is reached.
//
// At the handoff call site (bin 0x11FF0) p_ho checks GATE; when armed it
// replaces x0 (the handoff pointer) with download_base + 0x800 so the boot
// shim inside the download executes instead of the stock loader image.
//
// The o86/o87 DSI / DISP register experiments and the probe prints from the
// original worklog are intentionally NOT included: they ran on every normal
// Android boot and broke it on this build.
//
// Build (re-link at another cave by changing 0xEC280 in the linker script):
//   aarch64-linux-gnu-as -o p.o core/reno11_rawboot.S
//   printf 'ENTRY(boot_handler)\nSECTIONS { . = 0xEC280; .text { *(.text) *(.rodata*) } }\n' > p.ld
//   aarch64-linux-gnu-ld -T p.ld --defsym=G_BOOTINFO=0x115000 --defsym=G_HDR=0x114000 -o p.elf p.o
//   aarch64-linux-gnu-objcopy -O binary -j .text p.elf p.bin

    .text
    .global boot_handler

    .macro CALLABS tgt
    adrp    x9, \tgt
    add     x9, x9, :lo12:\tgt
    blr     x9
    .endm

    .macro TAILABS tgt
    adrp    x9, \tgt
    add     x9, x9, :lo12:\tgt
    br      x9
    .endm

    .equ F_LOAD_BOOTINFO, 0xE314
    .equ F_VALID,         0xF240
    .equ F_SETIMG,        0xF19C
    .equ F_INFO,          0x98F8
    .equ F_FAIL,          0x9998
    .equ F_MTBOOT,        0x126C0
    .equ F_LOADER,        0x63684
    .equ F_HANDOFF,       0x21FD8
    .equ T_SANITY,        0x1B5F8
    .equ T_SETPROP,       0x6A9B8
    .equ T_BOOTCFG,       0xFF4C

    // parameter block (G_HDR-relative)
    .equ PB_MAGIC,        0x240    // "RBP1" = 0x31504252
    .equ PB_LOAD,         0x248
    .equ PB_ENTRY,        0x250
    .equ PB_DTB,          0x258
    .equ PB_SIZE,         0x260
    .equ PB_DLVA,         0x268
    .equ GATE,            0x1D4

boot_handler:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                 // download_base
    mov     x20, x2                 // download_size
    cbz     x19, fail_img

    // ANDROID! magic
    ldr     x8, [x19]
    movz    x9, #0x4E41
    movk    x9, #0x5244, lsl #16
    movk    x9, #0x494F, lsl #32
    movk    x9, #0x2144, lsl #48
    cmp     x8, x9
    b.ne    fail_img

    // name[16] starts with "RAWBOOT-"
    ldr     x8, [x19, #48]
    movz    x9, #0x4152
    movk    x9, #0x4257, lsl #16
    movk    x9, #0x4F4F, lsl #32
    movk    x9, #0x2D54, lsl #48
    cmp     x8, x9
    b.ne    android_path

    // RAWBOOT: remember parameters only (nothing is copied here)
    ldr     w24, [x19, #8]          // kernel_size -> payload_size
    ldr     w21, [x19, #12]         // kernel_addr -> load_addr
    ldr     w23, [x19, #32]         // tags_addr   -> dtb_addr

    mov     x0, x19
    adrp    x1, cmdname
    add     x1, x1, :lo12:cmdname
    CALLABS F_LOAD_BOOTINFO
    cbnz    w0, fail_hdr
    CALLABS F_VALID
    adrp    x8, G_BOOTINFO
    add     x8, x8, :lo12:G_BOOTINFO
    ldrb    w9, [x8, #0x998]
    cbz     w9, fail_valid
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    CALLABS F_SETIMG

    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    movz    x9, #0x4252
    movk    x9, #0x3150, lsl #16    // "RBP1"
    str     x9,  [x8, #PB_MAGIC]
    str     x21, [x8, #PB_LOAD]
    str     x21, [x8, #PB_ENTRY]
    str     x23, [x8, #PB_DTB]
    str     x24, [x8, #PB_SIZE]
    str     x19, [x8, #PB_DLVA]
    mov     w9, #1
    str     w9,  [x8, #GATE]

    adrp    x0, s_rb
    add     x0, x0, :lo12:s_rb
    CALLABS F_INFO

    // run the stock mt_boot chain so the mappings exist at the handoff point
    CALLABS F_MTBOOT

    adrp    x0, s_ret
    add     x0, x0, :lo12:s_ret
    CALLABS F_FAIL
    b       out

android_path:
    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    str     wzr, [x8, #GATE]
    str     xzr, [x8, #PB_MAGIC]

    mov     x0, x19
    adrp    x1, cmdname
    add     x1, x1, :lo12:cmdname
    CALLABS F_LOAD_BOOTINFO
    cbnz    w0, fail_hdr

    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    mov     w9, #1
    str     w9, [x8, #GATE]

    adrp    x0, str_build
    add     x0, x0, :lo12:str_build
    CALLABS F_INFO
    CALLABS F_MTBOOT
    adrp    x0, str_back
    add     x0, x0, :lo12:str_back
    CALLABS F_FAIL
    b       out
fail_img:
    adrp    x0, str_img
    add     x0, x0, :lo12:str_img
    CALLABS F_FAIL
    b       out
fail_hdr:
    adrp    x0, str_hdr
    add     x0, x0, :lo12:str_hdr
    CALLABS F_FAIL
    b       out
fail_valid:
    adrp    x0, str_vld
    add     x0, x0, :lo12:str_vld
    CALLABS F_FAIL
out:
    ldp     x19, x20, [sp, #16]
    ldp     x21, x22, [sp, #32]
    ldp     x29, x30, [sp], #96
    ret

// ---------------------------------------------------------------------------
// p_ho: handoff hook (replaces the bl at bin 0x11FF0). x0..x4 are the handoff
// arguments. When RAWBOOT armed GATE, redirect x0 to download_base + 0x800;
// otherwise pass everything through untouched.
// ---------------------------------------------------------------------------
    .balign 4
    .global p_ho
p_ho:
    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    ldr     w9, [x8, #GATE]
    cmp     w9, #1
    b.ne    ph_plain
    ldr     x9, [x8, #PB_DLVA]
    cbz     x9, ph_plain
    add     x9, x9, #0x800
    mov     x0, x9
ph_plain:
    TAILABS F_HANDOFF

// ---------------------------------------------------------------------------
// Hooks inside boot_linux_from_storage: when GATE is armed, the sanity check
// and bootconfig builder are skipped (return 0); everything else tail-calls
// the stock function unchanged.
// ---------------------------------------------------------------------------
    .balign 4
    .global load_wrapper
load_wrapper:
    TAILABS F_LOADER

    .balign 4
    .global h1
h1:
    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    ldr     w8, [x8, #GATE]
    cmp     w8, #1
    b.ne    6f
    mov     w0, #0
    ret
6:  TAILABS T_SANITY

    .balign 4
    .global h2
h2:
    TAILABS T_SETPROP

    .balign 4
    .global h3
h3:
    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    ldr     w8, [x8, #GATE]
    cmp     w8, #1
    b.ne    7f
    mov     w0, #0
    ret
7:  TAILABS T_BOOTCFG

    .balign 4
    .global h4
h4:
    TAILABS T_SETPROP

    .balign 4
cmdname:    .asciz "boot"
str_build:  .asciz "BUILD O84 dump-at-pho"
str_img:    .asciz "o80_img"
str_hdr:    .asciz "o80_hdr"
str_vld:    .asciz "o80_vld"
str_back:   .asciz "o80_back"
s_rb:       .asciz "RB rawboot detected"
s_ret:      .asciz "DN o80 returned from mt_boot"
