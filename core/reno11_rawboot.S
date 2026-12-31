// core/reno11_rawboot.S -- Reno11 LK 的快速启动（RAWBOOT-UEFI）入口。
//
// 机制来自同机同固件已验证的 UniXNU-PJH110 lk-fastboot-boot o87：
//   * 把原厂 "oem ultraflash_en" 命令名改为 "boot"，并把分发表指向这里；
//   * ANDROID! 头且 name[16] 以 "RAWBOOT-" 开头的载荷才进入 RAWBOOT；
//   * 调原厂 load_bootinfo -> valid -> setimg -> mt_boot 建立映射和上下文；
//   * 到原厂 0x11FF0 交棒点，把 x0 改为 download_base + 0x800（BootShim）；
//   * 显示上电写寄存器只对已确认的 RAWBOOT 执行，普通启动完整走原厂路径。
//
// 链接地址 0x1C40，运行时地址是 alias_base + 0x1C40。全部目标用 PC 相对寻址，
// 所以载荷不依赖 GOT、重定位或绝对链接地址。
//
// 重编（LLVM）：
//   clang --target=aarch64-none-elf -c core/reno11_rawboot.S -o rawboot.o
//   ld.lld -T scripts/reno11_rawboot.ld.j2 ...（模板见 scripts/build_reno11_rawboot.py）
//   llvm-objcopy -O binary -j .text rawboot.elf rawboot.bin

    .text
    .global boot_handler

    // 原厂目标由链接脚本 --defsym 定义，直接 PC 相对 bl/b，不依赖重定位。
    .macro CALLABS tgt
    bl      \tgt
    .endm

    .macro TAILABS tgt
    b       \tgt
    .endm

    // G_HDR 相对偏移；0x240..0x270 为原项目已确认空闲的参数区。
    .equ PB_MAGIC,        0x240
    .equ PB_LOAD,         0x248
    .equ PB_ENTRY,        0x250
    .equ PB_DTB,          0x258
    .equ PB_SIZE,         0x260
    .equ PB_DLVA,         0x268
    .equ GATE,            0x1D4

boot_handler:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                 // download_base
    mov     x20, x2                 // download_size

    // 先撤销任何旧的 RAWBOOT 状态；只有完整校验通过后才重新置位。
    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    str     wzr, [x8, #GATE]
    str     xzr, [x8, #PB_MAGIC]
    str     xzr, [x8, #PB_DLVA]
    cbz     x19, fail_img

    ldr     x8, [x19]               // ANDROID!
    movz    x9, #0x4E41
    movk    x9, #0x5244, lsl #16
    movk    x9, #0x494F, lsl #32
    movk    x9, #0x2144, lsl #48
    cmp     x8, x9
    b.ne    fail_img

    ldr     x8, [x19, #48]          // name[0..7] 必须为 "RAWBOOT-"
    movz    x9, #0x4152
    movk    x9, #0x4257, lsl #16
    movk    x9, #0x4F4F, lsl #32
    movk    x9, #0x2D54, lsl #48
    cmp     x8, x9
    b.ne    android_path

    ldr     w24, [x19, #8]          // kernel_size -> payload_size
    ldr     w21, [x19, #12]         // kernel_addr -> load_addr / entry
    ldr     w23, [x19, #32]         // tags_addr -> dtb_addr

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

    // 参数块和门控必须在原厂上下文建立后写入，避免被 bootinfo 初始化覆盖。
    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    movz    w9, #0x4252
    movk    w9, #0x3150, lsl #16    // "RBP1"
    str     w9, [x8, #PB_MAGIC]
    str     x21, [x8, #PB_LOAD]
    str     x21, [x8, #PB_ENTRY]
    str     x23, [x8, #PB_DTB]
    str     x24, [x8, #PB_SIZE]
    str     x19, [x8, #PB_DLVA]
    mov     w9, #1
    str     w9, [x8, #GATE]

    adrp    x0, s_rb
    add     x0, x0, :lo12:s_rb
    CALLABS F_INFO
    CALLABS F_MTBOOT              // 建立映射，随后经原厂 0x11FF0 交棒

    adrp    x0, s_ret
    add     x0, x0, :lo12:s_ret
    CALLABS F_FAIL
    b       out

// 非 RAWBOOT 的 fastboot boot 保持 o87 的上游路径；GATE 始终为 0，
// 因而 h1/h3/p_ho 都不会改写原厂 boot_linux_from_storage 行为。
android_path:
    mov     x0, x19
    adrp    x1, cmdname
    add     x1, x1, :lo12:cmdname
    CALLABS F_LOAD_BOOTINFO
    cbnz    w0, fail_hdr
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
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// ---------------------------------------------------------------------------
// p_ho：替换 bin 0x11FF0 处的 bl。仅当 GATE=1、magic=RBP1 且 DLVA 有效时，
// 把交棒入口 x0 改为下载缓冲内的 BootShim（download_base + 0x800）。
// ---------------------------------------------------------------------------
    .balign 4
    .global p_ho
p_ho:
    adrp    x8, G_HDR
    add     x8, x8, :lo12:G_HDR
    ldr     w9, [x8, #GATE]
    cmp     w9, #1
    b.ne    ph_plain
    ldr     w9, [x8, #PB_MAGIC]
    movz    w10, #0x4252
    movk    w10, #0x3150, lsl #16
    cmp     w9, w10
    b.ne    ph_plain
    ldr     x9, [x8, #PB_DLVA]
    cbz     x9, ph_plain

    // 保留 o87 中 UEFI 亮屏所需的显示上电写；仅限 RAWBOOT 路径。
    movz    x10, #0x1400, lsl #16
    movk    x10, #0xFFFF, lsl #48
    mov     w11, #1
    str     w11, [x10, #0x1A4]
    movz    x11, #0x7010
    movk    x11, #0x1401, lsl #16
    movk    x11, #0xFFFF, lsl #48
    mov     w12, #2
    str     w12, [x11]

    add     x9, x9, #0x800
    mov     x0, x9
ph_plain:
    TAILABS F_HANDOFF

// ---------------------------------------------------------------------------
// boot_linux_from_storage 内的透明钩子：只有完整的 RAWBOOT 状态才跳过
// mblock 完整性检查和 bootconfig 构建；否则逐条尾跳回原厂函数。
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
    ldr     w9, [x8, #GATE]
    cmp     w9, #1
    b.ne    6f
    ldr     w9, [x8, #PB_MAGIC]
    movz    w10, #0x4252
    movk    w10, #0x3150, lsl #16
    cmp     w9, w10
    b.ne    6f
    // o87 在 mblock 检查前同样写显示上电寄存器，确保 UEFI 面板点亮。
    movz    x10, #0x1400, lsl #16
    movk    x10, #0xFFFF, lsl #48
    mov     w11, #1
    str     w11, [x10, #0x1A4]
    movz    x11, #0x7010
    movk    x11, #0x1401, lsl #16
    movk    x11, #0xFFFF, lsl #48
    mov     w12, #2
    str     w12, [x11]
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
    ldr     w9, [x8, #GATE]
    cmp     w9, #1
    b.ne    7f
    ldr     w9, [x8, #PB_MAGIC]
    movz    w10, #0x4252
    movk    w10, #0x3150, lsl #16
    cmp     w9, w10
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
str_build:  .asciz "RB pass"
str_img:    .asciz "RB bad img"
str_hdr:    .asciz "RB bad hdr"
str_vld:    .asciz "RB bad info"
str_back:   .asciz "RB mt returned"
s_rb:       .asciz "RB rawboot"
s_ret:      .asciz "RB rawboot returned"
