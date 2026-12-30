// 同 kind 蹦床（kaeru §6「值得抄」第 1 条）：站点那条 bl 的目标换成这里，
// 这里保存参数与 lr → 按 flag 决定是否跑模块 → **显式补跑原指令（同 kind）** → 返回。
//
// 占位符由编排器从 profile 填（本文件不含任何机型常量）：
//   {{MODULE_ENTRY_LO}}/{{MODULE_ENTRY_HI}}  模块入口（VA 低 32 位）
//   {{FLAG_VA_LO}}/{{FLAG_VA_HI}}            flag 地址（0 = 未启用）
//   {{FLAG_MAGIC_LO}}/{{FLAG_MAGIC_HI}}      "启用"魔数
//   {{ORIG_TARGET_VA}}                       原 bl 的目标（VA）——补跑用，与站点同 kind
tramp:
    stp x0, x1, [sp, #-0x10]!
    stp x2, x3, [sp, #-0x10]!
    stp x4, x5, [sp, #-0x10]!
    stp x6, x7, [sp, #-0x10]!
    stp x29, x30, [sp, #-0x10]!
    movz x9, #{{FLAG_VA_LO}}
    movk x9, #{{FLAG_VA_HI}}, lsl #16
    movk x9, #0xffff, lsl #48
    ldr w9, [x9]
    movz w10, #{{FLAG_MAGIC_LO}}
    movk w10, #{{FLAG_MAGIC_HI}}, lsl #16
    cmp w9, w10
    b.ne pass
    movz x8, #{{MODULE_ENTRY_LO}}
    movk x8, #{{MODULE_ENTRY_HI}}, lsl #16
    movk x8, #0xffff, lsl #48
    blr x8
pass:
    ldp x29, x30, [sp], #0x10
    ldp x6, x7, [sp], #0x10
    ldp x4, x5, [sp], #0x10
    ldp x2, x3, [sp], #0x10
    ldp x0, x1, [sp], #0x10
    bl #{{ORIG_TARGET_VA}}
    ret
