/*
 * slot_c/include/lk_l1_api.h -- Cross-architecture L1 API table for lk-forge slot modules.
 *
 * Works identically on both:
 *   - ARM64 (aarch64-none-elf): MTK OS4/OS5 LK (64-bit pointers, 208 B frozen table)
 *   - ARMv7 (armv7a-none-eabihf): MTK v5 / 32-bit LK (32-bit pointers, 104 B frozen table)
 *
 * Zero hardcoded platform addresses; every LK primitive is invoked through `api`.
 * The 26-entry `L1ApiTable` binary layout is ABI-frozen to match `core/v24_patches.py`.
 */
#ifndef LK_FORGE_L1_API_H
#define LK_FORGE_L1_API_H

#include <stdint.h>
#include <stddef.h>

#define LK_API_MAGIC_A64       0x0000315650414B4CULL /* "LKAPV1\0\0" */
#define LK_API_MAGIC_A64_MASK  0x0000FFFFFFFFFFFFULL /* low 48-bit magic; high 16 bits = cap_flags */
#define LK_API_MAGIC_A32       0x31414B4CU           /* "LKA1" */

/* Runtime mirror capability bits stored in L1ApiTable.magic bits[63:48] (A64) */
#define LK_CAP_WRITE_GUARD     (1u << 0)

#if defined(__aarch64__)
#define LK_API_MAGIC_NATIVE      ((uintptr_t)LK_API_MAGIC_A64)
#define LK_API_MAGIC_NATIVE_MASK ((uintptr_t)LK_API_MAGIC_A64_MASK)
#elif defined(__arm__)
#define LK_API_MAGIC_NATIVE      ((uintptr_t)LK_API_MAGIC_A32)
#define LK_API_MAGIC_NATIVE_MASK ((uintptr_t)0xFFFFFFFFu)
#else
#define LK_API_MAGIC_NATIVE      ((uintptr_t)LK_API_MAGIC_A64)
#define LK_API_MAGIC_NATIVE_MASK ((uintptr_t)LK_API_MAGIC_A64_MASK)
#endif

/* Standard lk-forge slot event IDs (passed in arg3 / w3 / r3) */
#define EVT_LEGACY_STG1     0u
#define EVT_EARLY_INIT      1u
#define EVT_FASTBOOT_LOGO   2u
#define EVT_FASTBOOT_TICK   3u
#define EVT_BOOT_BANNER     4u
#define EVT_FASTBOOT_BOOT   5u
#define EVT_ISSUE_TICKET    6u
#define EVT_REMOTE_CMD      7u  /* Host USB remote control command */

/* Standard EVT_REMOTE_CMD sub-commands */
#define REMOTE_CMD_PING            1u
#define REMOTE_CMD_RESET_AB_RETRY  2u
#define REMOTE_CMD_STATUS          3u
#define REMOTE_CMD_EXPDB_BASE      0x100u

/* POLICY switch page constants (must match core/policy.py) */
#define POLICY_MAGIC_LE            0x59434C50u /* "PLCY" */
#define POLICY_VERSION_V1          1u
#define POLICY_DEFAULT_OFF         0x7F0000u
#define POLICY_MAX_TICKET          16u

#define POLICY_FLAG_SLOT_EXEC      (1u << 0)
#define POLICY_FLAG_AUTO_BOOT      (1u << 1)
#define POLICY_FLAG_DEBUG_LOG      (1u << 2)
#define POLICY_FLAG_BOOT_BANNER    (1u << 3)
#define POLICY_FLAG_LOCK_BADGE     (1u << 4)
#define POLICY_FLAG_BRAND_LOCKUP   (1u << 5)
#define POLICY_FLAG_MODE_BANNER    (1u << 6)
#define POLICY_FLAG_FBUI_FOOTER    (1u << 7)
#define POLICY_FLAG_FALLBACK_RO    (1u << 8)
#define POLICY_FLAG_PRELOADER_RO   (1u << 9)
#define POLICY_FLAG_UI_CLASSIC     (1u << 10)

/* expdb 2 MiB tail ring constants (must match scripts/diag_expdb.py) */
#define SLOT_EXPDB_RING_OFF        0x7E00000u
#define SLOT_EXPDB_RING_SIZE       0x200000u
#define SLOT_EXPDB_PAGE_SIZE       64u
#define SLOT_EXPDB_MAX_PAGES       (SLOT_EXPDB_RING_SIZE / SLOT_EXPDB_PAGE_SIZE)

/* Cross-architecture EFI1 Mailbox (one-shot PE/COFF .efi handoff to optional UEFI) */
#define EFI1_MAILBOX_MAGIC         0x31494645u /* "EFI1" */

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t efi_pa;
    uint64_t efi_size;
} Efi1Mailbox;

typedef struct {
    uintptr_t dl_base;
    uintptr_t dl_size;
} FastbootBootArgs;

/* 64-byte shared UI_STATE (must match core/v24_patches.py::VA_UI_STATE layout) */
typedef struct {
    uint32_t loaded;        /* +0x00: 0=init, 1=ready, 2=disabled */
    uint32_t sel;           /* +0x04: selected menu index */
    uint32_t dlg_open;      /* +0x08 */
    uint32_t dlg_choice;    /* +0x0C */
    uint32_t last_pwr_seq;  /* +0x10 */
    uint32_t last_vol_up;   /* +0x14 */
    uint32_t last_vol_dn;   /* +0x18 */
    uint32_t drawn;         /* +0x1C */
    uint64_t slot_base;     /* +0x20: 2 MiB-aligned RO+X arena */
    uint64_t slot_entry;    /* +0x28 */
    uint32_t slot_len;      /* +0x30 */
    uint32_t policy_flags;  /* +0x34 */
    uint64_t dputc_cb;      /* +0x38: live dprintf hook (0=off/locked) */
} UiState;

/* 32-byte fail-closed POLICY page (must match core/policy.py) */
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t flags;
    uint32_t active_slot;
    uint32_t boot_ticket;
    uint32_t reserved[2];
    uint32_t crc32;
} PolicyPage;

/* Minimal LK bio bdev_t header subset (verified on both ARM64 & ARMv7 LK lib/bio) */
typedef intptr_t (*bdev_read_fn)(void *bdev, void *buf, int64_t off, size_t len);
typedef intptr_t (*bdev_read_blk_fn)(void *bdev, void *buf, uint32_t blk, uint32_t cnt);

/* Frozen 26-entry L1 API table (208 B on ARM64, 104 B on ARMv7) */
typedef struct {
    uintptr_t magic;                    /* +0x00 (A64: low 48b magic, high 16b cap_flags) / +0x00 (A32) */
    void     (*info)(const char *msg);  /* +0x08 / +0x04 */
    void    *(*bio_open)(const char *label);
    intptr_t (*bio_read)(void *h, void *buf, int64_t off, size_t len);
    void     (*bio_close)(void *h);
    uintptr_t gd_ptr;
    uintptr_t fbbase_ptr;
    void     (*disp_update)(uint32_t x, uint32_t y, uint32_t w, uint32_t h);
    uintptr_t varlist_ptr;
    int      (*key_pressed)(uint32_t code);
    uintptr_t pwr_seq_ptr;
    uintptr_t log_hdr_ptr;
    uintptr_t log_buf_ptr;
    uintptr_t boot_reason_ptr;
    uintptr_t rc_base;
    void     (*mtk_halt)(uint32_t action, uint32_t reason);
    void     (*set_nonrst2)(uint32_t mode);
    intptr_t (*bio_write)(void *h, const void *buf, int64_t off, size_t len);
    uint32_t (*current_time)(void);
    uintptr_t ui_state;
    uintptr_t wdt_base;
    void     (*video_putc)(int ch);
    void     (*video_cls)(void);
    uintptr_t video_ctx;
    void    *(*memalign)(size_t align, size_t size);
    void     (*fastboot_fail)(const char *reason);
} L1ApiTable;

/*
 * Optional backwards-compatible extension descriptor for platform primitives NOT in
 * the frozen 26-entry L1ApiTable (e.g. mblock_alloc, vmm_alloc_physical, avb_ops).
 * Loaders that expose these pass a pointer via an event-specific arg struct; slots
 * must verify `ext_magic == LK_L1_API_EXT_MAGIC && size >= sizeof(L1ApiExtV2)`.
 */
#define LK_L1_API_EXT_MAGIC        0x3258454Cu /* "LEX2" */

typedef struct {
    uint32_t  ext_magic;
    uint32_t  size;
    uintptr_t mblock_alloc;
    uintptr_t vmm_alloc_physical;
    uintptr_t avb_ops;
} L1ApiExtV2;

static inline uint32_t lk_api_cap_flags(const L1ApiTable *api) {
    if (!api) {
        return 0u;
    }
#if defined(__aarch64__)
    return (uint32_t)((uint64_t)api->magic >> 48);
#else
    return 0u;
#endif
}

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(UiState) == 64, "UiState ABI must be exactly 64 bytes");
_Static_assert(sizeof(PolicyPage) == 32, "PolicyPage ABI must be exactly 32 bytes");
_Static_assert(sizeof(L1ApiTable) == 26u * sizeof(uintptr_t), "L1ApiTable must have 26 pointer entries");
#endif

/* Platform-independent slot entry ABI (must be placed at offset 0 via .text.entry) */
uint32_t slot_entry(void *base, uint32_t len, const L1ApiTable *api,
                    uint32_t event, uintptr_t arg);

#endif /* LK_FORGE_L1_API_H */
