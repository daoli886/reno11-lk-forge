<p align="center">
  <img src="./docs/assets/hero-banner.png" alt="LK-Forge — Two-Zone Modular Bootloader Platform for MediaTek LK" width="100%" />
</p>

<p align="center">
  <a href="./README_zh-CN.md">简体中文</a> · <strong>English</strong>
</p>

**LK-Forge** is a two-zone modular bootloader platform for MediaTek Little Kernel (LK). It splits customization into two layers: patch your stock `lk` image once with a minimal mirror shell, and keep boot menus, crash forensics, `fastboot boot`, and custom modules in a separate hot-swappable slot. When you iterate on the UI or add features later, you only update the slot without rebuilding or re-flashing the whole LK image.

> [!CAUTION]
> Modifying bootloader images can brick your device. Always keep an untouched **fallback slot** (recommended default: `lk_b`). **Never flash the fallback slot, never touch `preloader`, and never use `fastbootd` or `--disable-verification`.**

## What You Can Do With It

- **Dual-theme boot menu & live logs**: Switch between the Classic ABL interface and the modern Deep Space Aurora theme right on the device, toggle boot options, watch live LK startup logs, and fall back safely if anything goes wrong.
- **Zero-flash RAM `fastboot boot`**: Boot custom kernels or recovery images straight from RAM through the stock Linux boot chain without overwriting your `boot` partition.
- **One-tap UEFI handoff**: Chainload `.efi` payloads directly from the boot menu or via `fastboot boot` to jump cleanly into a UEFI environment.
- **Automatic `expdb` crash forensics**: Pull and decode `expdb` logs in one command whenever a boot fails, a kernel panics early, or the device falls back, so you diagnose from evidence instead of guessing.
- **Write custom boot modules in plain C**: Use the freestanding C SDK to compile a single C source into both ARM64 and ARMv7 slot modules, with offline emulation on your PC before anything touches hardware.

## UI Preview

<table align="center">
  <tr>
    <td align="center">
      <img src="./docs/assets/ui-classic-abl.png" alt="Classic ABL live hardware framebuffer" height="520" />
    </td>
    <td align="center">
      <img src="./docs/assets/ui-ambient-aurora.png" alt="Deep Space Aurora theme" height="520" />
    </td>
  </tr>
  <tr>
    <td align="center"><sub><strong>Classic ABL</strong> (Live Hardware FB)</sub></td>
    <td align="center"><sub><strong>Deep Space Aurora</strong> (Aurora Theme)</sub></td>
  </tr>
</table>

## Will It Work on My Device?

Three quick checks before you start:

1. **Architecture**: The one-click mirror build and porting wizard target **ARM64 MediaTek LK2** devices. If you are on an older **ARMv7 (32-bit)** device, you can still build cross-arch C slot modules with [`slot_c/`](./docs/SLOT-C-GUIDE.md), though the mirror side requires manual target bring-up.
2. **Ready-made profile vs. porting**: **iQOO Z8 (MT6896)** and **OPPO Reno11 5G (PJH110 / MT6896)** ship with hardware-verified profiles. Other MediaTek ARM64 devices can be brought up step by step with the built-in porting wizard; never flash another device's image onto yours.
3. **Prerequisites**: You need the **stock `lk.img`** matching your current firmware, a Preloader boot policy that can run a modified (or re-signed) LK image, and an untouched A/B fallback slot. See the full checklist in [**Can I Use LK-Forge on My Device?**](./docs/COMPATIBILITY.md).

## OPPO Reno11 5G Port

This repository additionally ports **OPPO Reno11 5G (PJH110, MT6896, firmware 16.0.3.500)**; the profile lives at `profiles/devices/oppo/reno11/fw/pjh110-16.0.3.500.toml` and works against the stock `lk.img` (SHA-256 `16a34e35…`). Build with:

```bash
python scripts/build_reno11.py --stock /path/to/stock/lk.img --out-dir out/reno11
```

- **Layout**: 5 MiB `lk_a` work slot — mirror container (cert2 wrap) → SLTX@0x3B0000 → AMBA asset pack@0x3D0000 → POLICY@0x4F0000.
- **UI**: dual-theme boot menu (Deep Space Aurora modern theme + Classic ABL fallback), volume/power navigation, a 3-second hold on the boot badge, and a `PRODUCT_NAME` row fallback of `k6895v1_64` while fastboot variables are not published yet.
- **Gate**: `smart_fbgate` validates the POLICY (magic/version/CRC32) and consumes `boot_ticket`; with no ticket and `FLAG_AUTO_BOOT` off it stays in fastboot. The stock Orange State warning screen is replaced while the badge screen is kept.
- **Optional RAWBOOT-UEFI**: `python scripts/build_reno11.py --stock <stock lk.img> --out-dir out/reno11 --rawboot-uefi` adds a `fastboot boot` entry that accepts an `ANDROID!` image named `RAWBOOT-UEFI` and hands off to the BootShim at `download_base + 0x800`. It is off by default. This repository integration has been hardware-verified on the phone through cold boot, full-partition readback, stock Android boot and `fastboot boot` into UniXNU UEFI; it touches only the `lk_a` work slot.
- **Current limits**: the slot-menu UEFI handoff and generic Linux/Recovery RAM boot remain fail-closed stubs; the RAWBOOT path above is only for the UEFI-specific payload. Never write `lk_b` and never touch `preloader`.

## Documentation & Guides

Setup commands, architecture internals, and troubleshooting live in six focused guides:

1. [**Can I Use LK-Forge on My Device?**](./docs/COMPATIBILITY.md) — Architecture support, Preloader signature verification, dual-slot safety, and prerequisites.
2. [**How It Works**](./docs/HOW-IT-WORKS.md) — MediaTek boot chain, why zero-cave patching hits a wall, and how the two-zone design solves it.
3. [**Getting Started & Device Porting**](./docs/PORTING.md) — Environment setup, safety rules, 4-step device bring-up, cold-boot verification, and troubleshooting.
4. [**RAM `fastboot boot` & UEFI Handoff**](./docs/FASTBOOT-BOOT.md) — Booting kernels from RAM and chainloading `.efi` payloads without flashing `boot`.
5. [**Cross-Arch C Slot SDK**](./docs/SLOT-C-GUIDE.md) — Frozen 26-entry ABI, 8-event dispatch model, and writing freestanding C11 modules for ARM64 & ARMv7.
6. [**Project Journey**](./docs/JOURNEY.md) — How LK-Forge grew from a few small LK patches into a modular platform, inspired in part by [Kaeru](https://github.com/R0rt1z2/kaeru).

Want to try the offline toolchain on your machine first? Install `requirements.txt` and run a quick local self-check (never touches any device):

```bash
python scripts/port_wizard.py doctor && python verify/run_all.py
```

## License & Disclaimer

Released under the [**GPL-3.0**](./LICENSE) license. Modifying bootloaders is inherently risky; this software is provided "as is", without warranty of any kind. Always keep stock backups and proceed at your own risk.
