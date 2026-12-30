# The Story Behind LK-Forge

**Language:** [简体中文](./JOURNEY_zh-CN.md)

---

Honestly, the whole thing started for a very simple reason: I just wanted device debugging to be more convenient, without being tied down at every turn by the rigid framework the vendor left behind.

## Where it started: a few "small" tweaks

At first, I was only trying to make small changes inside the LK container. For example, registering a `boot` command so stock LK would support `fastboot boot` for temporarily booting images while I debugged UEFI (inspired by the public `z8-uefi` repository).

Once that worked, my appetite grew. I started trying to add more fastboot extensions — partition readback (`fetch`), log dumping, diagnostics, and more.

The idea was great, but reality hit fast.

Relying purely on the cramped zero caves inside the LK sub-container simply couldn't hold everything I wanted to build. Every new feature meant fighting other patches for space, and every small change meant repacking, re-hashing, and re-flashing the entire LK image. It stopped feeling like building a platform and started feeling like carving on the head of a pin.

So I changed direction: there was plenty of empty space sitting at the tail of the `lk` partition. Why not use it, and embed features as optional modules that can be swapped and managed cleanly?

## Kaeru, and that OPPO A59s

Following that thought, it was impossible not to think of **Kaeru**.

Kaeru had already done something like this with its stage2 capability, hooking custom code into MediaTek's LK boot flow. The catch was that it targeted older ARMv7 MTK v5 LK devices. For ARM64 v6, nobody seemed to have decided to build a **generic, modular, easy-to-port, and genuinely powerful** LK extender.

Those three ideals — generic, modular, easy to port — happened to be the exact things I cared about most. Once the idea took hold, I couldn't let it go. I wanted to actually land this project and make it as capable as Kaeru, or even push it further.

I am deeply grateful to Roger ([`@R0rt1z2`](https://github.com/R0rt1z2)) and [Kaeru](https://github.com/R0rt1z2/kaeru) for the architectural inspiration. Earlier, when I was trying to restore the stripped-out fastboot entry on an **OPPO A59s**, Roger personally helped me adapt Kaeru for it. I still remember the rush of watching a crippled phone gradually become whole again in my hands — that feeling is hard to beat.

Even back then, I had a quiet feeling that one day I wanted to build something that could give people that same sense of satisfaction.

## The rough patch: hallucinations, late nights, and rework

Once the project officially kicked off, I started wondering how far it could really go: a custom boot UI, native bitmap font rendering, a resident menu, live early boot logs, crash diagnostics... ideas kept piling up.

For some of the early extensions and verification, I worked with DeepSeek (the `flash-1017` model at the time). It helped get local pieces moving and managed to get the FB UI drawing on screen. But as soon as things moved into command registration, module loading, and the larger underlying architecture for generic porting and overall management, it struggled badly with losing focus and hallucinating.

For a while, the project stalled. Fix one end and the other broke. Even the build scripts were lying to me — feeding a mismatched device layout still exited `0`, and skipped checks were counted as passes.

Real hardware had plenty of surprises too:
- Right after getting the menu on screen, I tried using the power key to confirm a selection. Stock fastboot wired that key straight to shutdown, so one press sent the whole screen black. I had to patch the action table to make it just count presses instead.
- When adding watchdog protection to `mtk_halt`, the first T1 trampoline turned out to hurt after SWRST and stalled reboots, so I had to tear it out and keep a unified T2 path.
- Misreading one offset in `ram_console` made the safety gate block normal soft reboots.
- Over on the UEFI side, a rebuilt image crashed inside `SimpleInitMain`'s `free()` because a null check had been dropped.

There were no shortcuts — just trying, failing, pulling `expdb` logs, and several sleepless nights turning every check into a gate that actually fails when something is wrong, and running real bytes through Unicorn before touching the phone. Little by little, the project got back on track.

## The two-zone breakthrough and the name "LK-Forge"

The real "aha" moment came when v2.4 finally closed the loop on the two-zone design.

Before that, slot code still had to be staged from a PC via `fastboot stage`. Starting with v2.4, the mirror loader verifies `POLICY` and `SLTX` by itself right after `drv_video_init()`, carves out a 2 MiB `RO+X` arena plus 64 KiB of exclusive scratch RAM, and dispatches early logs, the boot logo, key ticks, and `fastboot boot` to the slot as events.

That was when the architecture finally matched what I had in my head: **the mirror is the mould, signed once and frozen; the slot is the forged part, swappable anytime.**

I decided to name it **LK-Forge** and designed its logo — a hammer striking a chip. The meaning is simple: take a rigid stock LK as raw metal, and forge it into what you actually need.

After that, I pulled out the `lk_b` hardcoding I had left in for convenience and made `[slot_policy]` something every porter declares in their own profile (with `lk_b` fallback and `lk_a` work as the default recommendation). I also got `slot_c/` compiling a single freestanding C source into both ARM64 and ARMv7 slot modules.

## Where it is now

Today, it has grown into the shape I used to imagine.

Adding a new feature, tweaking the menu, or wiring up a new boot flow is effortless now — no more re-signing LK over and over, just update the payload sitting in the empty tail of the partition.

Looking back, it is still hard to believe that an LK which could only follow vendor rules can now run so freely and flexibly, ready for whatever you want to build on it...

That is the greatest charm of this project. :)

---

*If you want the technical details or want to bring up another device, see the [porting guide](./PORTING.md) or [How It Works](./HOW-IT-WORKS.md).*
