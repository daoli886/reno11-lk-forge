#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/forge_remote.py -- Cross-architecture (ARM64 + ARMv7) bilingual USB remote panel for lk-forge.

Zero third-party dependencies (Python stdlib only). Supports full zh-CN / en-US i18n,
live fastboot status dashboard, phone LK screen canvas preview, PLLK log highlights,
and one-click `fastboot boot` (.img / .efi).

Usage:
  python scripts/forge_remote.py status                   # Query slot/retry/version over fastboot
  python scripts/forge_remote.py boot <boot.img|app.efi>  # Detect ANDROID!/MZ & run `fastboot boot`
  python scripts/forge_remote.py pllk-log                 # Pull live `oem dump_pllk_log` key summary
  python scripts/forge_remote.py --web [--port 8765]      # Launch bilingual Web remote UI
  python scripts/forge_remote.py --self-test              # Offline unit self-test (no device needed)
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from core.paths import resolve_fastboot


def find_fastboot(explicit: str | None = None) -> str:
    fb, err = resolve_fastboot(explicit)
    if fb is None:
        raise FileNotFoundError(err)
    return str(fb)


def run_fb(
    args: list[str],
    serial: str | None = None,
    timeout: int = 30,
    fastboot: str | None = None,
) -> tuple[int, str]:
    fb, err = resolve_fastboot(fastboot)
    if fb is None:
        return 2, f"ERROR: {err}"
    cmd = [str(fb)]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except OSError as exc:
        return 2, f"ERROR: failed to execute fastboot ({fb}): {exc}"
    out = (r.stdout or "") + (r.stderr or "")
    return r.returncode, out.strip()


def detect_boot_payload(path: Path) -> str:
    head = path.read_bytes()[:8]
    if head[:8] == b"ANDROID!":
        return "ANDROID_BOOTIMG"
    if head[:2] == b"MZ":
        return "PE_COFF_EFI"
    if head[:8] == b"RAWBOOT!":
        return "RAWBOOT_CONTAINER"
    return "UNKNOWN"


def parse_pllk_highlights(raw: str) -> list[str]:
    joined = "".join(ln[13:] if ln.startswith("(bootloader) ") else ln for ln in raw.splitlines())
    keys = [
        "rst from:",
        "Current boot:",
        "ab_suffix:",
        "boot_success",
        "AVB: avb_ret",
        "booting linux",
        "Notify enter fastboot",
        "Notify boot linux",
        "data fault:",
        "DDR RESERVE Success",
    ]
    hits = []
    for k in keys:
        idx = joined.find(k)
        if idx >= 0:
            snippet = joined[max(0, idx - 12) : idx + 84].replace("\r", " ").replace("\n", " ")
            hits.append(f"{k:22s} | {snippet}")
    return hits


def query_status(serial: str | None = None, fastboot: str | None = None) -> dict:
    fb, err = resolve_fastboot(fastboot)
    if fb is None:
        raise FileNotFoundError(err)
    keys = [
        "version",
        "product",
        "is-userspace",
        "current-slot",
        "slot-retry-count:a",
        "slot-retry-count:b",
        "slot-unbootable:a",
        "slot-unbootable:b",
        "slot-successful:a",
        "slot-successful:b",
    ]
    res: dict[str, str] = {}
    for k in keys:
        rc, out = run_fb(["getvar", k], serial=serial, timeout=5, fastboot=str(fb))
        val = ""
        for ln in out.splitlines():
            if ln.startswith(f"{k}:"):
                val = ln.split(":", 1)[1].strip()
                break
        res[k] = val if rc == 0 else f"(err:{rc})"
    return res


WEB_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>lk-forge Console</title>
<style>
  :root {
    --bg: #0b1120; --panel: #111827; --border: #1f2937; --text: #e5e7eb;
    --muted: #9ca3af; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --err: #ef4444;
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,Segoe UI,sans-serif; }
  header { display:flex; justify-content:space-between; align-items:center; padding:14px 24px; border-bottom:1px solid var(--border); background:#0f172a; }
  header h1 { margin:0; font-size:18px; color:var(--accent); letter-spacing:0.5px; }
  .sub { font-size:12px; color:var(--muted); }
  .lang-btn { background:#1e293b; color:var(--text); border:1px solid #334155; border-radius:6px; padding:6px 12px; cursor:pointer; font-size:12px; }
  .layout { display:grid; grid-template-columns:300px 1fr; gap:18px; padding:18px 24px; max-width:1280px; margin:0 auto; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; }
  .card h2 { margin:0 0 12px; font-size:14px; color:#cbd5e1; font-weight:600; }
  .phone-frame { width:260px; height:520px; margin:0 auto; border:3px solid #334155; border-radius:28px; background:#020617; padding:10px; display:flex; flex-direction:column; align-items:center; justify-content:center; }
  canvas { width:100%; height:100%; border-radius:18px; background:#000; }
  .grid-kv { display:grid; grid-template-columns:repeat(auto-fill,minmax(170px,1fr)); gap:10px; }
  .kv { background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:10px 12px; }
  .kv .k { font-size:11px; color:var(--muted); }
  .kv .v { font-size:15px; font-weight:600; margin-top:4px; font-family:ui-monospace,Consolas,monospace; color:var(--accent); }
  .btn-row { display:flex; flex-wrap:wrap; gap:8px; }
  button.act { background:#0284c7; color:#fff; border:0; border-radius:8px; padding:9px 14px; cursor:pointer; font-size:13px; font-weight:500; }
  button.act:hover { background:#0369a1; }
  button.act.ok { background:#16a34a; }
  button.act.warn { background:#d97706; }
  .boot-row { display:flex; gap:8px; }
  input[type=text] { flex:1; background:#0f172a; color:var(--text); border:1px solid #334155; border-radius:8px; padding:9px 12px; font-family:ui-monospace,Consolas,monospace; font-size:13px; }
  pre { margin:0; background:#020617; color:#86efac; border:1px solid var(--border); border-radius:8px; padding:12px; font-family:ui-monospace,Consolas,monospace; font-size:12px; line-height:1.5; max-height:280px; overflow:auto; }
</style>
</head>
<body>
<header>
  <div>
    <h1>lk-forge <span id="t_title">USB Console</span></h1>
    <div class="sub" id="t_sub">ARM64 + ARMv7 Cross-Architecture Fastboot &amp; Slot Controller</div>
  </div>
  <button class="lang-btn" onclick="toggleLang()" id="t_lang">EN / 中文</button>
</header>
<div class="layout">
  <div>
    <div class="card">
      <h2 id="t_screen">Device Screen Preview</h2>
      <div class="phone-frame"><canvas id="scr" width="240" height="500"></canvas></div>
    </div>
  </div>
  <div>
    <div class="card">
      <h2 id="t_status">Live Device Status</h2>
      <div class="grid-kv" id="kv_grid"></div>
    </div>
    <div class="card">
      <h2 id="t_actions">Quick Actions</h2>
      <div class="btn-row">
        <button class="act" onclick="refreshStatus()" id="b_ref">Refresh Status</button>
        <button class="act ok" onclick="runCmd('continue')" id="b_cont">Continue Boot</button>
        <button class="act" onclick="runCmd('reboot-bootloader')" id="b_bl">Reboot Bootloader</button>
        <button class="act" onclick="runCmd('reboot-recovery')" id="b_rec">Reboot Recovery</button>
        <button class="act" onclick="runCmd('reboot-fastboot')" id="b_fbd">Reboot FastbootD</button>
        <button class="act warn" onclick="pullPllk()" id="b_pllk">Pull PLLK Log</button>
      </div>
    </div>
    <div class="card">
      <h2 id="t_boot">Temporary fastboot boot (.img / .efi)</h2>
      <div class="boot-row">
        <input type="text" id="bootpath" placeholder="C:\\path\\to\\boot.img or app.efi"/>
        <button class="act ok" onclick="doBoot()" id="b_boot">Boot</button>
      </div>
    </div>
    <div class="card">
      <h2 id="t_console">Console Output</h2>
      <pre id="out">Ready.</pre>
    </div>
  </div>
</div>
<script>
const I18N = {
  zh: {
    t_title: "USB 调试控制台",
    t_sub: "跨架构（ARM64 + ARMv7）Fastboot 与槽区控制面板",
    t_screen: "设备 LK 屏幕状态预览",
    t_status: "实时设备状态",
    t_actions: "快捷操作",
    t_boot: "临时内存引导 fastboot boot（支持 .img 与 .efi）",
    t_console: "终端输出",
    b_ref: "刷新状态", b_cont: "继续启动系统", b_bl: "重启到 Bootloader",
    b_rec: "重启到 Recovery", b_fbd: "重启到 FastbootD", b_pllk: "拉取实时 PLLK 日志", b_boot: "立即引导",
    scr_title: "LK-FORGE READY", scr_hint: "Slot & Mode Sync"
  },
  en: {
    t_title: "USB Console",
    t_sub: "ARM64 + ARMv7 Cross-Architecture Fastboot & Slot Controller",
    t_screen: "Device Screen Preview",
    t_status: "Live Device Status",
    t_actions: "Quick Actions",
    t_boot: "Temporary fastboot boot (.img / .efi)",
    t_console: "Console Output",
    b_ref: "Refresh Status", b_cont: "Continue Boot", b_bl: "Reboot Bootloader",
    b_rec: "Reboot Recovery", b_fbd: "Reboot FastbootD", b_pllk: "Pull PLLK Log", b_boot: "Boot",
    scr_title: "LK-FORGE READY", scr_hint: "Slot & Mode Sync"
  }
};
let lang = (navigator.language || "").toLowerCase().startsWith("zh") ? "zh" : "en";
function applyLang() {
  const d = I18N[lang];
  for (const [k, v] of Object.entries(d)) {
    const el = document.getElementById(k);
    if (el) el.textContent = v;
  }
}
function toggleLang() { lang = (lang === "zh") ? "en" : "zh"; applyLang(); drawPreview(lastStatus); }

let lastStatus = {};
function drawPreview(st) {
  const c = document.getElementById("scr");
  const ctx = c.getContext("2d");
  ctx.fillStyle = "#020617"; ctx.fillRect(0, 0, c.width, c.height);
  ctx.fillStyle = "#22c55e"; ctx.font = "bold 18px monospace";
  ctx.fillText("START", 20, 64);
  ctx.strokeStyle = "#38bdf8"; ctx.strokeRect(14, 38, 212, 38);
  ctx.fillStyle = "#38bdf8"; ctx.font = "12px monospace";
  ctx.fillText(I18N[lang].scr_title, 20, 120);
  ctx.fillStyle = "#94a3b8"; ctx.font = "11px monospace";
  const rows = [
    "PRODUCT : " + (st["product"] || "-"),
    "VERSION : " + (st["version"] || "-"),
    "SLOT    : " + (st["current-slot"] || "-"),
    "RETRY A : " + (st["slot-retry-count:a"] || "-"),
    "RETRY B : " + (st["slot-retry-count:b"] || "-"),
    "SUCC  A : " + (st["slot-successful:a"] || "-")
  ];
  rows.forEach((r, i) => ctx.fillText(r, 20, 160 + i * 24));
  ctx.fillStyle = "#475569"; ctx.fillText(I18N[lang].scr_hint, 20, 470);
}
async function refreshStatus() {
  const r = await fetch("/api/status");
  const txt = await r.text();
  document.getElementById("out").textContent = txt;
  try {
    lastStatus = JSON.parse(txt);
    const grid = document.getElementById("kv_grid");
    grid.innerHTML = "";
    for (const [k, v] of Object.entries(lastStatus)) {
      grid.innerHTML += `<div class="kv"><div class="k">${k}</div><div class="v">${v || "-"}</div></div>`;
    }
    drawPreview(lastStatus);
  } catch (e) {}
}
async function runCmd(op) {
  document.getElementById("out").textContent = "Running " + op + " ...";
  const r = await fetch("/api/cmd?op=" + encodeURIComponent(op));
  document.getElementById("out").textContent = await r.text();
}
async function pullPllk() {
  document.getElementById("out").textContent = "Pulling PLLK log ...";
  const r = await fetch("/api/pllk");
  document.getElementById("out").textContent = await r.text();
}
async function doBoot() {
  const p = document.getElementById("bootpath").value.trim();
  if (!p) return;
  document.getElementById("out").textContent = "Booting " + p + " ...";
  const r = await fetch("/api/boot?path=" + encodeURIComponent(p));
  document.getElementById("out").textContent = await r.text();
}
applyLang();
refreshStatus();
</script>
</body>
</html>
"""


def make_handler(serial: str | None, fastboot: str | None = None):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: str, ctype: str = "text/plain; charset=utf-8"):
            b = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):  # noqa: N802
            from urllib.parse import parse_qs, urlparse
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            if u.path == "/":
                self._send(200, WEB_HTML, "text/html; charset=utf-8")
            elif u.path == "/api/status":
                try:
                    self._send(200, json.dumps(query_status(serial, fastboot=fastboot), indent=2))
                except FileNotFoundError as exc:
                    self._send(500, f"ERROR: {exc}")
            elif u.path == "/api/pllk":
                rc, out = run_fb(["oem", "dump_pllk_log"], serial=serial, timeout=20, fastboot=fastboot)
                hits = parse_pllk_highlights(out)
                self._send(200, f"rc={rc}\n" + ("\n".join(hits) if hits else out[:2000]))
            elif u.path == "/api/cmd":
                op = (qs.get("op") or [""])[0]
                if op not in ("continue", "reboot-bootloader", "reboot-recovery", "reboot-fastboot"):
                    self._send(400, "unsupported op")
                    return
                rc, out = run_fb([op], serial=serial, timeout=15, fastboot=fastboot)
                self._send(200, f"rc={rc}\n{out}")
            elif u.path == "/api/boot":
                p = Path((qs.get("path") or [""])[0])
                if not p.is_file():
                    self._send(400, f"file not found: {p}")
                    return
                kind = detect_boot_payload(p)
                rc, out = run_fb(["boot", str(p)], serial=serial, timeout=60, fastboot=fastboot)
                self._send(200, f"kind={kind} rc={rc}\n{out}")
            else:
                self._send(404, "not found")

        def log_message(self, fmt, *args):
            pass

    return Handler


def self_test() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p1 = Path(td) / "a.img"
        p1.write_bytes(b"ANDROID!" + b"\x00" * 16)
        assert detect_boot_payload(p1) == "ANDROID_BOOTIMG"
        p2 = Path(td) / "b.efi"
        p2.write_bytes(b"MZ" + b"\x00" * 16)
        assert detect_boot_payload(p2) == "PE_COFF_EFI"
        p3 = Path(td) / "c.raw"
        p3.write_bytes(b"RAWBOOT!" + b"\x00" * 16)
        assert detect_boot_payload(p3) == "RAWBOOT_CONTAINER"

    sample = "(bootloader) [RGU] rst from: kernel\n(bootloader) [AB] Current boot: Preloader_a\n"
    hits = parse_pllk_highlights(sample)
    assert len(hits) == 2, hits
    assert "USB 调试控制台" in WEB_HTML and "USB Console" in WEB_HTML
    print("[SELF-TEST] forge_remote.py: PASS (i18n zh/en + payload detection + PLLK parser)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="lk-forge cross-arch bilingual USB remote panel")
    ap.add_argument("cmd", nargs="?", choices=["status", "boot", "pllk-log", "continue", "reboot-bootloader"])
    ap.add_argument("arg", nargs="?", help="Payload path for `boot`")
    ap.add_argument("-s", "--serial", default=None)
    ap.add_argument(
        "--fastboot",
        default=None,
        help="Path to fastboot binary (default: LK_FORGE_FASTBOOT -> vendored -> PATH)",
    )
    ap.add_argument("--web", action="store_true", help="Run local Web remote UI")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)

    if a.self_test:
        return self_test()
    if a.web:
        fb, fb_err = resolve_fastboot(a.fastboot)
        if fb is None:
            print(f"ERROR: {fb_err}", file=sys.stderr)
            return 2
        srv = HTTPServer(("127.0.0.1", a.port), make_handler(a.serial, fastboot=str(fb)))
        print(f"lk-forge USB Remote UI listening on http://127.0.0.1:{a.port}")
        srv.serve_forever()
        return 0
    if a.cmd == "status":
        try:
            print(json.dumps(query_status(a.serial, fastboot=a.fastboot), indent=2))
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        return 0
    if a.cmd == "boot":
        if not a.arg:
            ap.error("boot requires <file>")
        p = Path(a.arg)
        if not p.is_file():
            print(f"ERROR: boot payload not found: {p}", file=sys.stderr)
            return 2
        print(f"detected payload: {detect_boot_payload(p)}")
        rc, out = run_fb(["boot", str(p)], serial=a.serial, timeout=60, fastboot=a.fastboot)
        print(out)
        return rc
    if a.cmd == "pllk-log":
        rc, out = run_fb(["oem", "dump_pllk_log"], serial=a.serial, timeout=20, fastboot=a.fastboot)
        if rc != 0:
            print(out, file=sys.stderr)
            return rc
        for ln in parse_pllk_highlights(out):
            print(ln)
        return rc
    if a.cmd in ("continue", "reboot-bootloader"):
        rc, out = run_fb([a.cmd], serial=a.serial, timeout=15, fastboot=a.fastboot)
        print(out)
        return rc
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
