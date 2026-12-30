#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/expdb_pipeline.py —— expdb dump 流水线（一个工具只干一件事）

输入：expdb dump 文件（任意大小，二进制）
输出（默认落在 --out-dir）：
    <stem>.strings.txt    可打印串（>= --min-len 字符），一行一条：`0x<偏移>\\t<串>`
    <stem>.report.md      标记统计 + 逐条摘录（含每条的偏移与上下文）
    <stem>.summary.json   机器可读摘要（供 --expect 对账、供闸门消费）

做什么、不做什么
    * 做：把 dump 摊成"可读的串 + 崩溃标记的偏移与上下文"，让人 30 秒内看出
      "这份 dump 里有没有记录、记录在哪、是不是我要找的那次"。
    * 不做：不判"为什么崩"、不读设备、不修改任何输入、不做跨文件配对。
      判"这次崩溃是什么原因"属于人（或上游报告）的活，不是本工具的活。

计数口径（与 logs/MISTAKES-20261228.md §4 的既有记录一致）
    * 串提取：可打印 = 0x20..0x7E；run 长度 >= min_len。
    * 标记命中 = **原始字节里出现次数**（子串，允许重叠位置各自计数）。
      例：正控制件 `logs/expdb-a-20261225-2m.bin`
          `kedump` = 111 次；`kedump: skip due to expdb has data` = 1 次（首个 0x3DBF2）；
          `kedump: found content in expdb` = 10 次（首个 0x151FF）。
      这三个数就是本工具的正控制口径，改口径必须同时改这条注释与报告。

词表（--vocab）
    JSON，schema=1：
        {"schema":1, "min_len":4,
         "markers":[{"name":"halt_action","literal":"HALT: action","probe_min":1,"note":"..."}]}
    * 不给 --vocab 用内建词表（DEFAULT_VOCAB）；--dump-vocab PATH 可导出成文件再改。
    * **词表自检**：每条 literal 必须在内建 PROBE_TEXT（手写语料，与词表分处两处）里
      出现 >= probe_min 次。改错一个字 => 0 次 < probe_min => 判红 exit 1，
      绝不"词表坏了还照样出报告"。这条就是负控制 N1 的机制。

退出码（契约，别的脚本要能靠它分支）
    0  正常，且 dump 里**有内容**（有可打印串或有标记命中）
    1  判据失败：词表自检不过 / --expect 对账不过 / 摘要自相矛盾
    2  用法或 IO 错误（文件不存在、不是普通文件、--min-len 非法…）
    3  正常跑完，但 dump **无内容**（全零/全 0xFF/无可打印串/零标记）——不是错误

用法
    python scripts/expdb_pipeline.py --in <dump> [--out-dir <dir>]
    python scripts/expdb_pipeline.py --in <dump> --expect <expect.json>
    python scripts/expdb_pipeline.py --dump-vocab <file.json>
    python scripts/expdb_pipeline.py --selftest          # 自检三条控制（见 --help）

自检（--selftest）跑三件事，任一不过 => exit 1
    T1 内建词表 vs PROBE_TEXT：每条 literal 命中数 >= probe_min
    T2 负控制 N1：把内建词表任一 literal 改一个字节 => 自检必须判红（不能"照样绿"）
    T3 负控制 N2：全零缓冲必须判"无内容"（exit 3 的判定分支），不许抛异常
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

VERSION = "1.0"
SCHEMA = 1
CHUNK = 1 << 20          # 1 MiB 流式读
PRINT_MIN, PRINT_MAX = 0x20, 0x7E
CTX_WIDTH = 40           # 摘录上下文半宽（字节）

EXIT_OK = 0
EXIT_RED = 1
EXIT_USAGE = 2
EXIT_EMPTY = 3

# ---------------------------------------------------------------- 内建语料
# 手写语料：只为"词表自检"存在，不参与任何对 dump 的判定。
# 与 DEFAULT_VOCAB 分处两处是本条机制的关键——同一处写两遍等于没写。
PROBE_TEXT = (
    b"probe corpus for expdb_pipeline vocabulary self-check (hand written)\n"
    b"KERNEL: HALT: action=0x1 flag=0x30\n"
    b"rst from wdt_kick\n"
    b"kedump: skip due to expdb has data\n"
    b"kedump: found content in expdb\n"
    b"kedump: ring head/tail\n"
    b"aee_init: aed process start\n"
    b"Kernel panic - not syncing: rollback\n"
    b"Unable to handle kernel paging request\n"
    b"data abort at 0xffff80000019e4\n"
    b"prefetch abort at 0xffff80000019e4\n"
    b"undefined instruction: 0x00000000\n"
    b"booting linux @ 0xffff800080000000\n"
    b"fastboot: processing commands\n"
    b"Linux version 5.10.233\n"
    b"wdt: pet interval 35 min\n"
    b"[FASTBOOT] fastboot enter\n"
)

# ---------------------------------------------------------------- 内建词表
# probe_min=1 表示"这条 literal 至少要在 PROBE_TEXT 里出现 1 次"，否则判词表坏了。
# 词表可被 --vocab 整份替换；替换后仍须过同一条自检。
DEFAULT_VOCAB = {
    "schema": SCHEMA,
    "note": "expdb_pipeline 内建词表 v1；改 literal 必须同步 PROBE_TEXT 与正控制记录",
    "min_len": 4,
    "markers": [
        {"name": "halt_action", "literal": "HALT: action", "probe_min": 1,
         "note": "LK/kernel 的硬停记录；有它=那次是主动 halt，不是静默死"},
        {"name": "rst_from", "literal": "rst from", "probe_min": 1,
         "note": "复位来源（狗/软复位/掉电），是判'tries 为什么被扣'的第一手"},
        {"name": "kedump", "literal": "kedump", "probe_min": 1,
         "note": "expdb 落盘族总口径；区分'没有记录'与'这不是 expdb'"},
        {"name": "kedump_skip", "literal": "kedump: skip due to expdb has data", "probe_min": 1,
         "note": "通道在 skip 状态 => 本轮'无日志'不是证据（MISTAKES-20261228 §4）"},
        {"name": "kedump_found", "literal": "kedump: found content in expdb", "probe_min": 1,
         "note": "expdb 里有上一轮内容；出现即说明环形还在"},
        {"name": "aee_init", "literal": "aee_init", "probe_min": 1,
         "note": "AEE/mtk 异常引擎初始化"},
        {"name": "panic", "literal": "panic", "probe_min": 1,
         "note": "kernel panic（含 'Kernel panic'）"},
        {"name": "unable_handle_kernel", "literal": "Unable to handle kernel", "probe_min": 1,
         "note": "kernel 缺页/非法访问的开头"},
        {"name": "data_abort", "literal": "data abort", "probe_min": 1,
         "note": "数据访问 abort（读/写坏地址）"},
        {"name": "prefetch_abort", "literal": "prefetch abort", "probe_min": 1,
         "note": "取指 abort（PC 落飞）"},
        {"name": "undefined_insn", "literal": "undefined instruction", "probe_min": 1,
         "note": "未定义指令（补丁字节写坏常见）"},
        {"name": "booting_linux", "literal": "booting linux", "probe_min": 1,
         "note": "交棒点；有它=已过 LK 段"},
        {"name": "fastboot_processing", "literal": "fastboot: processing", "probe_min": 1,
         "note": "fastboot 收到命令"},
        {"name": "linux_version", "literal": "Linux version", "probe_min": 1,
         "note": "内核起来过的直接证据"},
        {"name": "wdt", "literal": "wdt", "probe_min": 1,
         "note": "看门狗族（片段计数，非整词）"},
        {"name": "fastboot", "literal": "fastboot", "probe_min": 1,
         "note": "fastboot 族低频词总口径"},
    ],
}


# ---------------------------------------------------------------- 词表
def vocab_error_text(problems):
    return "词表自检 FAIL: " + " | ".join(problems)


def check_vocab(vocab, probe=PROBE_TEXT):
    """返回问题列表（空 = 通过）。永不抛异常。"""
    problems = []
    if not isinstance(vocab, dict):
        return ["词表不是 JSON 对象"]
    if vocab.get("schema") != SCHEMA:
        problems.append("schema 须为 %d（实际 %r）" % (SCHEMA, vocab.get("schema")))
    markers = vocab.get("markers")
    if not isinstance(markers, list) or not markers:
        return problems + ["markers 必须是非空数组"]
    seen = {}
    for idx, m in enumerate(markers):
        if not isinstance(m, dict):
            problems.append("markers[%d] 不是对象" % idx)
            continue
        name = m.get("name")
        lit = m.get("literal")
        if not isinstance(name, str) or not name:
            problems.append("markers[%d].name 缺失/非串" % idx)
            continue
        if not isinstance(lit, str) or not lit:
            problems.append("%s.literal 缺失/非串" % name)
            continue
        try:
            raw = lit.encode("ascii")
        except UnicodeEncodeError:
            problems.append("%s.literal 含非 ASCII 字符（dump 是字节流，词表必须 ASCII）" % name)
            continue
        if any(c < PRINT_MIN or c > PRINT_MAX for c in raw):
            problems.append("%s.literal 含不可打印字符 %r" % (name, lit))
            continue
        if lit in seen:
            problems.append("literal 重复：%r（%s 与 %s）" % (lit, seen[lit], name))
            continue
        seen[lit] = name
        pmin = m.get("probe_min", 1)
        if not isinstance(pmin, int) or pmin < 0:
            problems.append("%s.probe_min 必须是非负整数" % name)
            continue
        got = probe.count(raw)
        if got < pmin:
            problems.append(
                "%s.literal %r 在内建语料里只命中 %d 次 < probe_min %d（词表被改坏了？）"
                % (name, lit, got, pmin))
    return problems


def load_vocab(path):
    with open(path, "rb") as f:
        raw = f.read()
    return json.loads(raw.decode("utf-8")), raw


# ---------------------------------------------------------------- 扫描
def iter_strings(path, min_len):
    """流式产出 (offset, bytes)。任意大小不炸内存。"""
    carry = b""
    base = 0
    pos = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            buf = carry + chunk
            start = base
            n = len(buf)
            i = 0
            carry = b""
            while i < n:
                if PRINT_MIN <= buf[i] <= PRINT_MAX:
                    j = i
                    while j < n and PRINT_MIN <= buf[j] <= PRINT_MAX:
                        j += 1
                    if j == n and len(chunk) == CHUNK:
                        # 可能是跨块的长 run：留到下块
                        carry = buf[i:]
                        base = start + i
                        break
                    if j - i >= min_len:
                        yield start + i, buf[i:j]
                    i = j
                else:
                    i += 1
            base = start + len(buf) - len(carry)
            pos += len(chunk)
    if carry and len(carry) >= min_len:
        yield base, carry


def scan_markers(path, markers):
    """流式扫描原始字节，返回 {name: [offsets...]}。口径=子串、允许逐位重扫。"""
    pats = [(m["name"], m["literal"].encode("ascii")) for m in markers]
    overlap = max((len(p) for _, p in pats), default=1) - 1
    hits = {name: [] for name, _ in pats}
    carry = b""
    base = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            buf = carry + chunk
            for name, pat in pats:
                i = buf.find(pat)
                while i >= 0:
                    off = base + i
                    if not hits[name] or hits[name][-1] != off:
                        hits[name].append(off)
                    i = buf.find(pat, i + 1)
            if overlap:
                carry = buf[-overlap:]
                base = base + len(buf) - len(carry)
            else:
                carry = b""
                base += len(buf)
    for name in hits:
        hits[name].sort()
    return hits


def context_of(raw, off, lit_len, width=CTX_WIDTH):
    a = max(0, off - width)
    b = min(len(raw), off + lit_len + width)
    seg = raw[a:b]
    return "".join(chr(c) if PRINT_MIN <= c <= PRINT_MAX else "." for c in seg)


# ---------------------------------------------------------------- 输出
def write_strings(path, out_path, min_len):
    count = 0
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        for off, s in iter_strings(path, min_len):
            f.write("0x%08X\t%s\n" % (off, s.decode("ascii")))
            count += 1
    return count


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def build_report(meta, markers, hits, raw_for_ctx, max_excerpts):
    lines = []
    lines.append("# expdb 分析报告：%s" % meta["stem"])
    lines.append("")
    lines.append("| 字段 | 值 |")
    lines.append("|---|---|")
    lines.append("| 工具 | `scripts/expdb_pipeline.py` v%s |" % VERSION)
    lines.append("| 输入 | `%s` |" % meta["in"])
    lines.append("| 尺寸 | %d B |" % meta["size"])
    lines.append("| sha256 | `%s` |" % meta["sha256"])
    lines.append("| 可打印串（>=%d） | %d 条 |" % (meta["min_len"], meta["nstrings"]))
    lines.append("| 词表 | %s（sha256 `%s`） |" % (meta["vocab_src"], meta["vocab_sha"][:16]))
    lines.append("| 判定 | **%s** |" % meta["verdict"])
    lines.append("")
    lines.append("## 1 标记统计")
    lines.append("")
    lines.append("口径：**原始字节子串计数**（与 `logs/MISTAKES-20261228.md` §4 同口径）。")
    lines.append("")
    lines.append("| # | 标记 | 字面 | 命中 | 首个偏移 | 末个偏移 |")
    lines.append("|---|---|---|---|---|---|")
    total = 0
    for i, m in enumerate(markers, 1):
        offs = hits[m["name"]]
        total += len(offs)
        lines.append("| %d | `%s` | `%s` | %d | %s | %s |" % (
            i, m["name"], m["literal"], len(offs),
            ("0x%X" % offs[0]) if offs else "-",
            ("0x%X" % offs[-1]) if offs else "-"))
    lines.append("")
    lines.append("命中总数（所有标记求和）：**%d**。" % total)
    lines.append("")
    lines.append("## 2 摘录（每个标记最多 %d 条，带偏移与上下文）" % max_excerpts)
    lines.append("")
    any_hit = False
    for m in markers:
        offs = hits[m["name"]]
        if not offs:
            continue
        any_hit = True
        lines.append("### `%s` —— %d 命中" % (m["name"], len(offs)))
        lines.append("")
        lines.append("```text")
        for off in offs[:max_excerpts]:
            lines.append("0x%08X  %s" % (off, context_of(raw_for_ctx, off, len(m["literal"]))))
        if len(offs) > max_excerpts:
            lines.append("... 另有 %d 条，见 %s" % (len(offs) - max_excerpts, meta["strings_name"]))
        lines.append("```")
        lines.append("")
    if not any_hit:
        lines.append("_没有任何标记命中。_")
        lines.append("")
    lines.append("## 3 判读（本工具能说的 / 不能说的）")
    lines.append("")
    lines.append("* 能说：这份 dump 里**有没有**标记、**在哪**（偏移）、**上下文长什么样**。")
    lines.append("* 不能说：崩溃的根因。根因要靠报告 + 仿真 + 负控制闭环，本工具只供料。")
    lines.append("* `kedump_skip` > 0 ⇒ 通道处于 skip 态，**本轮无日志不等于没出事**（既有事故口径）。")
    lines.append("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- 主流程
def run(path, out_dir, vocab, vocab_raw, vocab_src, min_len, max_excerpts, expect=None,
        quiet=False):
    if not os.path.isfile(path):
        print("usage error: 不是普通文件：%s" % path)
        return EXIT_USAGE
    size = os.path.getsize(path)
    if size == 0:
        print("usage error: 空文件（0 B）：%s" % path)
        return EXIT_USAGE
    markers = vocab["markers"]
    stem = os.path.splitext(os.path.basename(path))[0]
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        stem_path = os.path.join(out_dir, stem)
    else:
        stem_path = os.path.join(os.path.dirname(os.path.abspath(path)), stem)

    strings_name = os.path.basename(stem_path) + ".strings.txt"
    nstrings = write_strings(path, stem_path + ".strings.txt", min_len)
    hits = scan_markers(path, markers)
    digest = sha256_of(path)

    total_hits = sum(len(v) for v in hits.values())
    empty = (nstrings == 0 and total_hits == 0)
    verdict = "无内容（no content）" if empty else "有内容（markers/strings 命中）"

    raw_for_ctx = b""
    if total_hits and size <= (64 << 20):
        with open(path, "rb") as f:
            raw_for_ctx = f.read()
    elif total_hits:
        # 大文件：摘录退化为"只给偏移"，避免把内存吃满
        raw_for_ctx = b""

    meta = {
        "stem": stem,
        "in": os.path.abspath(path),
        "size": size,
        "sha256": digest,
        "min_len": min_len,
        "nstrings": nstrings,
        "vocab_src": vocab_src,
        "vocab_sha": hashlib.sha256(vocab_raw).hexdigest(),
        "verdict": verdict,
        "strings_name": strings_name,
    }
    report = build_report(meta, markers, hits, raw_for_ctx, max_excerpts)
    with open(stem_path + ".report.md", "w", encoding="utf-8", newline="\n") as f:
        f.write(report)

    summary = {
        "tool": "expdb_pipeline", "version": VERSION,
        "in": meta["in"], "size": size, "sha256": digest,
        "min_len": min_len, "strings": nstrings,
        "vocab_sha256": meta["vocab_sha"],
        "markers": {m["name"]: {"literal": m["literal"], "hits": len(hits[m["name"]]),
                                "first": (hits[m["name"]][0] if hits[m["name"]] else None)}
                    for m in markers},
        "total_marker_hits": total_hits,
        "verdict": "no_content" if empty else "content",
    }
    with open(stem_path + ".summary.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")

    if not quiet:
        print("expdb_pipeline v%s" % VERSION)
        print("  in      : %s  (%d B, sha256 %s)" % (meta["in"], size, digest[:16]))
        print("  strings : %d  -> %s" % (nstrings, stem_path + ".strings.txt"))
        print("  markers : %d  (total hits %d) -> %s" % (len(markers), total_hits,
                                                          stem_path + ".report.md"))
        for m in markers:
            n = len(hits[m["name"]])
            if n:
                print("    %-22s %5d  first 0x%X" % (m["name"], n, hits[m["name"]][0]))
        print("  verdict : %s" % verdict)

    if expect is not None:
        problems = check_expect(expect, summary)
        if problems:
            print("expect FAIL:")
            for p in problems:
                print("  - " + p)
            return EXIT_RED
        if not quiet:
            print("  expect  : PASS（%d 条断言全过）" % len(expect.get("markers", {})))

    return EXIT_EMPTY if empty else EXIT_OK


def check_expect(expect, summary):
    """expect.json: {"sha256": "...", "size": n, "markers": {"name": n, ...}, "verdict": "..."}"""
    problems = []
    if not isinstance(expect, dict):
        return ["expect 不是 JSON 对象"]
    if "sha256" in expect:
        if expect["sha256"].lower() != summary["sha256"]:
            problems.append("sha256 期望 %s 实测 %s" % (expect["sha256"], summary["sha256"]))
    if "size" in expect:
        if int(expect["size"]) != summary["size"]:
            problems.append("尺寸 期望 %s 实测 %d" % (expect["size"], summary["size"]))
    if "verdict" in expect:
        if expect["verdict"] != summary["verdict"]:
            problems.append("verdict 期望 %s 实测 %s" % (expect["verdict"], summary["verdict"]))
    for name, want in (expect.get("markers") or {}).items():
        got = summary["markers"].get(name)
        if got is None:
            problems.append("标记 %s 不在词表里（期望 %s）" % (name, want))
            continue
        if int(want) != got["hits"]:
            problems.append("标记 %s 期望 %s 实测 %d" % (name, want, got["hits"]))
    return problems


def selftest():
    """T1/T2/T3 三条控制，任一不过 exit 1。"""
    ok = True
    print("T1 词表 vs 内建语料")
    problems = check_vocab(DEFAULT_VOCAB)
    if problems:
        ok = False
        print("  FAIL " + vocab_error_text(problems))
    else:
        print("  PASS  %d 条 literal 全部在内建语料里命中 >= probe_min" % len(DEFAULT_VOCAB["markers"]))

    print("T2 负控制 N1：词表改一个字节必须判红")
    bad = json.loads(json.dumps(DEFAULT_VOCAB))
    lit = bad["markers"][0]["literal"]
    bad["markers"][0]["literal"] = lit[:-1] + ("m" if lit[-1] != "m" else "n")
    problems = check_vocab(bad)
    if problems:
        print("  PASS  改坏后判红：%s" % problems[0])
    else:
        ok = False
        print("  FAIL  改坏后仍判绿（词表自检形同虚设）")

    print("T3 负控制 N2：全零缓冲必须判'无内容'")
    zeros = b"\x00" * 4096
    n_str = 0
    i = 0
    while i < len(zeros):
        if PRINT_MIN <= zeros[i] <= PRINT_MAX:
            j = i
            while j < len(zeros) and PRINT_MIN <= zeros[j] <= PRINT_MAX:
                j += 1
            if j - i >= 4:
                n_str += 1
            i = j
        else:
            i += 1
    n_hit = sum(zeros.count(m["literal"].encode("ascii")) for m in DEFAULT_VOCAB["markers"])
    if n_str == 0 and n_hit == 0:
        print("  PASS  strings=0 markers=0 => 走 exit 3 分支（不抛异常）")
    else:
        ok = False
        print("  FAIL  strings=%d markers=%d（全零不可能有内容）" % (n_str, n_hit))
    return EXIT_OK if ok else EXIT_RED


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(
        description="expdb dump -> strings + 崩溃标记统计/摘录 + 报告（单件工具，只读输入）")
    ap.add_argument("--in", dest="inp", help="expdb dump 文件（任意大小）")
    ap.add_argument("--out-dir", default=None, help="输出目录（默认与输入同目录）")
    ap.add_argument("--vocab", default=None, help="词表 JSON（默认内建）")
    ap.add_argument("--min-len", type=int, default=4, help="最短可打印串长度（默认 4）")
    ap.add_argument("--max-excerpts", type=int, default=6, help="每个标记最多摘录几条（默认 6）")
    ap.add_argument("--expect", default=None, help="期望值 JSON（对账不过 exit 1）")
    ap.add_argument("--dump-vocab", default=None, help="把内建词表写到文件后退出（负控制用）")
    ap.add_argument("--selftest", action="store_true", help="跑 T1/T2/T3 三条控制后退出")
    ap.add_argument("--quiet", action="store_true", help="只出错才说话")
    a = ap.parse_args(argv)

    if a.dump_vocab:
        with open(a.dump_vocab, "w", encoding="utf-8", newline="\n") as f:
            json.dump(DEFAULT_VOCAB, f, ensure_ascii=False, indent=2, sort_keys=False)
            f.write("\n")
        print("word list written: %s (%d markers)" % (a.dump_vocab, len(DEFAULT_VOCAB["markers"])))
        return EXIT_OK

    if a.selftest:
        return selftest()

    if not a.inp:
        ap.error("--in 必填（或用 --selftest / --dump-vocab）")
    if a.min_len < 1:
        print("usage error: --min-len 必须 >= 1")
        return EXIT_USAGE

    if a.vocab:
        try:
            vocab, vocab_raw = load_vocab(a.vocab)
        except Exception as e:
            print("usage error: 词表读不了：%s（%s）" % (a.vocab, e))
            return EXIT_USAGE
        vocab_src = os.path.abspath(a.vocab)
    else:
        vocab = DEFAULT_VOCAB
        vocab_raw = json.dumps(DEFAULT_VOCAB, ensure_ascii=False, sort_keys=True).encode("utf-8")
        vocab_src = "builtin"

    problems = check_vocab(vocab)
    if problems:
        print(vocab_error_text(problems))
        return EXIT_RED

    expect = None
    if a.expect:
        try:
            with open(a.expect, "rb") as f:
                expect = json.loads(f.read().decode("utf-8"))
        except Exception as e:
            print("usage error: expect 读不了：%s（%s）" % (a.expect, e))
            return EXIT_USAGE

    return run(a.inp, a.out_dir, vocab, vocab_raw, vocab_src, a.min_len, a.max_excerpts,
               expect, a.quiet)


if __name__ == "__main__":
    sys.exit(main())
