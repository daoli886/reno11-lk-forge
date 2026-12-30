#!/bin/bash
# Windows/MSYS2 entrypoint for the iQOO Z8 EDK2 UEFI FD (DEBUG/CLANG38/AARCH64).
# Run with: C:\msys64\usr\bin\bash.exe <this-script>
# WSL is forbidden. This script never writes uefi-msmbase3.img.
set -euo pipefail

export PATH="/usr/bin:/bin:${PATH:-}"

if grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null; then
  echo "ERROR: WSL is forbidden for this build path." >&2
  exit 1
fi
if command -v wsl.exe >/dev/null 2>&1 && [ "${ALLOW_WSL_ON_PATH:-0}" != "1" ]; then
  : # Windows PATH may expose wsl.exe; this script never invokes it.
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
LK_FORGE=$(cd "$SCRIPT_DIR/.." && pwd)
WORK_ROOT="${WORK_ROOT:-$(cd "$LK_FORGE/.." && pwd)}"
DEFAULT_ROOT="$WORK_ROOT/src_msm"
ROOT="${ROOT:-$DEFAULT_ROOT}"
PYTHON_COMMAND="${PYTHON_COMMAND:-/usr/bin/python3}"
HOST_DIR="${HOST_DIR:-$LK_FORGE/out/msys2-uefi-host}"
OUT_FD="${OUT_FD:-$LK_FORGE/out/IQOOZ8_UEFI-msys2-nvtpeek.fd}"
LOG_FILE="${LOG_FILE:-$LK_FORGE/out/uefi-msys2-build-nvtpeek-20261226.log}"
BASELINE_IMG="$WORK_ROOT/iqooz8-uefi-2026-11-02/images/uefi-msmbase3.img"
SRC_ARCHIVE="$WORK_ROOT/iqooz8-uefi-2026-11-02/src_msm-nobuild.tar.gz"
IASL_CHOCO_URL="https://community.chocolatey.org/api/v2/package/iasl/2026.4.8"

die() {
  echo "ERROR: $*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing command: $1"
}

is_pe() {
  local f="$1"
  [ -f "$f" ] || return 1
  file "$f" | grep -q 'PE32'
}

is_elf() {
  local f="$1"
  [ -f "$f" ] || return 1
  file "$f" | grep -q 'ELF'
}

# Fail closed on a bad ROOT before any output write.
if [ ! -d "$ROOT" ]; then
  die "ROOT does not exist: $ROOT"
fi
if [ ! -f "$ROOT/Common/edk2/edksetup.sh" ]; then
  die "ROOT is not an EDK2 tree: $ROOT"
fi
if [ ! -f "$ROOT/Platform/Xiaomi/iqooz8Pkg/iqooz8.dsc" ]; then
  die "ROOT is missing iqooz8.dsc: $ROOT"
fi

mkdir -p "$LK_FORGE/out" "$HOST_DIR"
BASELINE_SHA_BEFORE=""
if [ -f "$BASELINE_IMG" ]; then
  BASELINE_SHA_BEFORE=$(sha256sum "$BASELINE_IMG" | awk '{print $1}')
fi

DSC_SHA_BEFORE=$(sha256sum "$ROOT/Platform/Xiaomi/iqooz8Pkg/iqooz8.dsc" | awk '{print $1}')
MAP_SHA_BEFORE=$(sha256sum "$ROOT/Platform/Xiaomi/iqooz8Pkg/Library/PlatformMemoryMapLib/PlatformMemoryMapLib.c" | awk '{print $1}')
FB_SHA_BEFORE=$(sha256sum "$ROOT/Silicon/MediaTek/MediaTekPkg/Drivers/SimpleFbDxe/SimpleFbDxe.c" | awk '{print $1}')

echo "ROOT=$ROOT"
echo "PYTHON_COMMAND=$PYTHON_COMMAND"
echo "baseline image sha256 before: ${BASELINE_SHA_BEFORE:-missing}"
echo "iqooz8.dsc sha256: $DSC_SHA_BEFORE"
echo "PlatformMemoryMapLib.c sha256: $MAP_SHA_BEFORE"
echo "SimpleFbDxe.c sha256: $FB_SHA_BEFORE"

install_msys_packages() {
  local missing=()
  command -v llvm-ar >/dev/null 2>&1 || missing+=(llvm)
  command -v llvm-objcopy >/dev/null 2>&1 || missing+=(llvm)
  [ -f /usr/include/uuid/uuid.h ] || missing+=(libutil-linux-devel)
  command -v flex >/dev/null 2>&1 || missing+=(flex)
  command -v bison >/dev/null 2>&1 || missing+=(bison)
  if [ "${#missing[@]}" -eq 0 ]; then
    return 0
  fi
  need_cmd pacman
  echo "Installing MSYS2 packages: ${missing[*]}"
  pacman -S --needed --noconfirm "${missing[@]}"
}

ensure_iasl() {
  local iasl_dir="$HOST_DIR/iasl"
  mkdir -p "$iasl_dir"
  if [ -x "$iasl_dir/iasl.exe" ] || [ -x "$iasl_dir/iasl" ]; then
    return 0
  fi
  if command -v iasl >/dev/null 2>&1; then
    return 0
  fi
  echo "Fetching iasl (MSYS2 has no acpica package) from Chocolatey cache URL"
  need_cmd curl
  need_cmd python3
  local nupkg="$HOST_DIR/iasl.choco.nupkg"
  curl -L --retry 3 --fail -o "$nupkg" "$IASL_CHOCO_URL"
  python3 - "$nupkg" "$HOST_DIR" "$iasl_dir" <<'PY'
import sys, zipfile
from pathlib import Path
nupkg, host, iasl_dir = map(Path, sys.argv[1:])
choco = host / "iasl-choco"
choco.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(nupkg) as zf:
    zf.extractall(choco)
zips = list(choco.rglob("iasl-win-*.zip"))
if not zips:
    raise SystemExit("Chocolatey iasl package did not contain iasl-win zip")
iasl_dir.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(zips[0]) as zf:
    zf.extractall(iasl_dir)
exe = iasl_dir / "iasl.exe"
if not exe.is_file():
    raise SystemExit("iasl.exe missing after extract")
print(exe)
PY
  [ -f "$iasl_dir/iasl.exe" ] || die "failed to provision iasl.exe"
}

restore_vfr_generated() {
  local vfr="$ROOT/Common/edk2/BaseTools/Source/C/VfrCompile"
  if [ -f "$vfr/VfrLexer.h" ] && [ -f "$vfr/VfrLexer.cpp" ] && [ -f "$vfr/VfrSyntax.cpp" ]; then
    return 0
  fi
  [ -f "$SRC_ARCHIVE" ] || die "VFR generated sources missing and archive not found: $SRC_ARCHIVE"
  echo "Restoring VFR generated sources from src_msm-nobuild.tar.gz"
  local tmp
  tmp=$(mktemp -d)
  tar -xzf "$SRC_ARCHIVE" -C "$tmp" \
    ./Common/edk2/BaseTools/Source/C/VfrCompile/VfrLexer.h \
    ./Common/edk2/BaseTools/Source/C/VfrCompile/VfrLexer.cpp \
    ./Common/edk2/BaseTools/Source/C/VfrCompile/VfrSyntax.cpp \
    ./Common/edk2/BaseTools/Source/C/VfrCompile/EfiVfrParser.cpp \
    ./Common/edk2/BaseTools/Source/C/VfrCompile/EfiVfrParser.h \
    ./Common/edk2/BaseTools/Source/C/VfrCompile/VfrParser.dlg \
    ./Common/edk2/BaseTools/Source/C/VfrCompile/VfrTokens.h
  cp -f "$tmp"/Common/edk2/BaseTools/Source/C/VfrCompile/VfrLexer.h \
        "$tmp"/Common/edk2/BaseTools/Source/C/VfrCompile/VfrLexer.cpp \
        "$tmp"/Common/edk2/BaseTools/Source/C/VfrCompile/VfrSyntax.cpp \
        "$tmp"/Common/edk2/BaseTools/Source/C/VfrCompile/EfiVfrParser.cpp \
        "$tmp"/Common/edk2/BaseTools/Source/C/VfrCompile/EfiVfrParser.h \
        "$tmp"/Common/edk2/BaseTools/Source/C/VfrCompile/VfrParser.dlg \
        "$tmp"/Common/edk2/BaseTools/Source/C/VfrCompile/VfrTokens.h \
        "$vfr/"
  rm -rf "$tmp"
}

basetools_ready() {
  local bin="$ROOT/Common/edk2/BaseTools/Source/C/bin"
  local tool
  for tool in GenFw GenFv GenFfs GenSec VfrCompile LzmaCompress BrotliCompress TianoCompress; do
    if is_pe "$bin/$tool.exe" || is_pe "$bin/$tool"; then
      continue
    fi
    return 1
  done
  return 0
}

rebuild_basetools() {
  local bt="$ROOT/Common/edk2/BaseTools/Source/C"
  local backup="$LK_FORGE/out/basetools-linux-elf-backup"
  mkdir -p "$backup"
  if [ -d "$bt/bin" ]; then
    local f bn
    for f in "$bt/bin/"*; do
      [ -e "$f" ] || continue
      bn=$(basename "$f")
      if is_elf "$f"; then
        cp -f "$f" "$backup/$bn"
        rm -f "$f"
        echo "moved Linux ELF BaseTool aside: $bn"
      fi
    done
  fi
  restore_vfr_generated
  # Drop stale Linux .o/.d files that point at /usr/include/stdc-predef.h.
  find "$bt" \( -name '*.o' -o -name '*.d' \) -delete
  echo "Building PCCTS generators with -std=gnu89 for gcc 16"
  make -C "$bt/VfrCompile/Pccts/antlr" BUILD_CC='gcc -std=gnu89'
  make -C "$bt/VfrCompile/Pccts/dlg" BUILD_CC='gcc -std=gnu89'
  echo "Building BaseTools C tools with MSYS2 gcc"
  # uname is MSYS_NT-*, so the GNU makefile does not add -luuid.
  # gcc 16 also needs extra warning suppressions for this EDK2 snapshot.
  make -C "$bt" -j"$(nproc)" EXTRA_LDFLAGS=-luuid \
    EXTRA_OPTFLAGS='-Wno-unused-but-set-variable -Wno-dangling-pointer'
  basetools_ready || die "BaseTools rebuild did not produce PE executables"
  local genfw="$bt/bin/GenFw.exe"
  [ -f "$genfw" ] || genfw="$bt/bin/GenFw"
  is_pe "$genfw" || die "GenFw is not a Windows/MSYS2 PE executable: $genfw"
  echo "GenFw after rebuild: $(file "$genfw")"
}

ensure_linker_script_absorbs_fini_array() {
  # LLD keeps .fini_array as an orphan section; GenFw only converts .text/.data.
  local lds="$ROOT/Common/edk2/BaseTools/Scripts/GccBase.lds"
  if grep -q 'fini_array' "$lds"; then
    return 0
  fi
  python3 - "$lds" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
text = p.read_text(encoding="utf-8")
old = """    *(.data .data.* .gnu.linkonce.d.*)
    *(.bss .bss.*)
"""
new = """    *(.data .data.* .gnu.linkonce.d.*)
    *(.bss .bss.*)
    *(.init_array .init_array.*)
    *(.fini_array .fini_array.*)
"""
if old not in text:
    raise SystemExit("GccBase.lds .data block not found")
p.write_text(text.replace(old, new, 1), encoding="utf-8")
print("patched GccBase.lds to absorb init/fini arrays")
PY
}

fix_simpleinit_uefi_header_case() {
  # Windows/NTFS is case-insensitive. SimpleInit ships include/uefi.h, while
  # EDK2 AutoGen includes <Uefi.h>. On Linux those are different files; on
  # Windows <Uefi.h> incorrectly opens SimpleInit's header. Rename the
  # SimpleInit header and update only the lowercase includes.
  local si="$ROOT/GPLDrivers/Library/SimpleInit"
  python3 - "$si" <<'PY'
import sys
from pathlib import Path
si = Path(sys.argv[1])
inc = si / "include"
old = inc / "uefi.h"
new = inc / "simpleinit_uefi.h"
# Detect the on-disk lowercase name even if Windows reports a different case.
matches = [p for p in inc.iterdir() if p.is_file() and p.name.lower() == "uefi.h"]
if matches and not new.exists():
    matches[0].rename(new)
    print(f"renamed {matches[0].name} -> {new.name}")
elif new.exists():
    print("simpleinit_uefi.h already present")
else:
    raise SystemExit("SimpleInit uefi.h / simpleinit_uefi.h not found")

changed = 0
for path in si.rglob("*"):
    if path.suffix.lower() not in {".c", ".h", ".inf"}:
        continue
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    updated = (text
               .replace('#include"uefi.h"', '#include"simpleinit_uefi.h"')
               .replace('#include "uefi.h"', '#include "simpleinit_uefi.h"')
               .replace('#include<uefi.h>', '#include<simpleinit_uefi.h>')
               .replace('#include <uefi.h>', '#include <simpleinit_uefi.h>'))
    if updated != text:
        path.write_text(updated, encoding="utf-8", errors="surrogateescape")
        changed += 1
        print(f"updated includes in {path}")
print(f"SimpleInit lowercase uefi.h include updates: {changed}")
PY
}

prepare_toolchain_wrappers() {
  local prefix_dir="$HOST_DIR/aarch64-prefix"
  local clang_dir="$HOST_DIR/clang38-bin"
  mkdir -p "$prefix_dir" "$clang_dir"
  cat > "$prefix_dir/objcopy" <<'EOF'
#!/bin/bash
exec /usr/bin/llvm-objcopy "$@"
EOF
  chmod +x "$prefix_dir/objcopy"
  # MSYS2 clang defaults to GNU ld, which only supports PE i386/x86-64.
  # AArch64 EDK2 links need LLD.
  cat > "$clang_dir/clang" <<'EOF'
#!/bin/bash
# Add LLD only for link invocations. Compile-only -c/-E/-S rejects unused -fuse-ld.
link=1
for arg in "$@"; do
  case "$arg" in
    -c|-E|-S|-M|-MM|-fsyntax-only) link=0 ;;
  esac
done
if [ "$link" -eq 1 ]; then
  # Modern clang defaults to PIE; LLD then rejects EDK2 AArch64 ABS64 relocs.
  # --no-relax keeps ADRP instructions intact for GenFw --emit-relocs conversion.
  exec /usr/bin/clang -fuse-ld=lld -no-pie -Wl,--no-relax "$@"
fi
exec /usr/bin/clang "$@"
EOF
  cat > "$clang_dir/llvm-ar" <<'EOF'
#!/bin/bash
exec /usr/bin/llvm-ar "$@"
EOF
  chmod +x "$clang_dir/clang" "$clang_dir/llvm-ar"
  export CLANG38_BIN="$clang_dir/"
  export CLANG38_AARCH64_PREFIX="$prefix_dir/"
  if [ -f "$HOST_DIR/iasl/iasl.exe" ]; then
    export IASL_PREFIX="$HOST_DIR/iasl/"
  elif command -v iasl >/dev/null 2>&1; then
    export IASL_PREFIX="$(dirname "$(command -v iasl)")/"
  else
    die "iasl is not available"
  fi
  export PATH="$HOST_DIR/iasl:$prefix_dir:$PATH"
}

run_edk2_build() {
  cd "$ROOT"
  export WORKSPACE="$ROOT"
  export PACKAGES_PATH="$ROOT:$ROOT/GPLDrivers:$ROOT/GPLDrivers/Library/SimpleInit:$ROOT/Platform/Xiaomi:$ROOT/Common/edk2:$ROOT/Common/edk2-platforms:$ROOT/Silicon/MediaTek"
  export EDK_TOOLS_PATH="$ROOT/Common/edk2/BaseTools"
  export CONF_PATH="$ROOT/Common/edk2/Conf"
  export PYTHON_COMMAND

  set +u
  # shellcheck disable=SC1091
  source "$ROOT/Common/edk2/edksetup.sh" BaseTools >/dev/null
  set -u

  local f
  for f in build_rule.txt tools_def.txt; do
    if [ -f "$ROOT/tools/$f" ]; then
      mkdir -p "$CONF_PATH"
      cp -f "$ROOT/tools/$f" "$CONF_PATH/$f"
    fi
  done

  echo "Using GenFw: $(command -v GenFw)"
  local genfw_real="$ROOT/Common/edk2/BaseTools/Source/C/bin/GenFw.exe"
  [ -f "$genfw_real" ] || genfw_real="$ROOT/Common/edk2/BaseTools/Source/C/bin/GenFw"
  file "$genfw_real"
  is_pe "$genfw_real" || die "build would use non-PE GenFw: $genfw_real"
  is_elf "$genfw_real" && die "build would use ELF GenFw: $genfw_real"

  build -a AARCH64 -t CLANG38 -b DEBUG \
    -p Platform/Xiaomi/iqooz8Pkg/iqooz8.dsc \
    -D FD_BASE=0x50000000 -D FD_SIZE=0x00800000
}

install_msys_packages
need_cmd make
need_cmd gcc
need_cmd clang
need_cmd llvm-ar
need_cmd llvm-objcopy
need_cmd python3
need_cmd file
need_cmd sha256sum
[ -x "$PYTHON_COMMAND" ] || die "PYTHON_COMMAND not executable: $PYTHON_COMMAND"

ensure_iasl
ensure_linker_script_absorbs_fini_array
fix_simpleinit_uefi_header_case
if ! basetools_ready; then
  rebuild_basetools
else
  echo "BaseTools PE binaries already present"
  file "$ROOT/Common/edk2/BaseTools/Source/C/bin/GenFw.exe"
fi

prepare_toolchain_wrappers
echo "CLANG38_BIN=$CLANG38_BIN"
echo "CLANG38_AARCH64_PREFIX=$CLANG38_AARCH64_PREFIX"
echo "IASL_PREFIX=$IASL_PREFIX"
"${IASL_PREFIX}iasl" -v | head -4 || "$HOST_DIR/iasl/iasl.exe" -v | head -4

echo "Starting EDK2 build pass 1"
run_edk2_build
echo "Starting EDK2 build pass 2"
run_edk2_build

FD="$ROOT/Build/iqooz8/DEBUG_CLANG38/FV/IQOOZ8_UEFI.fd"
[ -f "$FD" ] || die "BUILD FAILED: $FD missing"

SZ=$(stat -c %s "$FD")
FD_SHA=$(sha256sum "$FD" | awk '{print $1}')
echo "FD: $FD ($SZ bytes)"
echo "FD sha256: $FD_SHA"
if [ "$SZ" -ne 8388608 ]; then
  die "expected an 8 MiB FD (0x800000), got $SZ"
fi

mkdir -p "$(dirname "$OUT_FD")"
cp -f "$FD" "$OUT_FD"
echo "copied FD to $OUT_FD"
sha256sum "$OUT_FD"

python3 - "$OUT_FD" "$ROOT/Platform/Xiaomi/iqooz8Pkg/iqooz8.dsc" <<'PY'
import re, sys
from pathlib import Path
fd = Path(sys.argv[1]).read_bytes()
dsc = Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")
m = re.search(r"PcdMipiFrameBufferAddress\|(0x[0-9A-Fa-f]+)", dsc)
if not m:
    raise SystemExit("PcdMipiFrameBufferAddress not found in iqooz8.dsc")
addr = int(m.group(1), 16)
needle = addr.to_bytes(4, "little")
count = fd.count(needle)
legacy = bytes.fromhex("00f020fe")
print(f"DSC PcdMipiFrameBufferAddress={m.group(1)}")
print(f"FD little-endian bytes {needle.hex(' ')} count: {count}")
print(f"legacy baseline bytes 00 f0 20 fe count: {fd.count(legacy)}")
if count <= 0:
    raise SystemExit("rebuilt FD does not contain the current DSC framebuffer address bytes")
PY

DSC_SHA_AFTER=$(sha256sum "$ROOT/Platform/Xiaomi/iqooz8Pkg/iqooz8.dsc" | awk '{print $1}')
MAP_SHA_AFTER=$(sha256sum "$ROOT/Platform/Xiaomi/iqooz8Pkg/Library/PlatformMemoryMapLib/PlatformMemoryMapLib.c" | awk '{print $1}')
FB_SHA_AFTER=$(sha256sum "$ROOT/Silicon/MediaTek/MediaTekPkg/Drivers/SimpleFbDxe/SimpleFbDxe.c" | awk '{print $1}')
[ "$DSC_SHA_AFTER" = "$DSC_SHA_BEFORE" ] || die "iqooz8.dsc changed during this build"
[ "$MAP_SHA_AFTER" = "$MAP_SHA_BEFORE" ] || die "PlatformMemoryMapLib.c changed during this build"
[ "$FB_SHA_AFTER" = "$FB_SHA_BEFORE" ] || die "SimpleFbDxe.c changed during this build"

if [ -f "$BASELINE_IMG" ]; then
  BASELINE_SHA_AFTER=$(sha256sum "$BASELINE_IMG" | awk '{print $1}')
  echo "baseline image sha256 after: $BASELINE_SHA_AFTER"
  [ "$BASELINE_SHA_AFTER" = "$BASELINE_SHA_BEFORE" ] || die "baseline image was modified"
fi

echo "MSYS2 UEFI build succeeded"
