#!/usr/bin/env bash
#
# Cross-compile warden.exe (and warden-nmh.exe) for Windows, from macOS or Linux.
#
#   ./tools/build-windows.sh
#
# Why this is not just `cargo build --target x86_64-pc-windows-gnu`:
#
#   * mingw-w64 is not needed, and on this machine could not be installed at all
#     (the Homebrew bottle downloaded corrupt and a hand-extracted one had an
#     unrelocatable crt2.o). Zig ships a complete C toolchain AND its own COFF
#     linker, so it replaces mingw entirely.
#   * `rusqlite` with the `bundled` feature compiles SQLite from C, so a working
#     C compiler for the TARGET is required, not just a linker.
#   * cc-rs invokes the compiler as `x86_64-w64-mingw32-gcc` and passes
#     `--target=x86_64-pc-windows-gnu`, a triple zig's clang rejects. Both are
#     handled by the shims below.
#   * `getrandom` needs an import library, so a `dlltool` must exist; zig
#     provides one.
#
# The result is a self-contained PE32+ that imports only KERNEL32 and bcrypt —
# both present on any Windows 7+ — so no Visual C++ redistributable is needed.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="x86_64-pc-windows-gnu"
ZIG_VERSION="${ZIG_VERSION:-0.17.0}"
WORK="${WARDEN_WIN_WORK:-$ROOT/.winbuild}"
DIST="$ROOT/dist"

say() { printf '%s\n' "$*"; }
ok()  { printf '  ✓ %s\n' "$*"; }
warn(){ printf '  ! %s\n' "$*"; }
die() { printf '  ✗ %s\n' "$*" >&2; exit 1; }

mkdir -p "$WORK"

# --------------------------------------------------------------------------- #
# 1. zig
# --------------------------------------------------------------------------- #
ZIG=""
if command -v zig >/dev/null 2>&1; then
  ZIG="$(command -v zig)"; ok "zig (system): $ZIG"
elif [ -x "$WORK/zig/zig" ]; then
  ZIG="$WORK/zig/zig"; ok "zig (cached): $ZIG"
else
  case "$(uname -m)" in
    arm64|aarch64) ZARCH="aarch64" ;;
    *)             ZARCH="x86_64" ;;
  esac
  case "$(uname -s)" in
    Darwin) ZOS="macos" ;;
    Linux)  ZOS="linux" ;;
    *)      die "unsupported build host: $(uname -s)" ;;
  esac
  URL="https://ziglang.org/download/${ZIG_VERSION}/zig-${ZARCH}-${ZOS}-${ZIG_VERSION}.tar.xz"
  say "  downloading zig ${ZIG_VERSION} for ${ZARCH}-${ZOS}…"
  # Resume across attempts: this download has failed part-way on this network.
  for attempt in 1 2 3; do
    curl -L --fail --retry 3 --retry-delay 2 -C - -o "$WORK/zig.tar.xz" "$URL" || true
    if xz -t "$WORK/zig.tar.xz" 2>/dev/null; then break; fi
    warn "download incomplete (attempt $attempt), retrying"
  done
  xz -t "$WORK/zig.tar.xz" 2>/dev/null || die "could not download a valid zig archive"
  rm -rf "$WORK/zig.tmp"; mkdir -p "$WORK/zig.tmp"
  tar -xJf "$WORK/zig.tar.xz" -C "$WORK/zig.tmp"
  SRC="$(find "$WORK/zig.tmp" -maxdepth 1 -type d -name 'zig-*' | head -1)"
  [ -n "$SRC" ] || die "unexpected zig archive layout"
  rm -rf "$WORK/zig"; mv "$SRC" "$WORK/zig"
  ZIG="$WORK/zig/zig"; chmod +x "$ZIG"
  ok "zig ${ZIG_VERSION} -> $ZIG"
fi
"$ZIG" version >/dev/null || die "zig is not runnable"

# --------------------------------------------------------------------------- #
# 2. mingw-named shims that actually call zig
# --------------------------------------------------------------------------- #
SHIM="$WORK/shim"
mkdir -p "$SHIM"
for tool in gcc cc dlltool; do
  case "$tool" in
    dlltool)
      cat > "$SHIM/x86_64-w64-mingw32-$tool" <<EOF
#!/bin/bash
exec "$ZIG" dlltool "\$@"
EOF
      ;;
    *)
      # Drop cc-rs's "--target=x86_64-pc-windows-gnu": zig's clang cannot parse
      # the -pc- triple ("UnknownOperatingSystem") and we supply our own.
      cat > "$SHIM/x86_64-w64-mingw32-$tool" <<EOF
#!/bin/bash
args=()
for a in "\$@"; do
  case "\$a" in
    --target=*) ;;
    *) args+=("\$a") ;;
  esac
done
exec "$ZIG" cc -target $TARGET "\${args[@]}"
EOF
      ;;
  esac
  chmod +x "$SHIM/x86_64-w64-mingw32-$tool"
done
for tool in ar ranlib; do
  printf '#!/bin/bash\nexec "%s" ar "$@"\n' "$ZIG" > "$SHIM/x86_64-w64-mingw32-$tool"
  chmod +x "$SHIM/x86_64-w64-mingw32-$tool"
done
ok "toolchain shims in ${SHIM#$ROOT/}"

# --------------------------------------------------------------------------- #
# 3. rust target + linker wrappers
# --------------------------------------------------------------------------- #
rustup target list --installed 2>/dev/null | grep -qx "$TARGET" \
  || { say "  adding rust target $TARGET…"; rustup target add "$TARGET"; }
ok "rust target $TARGET"

cat > "$SHIM/zigcc" <<EOF
#!/bin/bash
exec "$ZIG" cc -target $TARGET "\$@"
EOF
chmod +x "$SHIM/zigcc"

if ! command -v cargo-zigbuild >/dev/null 2>&1; then
  say "  installing cargo-zigbuild (one-off, ~1 min)…"
  cargo install cargo-zigbuild --locked || die "could not install cargo-zigbuild"
fi
ok "cargo-zigbuild present"

# --------------------------------------------------------------------------- #
# 4. build
# --------------------------------------------------------------------------- #
export PATH="$SHIM:$WORK/zig:$PATH"
say ""
say "  building ${TARGET} (SQLite + LTO; a couple of minutes)…"
( cd "$ROOT/rust" && cargo zigbuild --release --target "$TARGET" )

OUT="$ROOT/rust/target/$TARGET/release"
mkdir -p "$DIST"
for f in warden.exe warden-nmh.exe; do
  [ -f "$OUT/$f" ] || die "expected $OUT/$f, not produced"
  cp "$OUT/$f" "$DIST/$f"
done
cp "$ROOT/start.ps1" "$DIST/start.ps1" 2>/dev/null || true
ok "staged into ${DIST#$ROOT/}"

say ""
say "  artifacts:"
for f in "$DIST"/warden.exe "$DIST"/warden-nmh.exe; do
  printf '    %-16s %6.1f MB  %s\n' "$(basename "$f")" \
    "$(echo "scale=1; $(stat -f%z "$f" 2>/dev/null || stat -c%s "$f")/1048576" | bc)" \
    "$(file -b "$f" | cut -c1-52)"
done
say ""
warn "Built, but NOT RUN — no Windows host was available to execute it."
warn "The blocking stack (hosts, DNS, proxy, extension) is platform-neutral and"
warn "covered by the test suite; the Windows-specific backends are not."
