#!/usr/bin/env bash
# Build the legacy Linux ARM64 binary (glibc <= 2.24) using cargo-zigbuild.
#
# Prerequisites:
#   - cargo (stable rust toolchain pinned by rust-toolchain.toml) with
#     aarch64-unknown-linux-gnu target installed
#   - zig (0.13.x+)
#   - cargo-zigbuild (0.19.x+)
#
# Output: target/aarch64-unknown-linux-gnu/release/zju-connect-gui

set -euo pipefail

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

APP_NAME="zju-connect-gui"
TARGET_TRIPLE="aarch64-unknown-linux-gnu"
GLIBC_MAX="2.24"
ZIGBUILD_TARGET="${TARGET_TRIPLE}.${GLIBC_MAX}"
BINARY="target/${TARGET_TRIPLE}/release/${APP_NAME}"

for tool in cargo zig cargo-zigbuild readelf; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: required tool '$tool' not found on PATH" >&2
    case "$tool" in
      zig)
        echo "  Install Zig 0.13.0 from https://ziglang.org/download/" >&2
        ;;
      cargo-zigbuild)
        echo "  Install with: cargo install --locked cargo-zigbuild --version 0.20.1" >&2
        ;;
    esac
    exit 1
  fi
done

# Require eBPF by default so release/legacy packages never silently ship a
# broken per-process proxy (target kernel is 5.15+, which supports eBPF).
export ZJU_PERPROC_REQUIRE_EBPF="${ZJU_PERPROC_REQUIRE_EBPF:-1}"

echo "==> cargo zigbuild --release --target ${ZIGBUILD_TARGET} --features prefer-x11"
cargo zigbuild --release --target "${ZIGBUILD_TARGET}" --features prefer-x11

if [[ ! -x "$BINARY" ]]; then
  echo "error: built binary not found at $BINARY" >&2
  exit 1
fi

echo "==> Verifying GLIBC symbol versions <= ${GLIBC_MAX} for ${BINARY}"
version_output="$(readelf --version-info "$BINARY")"
bad_versions="$(
  printf '%s\n' "$version_output" \
    | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' \
    | sort -uV \
    | awk -v max="$GLIBC_MAX" '
      BEGIN {
        split(max, m, ".")
        max_maj = m[1] + 0
        max_min = m[2] + 0
        max_pat = (length(m) >= 3 ? m[3] + 0 : 0)
      }
      {
        ver = substr($0, 7)
        split(ver, v, ".")
        maj = v[1] + 0
        min = v[2] + 0
        pat = (length(v) >= 3 ? v[3] + 0 : 0)
        if (maj > max_maj || (maj == max_maj && min > max_min) || (maj == max_maj && min == max_min && pat > max_pat)) {
          print $0
        }
      }'
)"
if [[ -n "$bad_versions" ]]; then
  echo "error: ${BINARY} requires glibc symbols newer than ${GLIBC_MAX}:" >&2
  printf '  %s\n' $bad_versions >&2
  exit 1
fi
echo "OK: all required GLIBC symbol versions are <= ${GLIBC_MAX}"

echo "==> Verifying minimal DT_NEEDED whitelist for ${BINARY}"
dyn_output="$(readelf -d "$BINARY")"
needed_libs="$(
  printf '%s\n' "$dyn_output" \
    | awk '/\(NEEDED\)/ { gsub(/^.*\[|\].*$/, "", $0); print $0 }'
)"
if [[ -z "$needed_libs" ]]; then
  echo "error: could not read DT_NEEDED entries from ${BINARY}" >&2
  exit 1
fi
bad_libs=""
while IFS= read -r lib; do
  [[ -z "$lib" ]] && continue
  case "$lib" in
    libc.so.6|libm.so.6|libdl.so.2|libpthread.so.0|librt.so.1|libgcc_s.so.1|ld-linux-aarch64.so.1)
      ;;
    *)
      bad_libs="${bad_libs}"$'\n'"  ${lib}"
      ;;
  esac
done <<< "$needed_libs"

if [[ -n "$bad_libs" ]]; then
  echo "error: ${BINARY} has unexpected DT_NEEDED entries:${bad_libs}" >&2
  exit 1
fi

echo "OK: DT_NEEDED entries are within minimal base whitelist:"
printf '  %s\n' $needed_libs
ls -lh "$BINARY"
