#!/usr/bin/env bash
# Build a Linux AppImage from the cargo release binary.
#
# Prerequisites:
#   - cargo (stable rust toolchain pinned by rust-toolchain.toml)
#   - linuxdeploy (downloaded automatically into ./build/tools/ if missing)
#
# Output: build/AppDir/ + zju-connect-gui-<arch>.AppImage at the repo root.

set -euo pipefail

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

APP_NAME="zju-connect-gui"
HOST_ARCH="$(uname -m)"
TARGET_TRIPLE="${TARGET_TRIPLE:-x86_64-unknown-linux-musl}"
case "$TARGET_TRIPLE" in
  x86_64-*)  TARGET_ARCH="x86_64" ;;
  aarch64-*) TARGET_ARCH="aarch64" ;;
  *)
    echo "error: unsupported TARGET_TRIPLE '$TARGET_TRIPLE' for AppImage" >&2
    exit 1
    ;;
esac

BUILD_DIR="$REPO_ROOT/build"
APPDIR="$BUILD_DIR/AppDir"
TOOLS_DIR="$BUILD_DIR/tools"
OUTPUT_IMAGE="$REPO_ROOT/${APP_NAME}-${TARGET_ARCH}.AppImage"

mkdir -p "$BUILD_DIR" "$TOOLS_DIR"

# 1. Cross-aware release build (require eBPF unless caller explicitly opts out)
export ZJU_PERPROC_REQUIRE_EBPF="${ZJU_PERPROC_REQUIRE_EBPF:-1}"
echo "==> cargo build --release --target $TARGET_TRIPLE"
cargo build --release --target "$TARGET_TRIPLE"

BINARY="$REPO_ROOT/target/$TARGET_TRIPLE/release/$APP_NAME"
if [[ ! -x "$BINARY" ]]; then
  echo "error: release binary not found at $BINARY" >&2
  exit 1
fi

# 2. Fetch linuxdeploy if missing (atomic download, SHA-256 checked BEFORE the
#    binary is made executable or moved into place)
LINUXDEPLOY="$TOOLS_DIR/linuxdeploy-${HOST_ARCH}.AppImage"
if [[ ! -x "$LINUXDEPLOY" ]]; then
  echo "==> downloading linuxdeploy (${HOST_ARCH})"
  tmp_dl="$(mktemp "$TOOLS_DIR/linuxdeploy-${HOST_ARCH}.tmp.XXXXXX")"
  trap 'rm -f "$tmp_dl"' EXIT
  curl -fsSL --retry 3 \
    "https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-${HOST_ARCH}.AppImage" \
    -o "$tmp_dl"
  # Verify while it is still a non-executable temp file, so a tampered download
  # is never `chmod +x`ed and never lands at $LINUXDEPLOY; the trap above
  # deletes it on the failure path. The check stays optional because
  # linuxdeploy publishes a rolling `continuous` tag whose digest changes with
  # every release — a hard-coded value would go stale within days. Set
  # LINUXDEPLOY_SHA256 to make the download trustworthy for a given build.
  if [[ -n "${LINUXDEPLOY_SHA256:-}" ]]; then
    echo "${LINUXDEPLOY_SHA256}  ${tmp_dl}" | sha256sum -c -
  elif [[ "${ALLOW_UNVERIFIED_LINUXDEPLOY:-0}" == "1" ]]; then
    echo "warning: LINUXDEPLOY_SHA256 is not set; proceeding because ALLOW_UNVERIFIED_LINUXDEPLOY=1" >&2
  else
    echo "error: LINUXDEPLOY_SHA256 must be set to verify linuxdeploy (or set ALLOW_UNVERIFIED_LINUXDEPLOY=1 to opt out)" >&2
    exit 1
  fi
  chmod +x "$tmp_dl"
  mv "$tmp_dl" "$LINUXDEPLOY"
  trap - EXIT
else
  # A cached copy must pass the exact same verification gate as a fresh download.
  if [[ -n "${LINUXDEPLOY_SHA256:-}" ]]; then
    echo "${LINUXDEPLOY_SHA256}  ${LINUXDEPLOY}" | sha256sum -c -
  elif [[ "${ALLOW_UNVERIFIED_LINUXDEPLOY:-0}" == "1" ]]; then
    echo "warning: LINUXDEPLOY_SHA256 is not set; reusing cached linuxdeploy because ALLOW_UNVERIFIED_LINUXDEPLOY=1" >&2
  else
    echo "error: LINUXDEPLOY_SHA256 must be set to verify cached linuxdeploy (or set ALLOW_UNVERIFIED_LINUXDEPLOY=1 to opt out)" >&2
    exit 1
  fi
fi

# 3. Stage AppDir (layout matches packaging/linux/appimage-runtime-launcher.sh)
echo "==> staging $APPDIR"
rm -rf "$APPDIR"
RUNTIME_DIR="$APPDIR/usr/lib/${APP_NAME}/runtime"
mkdir -p "$APPDIR/usr/bin" \
  "$RUNTIME_DIR/bin" \
  "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/icons/hicolor/512x512/apps"

install -m 0755 "$BINARY" "$APPDIR/usr/bin/$APP_NAME"
install -m 0755 "$BINARY" "$RUNTIME_DIR/$APP_NAME"
if [[ -x "$REPO_ROOT/bin/zju-connect" ]]; then
  install -m 0755 "$REPO_ROOT/bin/zju-connect" "$RUNTIME_DIR/bin/zju-connect"
fi
stamp_inputs=("$RUNTIME_DIR/$APP_NAME")
if [[ -x "$RUNTIME_DIR/bin/zju-connect" ]]; then
  stamp_inputs+=("$RUNTIME_DIR/bin/zju-connect")
fi
sha256sum "${stamp_inputs[@]}" | awk '{print $1}' | sha256sum | awk '{print substr($1, 1, 16)}' > "$RUNTIME_DIR/.bundle-stamp"

cp "packaging/linux/${APP_NAME}.desktop" "$APPDIR/usr/share/applications/${APP_NAME}.desktop"
cp "assets/gemini.png" "$APPDIR/usr/share/icons/hicolor/512x512/apps/${APP_NAME}.png"

# Top-level AppImage requirements
cp "assets/gemini.png" "$APPDIR/${APP_NAME}.png"
cp "packaging/linux/${APP_NAME}.desktop" "$APPDIR/${APP_NAME}.desktop"
install -m 0755 "packaging/linux/appimage-runtime-launcher.sh" "$APPDIR/AppRun"

# 4. Run linuxdeploy with explicit OUTPUT path
echo "==> linuxdeploy"
ARCH="$TARGET_ARCH" OUTPUT="$OUTPUT_IMAGE" "$LINUXDEPLOY" \
  --appdir "$APPDIR" \
  --executable "$APPDIR/usr/bin/$APP_NAME" \
  --desktop-file "$APPDIR/${APP_NAME}.desktop" \
  --icon-file "$APPDIR/${APP_NAME}.png" \
  --output appimage

echo "==> $OUTPUT_IMAGE"
ls -lh "$OUTPUT_IMAGE"
