#!/usr/bin/env bash

set -euo pipefail

launcher_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if [[ -d "$launcher_dir/usr/lib/zju-connect-gui/runtime" ]]; then
  source_runtime_root="$(CDPATH= cd -- "$launcher_dir/usr/lib/zju-connect-gui/runtime" && pwd)"
elif [[ -d "$launcher_dir/../lib/zju-connect-gui/runtime" ]]; then
  source_runtime_root="$(CDPATH= cd -- "$launcher_dir/../lib/zju-connect-gui/runtime" && pwd)"
else
  echo "error: bundled runtime directory not found relative to $launcher_dir" >&2
  exit 1
fi

source_stamp_file="$source_runtime_root/.bundle-stamp"
source_stamp=""
if [[ -f "$source_stamp_file" ]]; then
  raw_stamp="$(tr -d '\r\n' < "$source_stamp_file")"
  if [[ "$raw_stamp" =~ ^[A-Za-z0-9._-]+$ ]]; then
    source_stamp="$raw_stamp"
  fi
fi
if [[ -z "$source_stamp" ]]; then
  if command -v sha256sum >/dev/null 2>&1 && [[ -f "$source_runtime_root/zju-connect-gui" ]]; then
    source_stamp="$(sha256sum "$source_runtime_root/zju-connect-gui" | awk '{print substr($1, 1, 16)}')"
  else
    source_stamp="unknown"
  fi
fi

# Both are set before the branch: `set -u` makes the cleanup trap below fail if a
# variable it reads was never assigned (the root branch never creates a state home).
temp_state_home=""
temp_runtime_root=""

# When running as root (TUN / eBPF mode), never execute from a user-writable
# $HOME cache directory: stage into a root-owned directory with mode 0700.
if [[ "$(id -u)" -eq 0 ]]; then
  runtime_cache_root="/run/zju-connect-gui/appimage"
  # Check the PARENT chain before creating anything: `install -d` follows an
  # existing symlink, so a local user who pre-created /run/zju-connect-gui as a
  # link to a directory they own would get the runtime staged into their tree.
  if [[ -L /run/zju-connect-gui || ( -e /run/zju-connect-gui && ! -d /run/zju-connect-gui ) ]]; then
    echo "error: /run/zju-connect-gui exists but is not a plain directory" >&2
    exit 1
  fi
  mkdir -m 0700 /run/zju-connect-gui 2>/dev/null || true
  if [[ ! -d /run/zju-connect-gui || -L /run/zju-connect-gui || ! -O /run/zju-connect-gui ]]; then
    echo "error: unsafe runtime parent directory: /run/zju-connect-gui" >&2
    exit 1
  fi
  chmod 0700 /run/zju-connect-gui
  if [[ -L "$runtime_cache_root" || ( -e "$runtime_cache_root" && ! -d "$runtime_cache_root" ) ]]; then
    echo "error: $runtime_cache_root exists but is not a plain directory" >&2
    exit 1
  fi
  mkdir -m 0700 "$runtime_cache_root" 2>/dev/null || true
  if [[ ! -d "$runtime_cache_root" || -L "$runtime_cache_root" || ! -O "$runtime_cache_root" ]]; then
    echo "error: unsafe runtime cache directory: $runtime_cache_root" >&2
    exit 1
  fi
  chmod 0700 "$runtime_cache_root"
else
  if [[ -n "${XDG_STATE_HOME:-}" ]]; then
    state_home="$XDG_STATE_HOME"
  elif [[ -n "${HOME:-}" ]]; then
    state_home="$HOME/.local/state"
  elif [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
    state_home="$XDG_RUNTIME_DIR"
  else
    state_home="$(mktemp -d "/tmp/zju-connect-gui-state-$(id -u).XXXXXX")"
    temp_state_home="$state_home"
  fi
  runtime_cache_root="$state_home/zju-connect-gui/appimage"
  mkdir -p "$runtime_cache_root"
  chmod 0700 "$runtime_cache_root"
fi

target_runtime_root="$runtime_cache_root/runtime-$source_stamp"
cleanup() {
  if [[ -n "$temp_runtime_root" && -d "$temp_runtime_root" ]]; then
    rm -rf "$temp_runtime_root"
  fi
  # Only set when neither XDG_STATE_HOME, HOME nor XDG_RUNTIME_DIR was available
  # and a throwaway directory had to be created; removing it keeps a script that
  # dies before `exec` from leaking a state home. After `exec` the process is the
  # GUI and the directory is its state home, so it must survive — the trap only
  # fires on the pre-`exec` failure paths and on a signal.
  if [[ -n "$temp_state_home" && -d "$temp_state_home" ]]; then
    rm -rf "$temp_state_home"
  fi
}
trap cleanup EXIT

stage_runtime() {
  if [[ "$source_stamp" != "unknown" ]] && \
     [[ -x "$target_runtime_root/zju-connect-gui" ]] && \
     [[ ! -x "$source_runtime_root/bin/zju-connect" || -x "$target_runtime_root/bin/zju-connect" ]]; then
    return 0
  fi
  temp_runtime_root="$(mktemp -d "$runtime_cache_root/runtime-$source_stamp.tmp.XXXXXX")"
  chmod 0700 "$temp_runtime_root"
  if [[ "$(id -u)" -eq 0 ]]; then
    # Root executes the staged binary, so refuse any symlink inside the
    # bundled runtime tree rather than dereferencing it with `cp -L` (which
    # would read arbitrary symlink targets as root).
    if [[ -n "$(find "$source_runtime_root" -type l -print -quit)" ]]; then
      echo "error: refusing to stage runtime containing symlinks: $source_runtime_root" >&2
      exit 1
    fi
    cp -r --no-preserve=ownership "$source_runtime_root/." "$temp_runtime_root/"
    chown -R 0:0 "$temp_runtime_root"
    chmod -R go-w "$temp_runtime_root"
    chmod 0700 "$temp_runtime_root"
    chmod 0755 "$temp_runtime_root/zju-connect-gui"
    if [[ -f "$temp_runtime_root/bin/zju-connect" ]]; then
      chmod 0755 "$temp_runtime_root/bin/zju-connect"
    fi
  else
    cp -a "$source_runtime_root/." "$temp_runtime_root/"
    chmod -R u+w "$temp_runtime_root"
  fi
  if [[ "$source_stamp" == "unknown" ]]; then
    # Keep unknown-stamp runs isolated so a new launch never deletes a live
    # instance's runtime directory.
    target_runtime_root="$temp_runtime_root"
    temp_runtime_root=""
    return 0
  fi
  rm -rf "$target_runtime_root"
  mv -T "$temp_runtime_root" "$target_runtime_root"
  temp_runtime_root=""
}

if command -v flock >/dev/null 2>&1; then
  lock_file="$runtime_cache_root/.stage.lock"
  exec 9>"$lock_file"
  flock 9
  stage_runtime
  exec 9>&-
else
  stage_runtime
fi

exec "$target_runtime_root/zju-connect-gui" "$@"
