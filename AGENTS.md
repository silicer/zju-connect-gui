# AGENTS.md

Operational guide for AI agents (and humans pairing with them) working on
this repository.

## Repo at a glance

- Language: Rust (edition 2021, stable toolchain pinned by `rust-toolchain.toml`).
- UI: Native CPU-rendered immediate-mode desktop GUI built with `cpui` (`0.4`)
  and `cpui-desktop` (`0.4` system tray) — no GPU context, no webview, no local
  HTTP server.
- Async: tokio multi-thread runtime runs in the background while `cpui::run`
  owns the main thread; child supervision lives in `src/backend/proxy/manager.rs`.
- Image decoding: `image` (PNG/JPEG/GIF/BMP/WebP) is an unconditional dependency
  across all platforms (including macOS) for decoding `assets/gemini.png` and
  graphical captchas into `cpui::Bitmap`.

## Hard rules

- **Never re-introduce the Go tree** or any of its build artifacts. The Wails
  webview was the original reason for this rewrite — bringing it back is a
  regression.
- **Don't strip the Linux fallback to start_kill** in `proxy::manager`. SIGINT
  / CTRL_BREAK can fail (process already dying, console missing) and the kill
  fallback after the grace period mirrors the original Go semantics.
- **Don't pass CREATE_NO_WINDOW to spawned children** on Windows. That detaches
  the child from any console handle, which breaks `GenerateConsoleCtrlEvent`.
  The hidden console allocated by `platform::init_console_for_signaling` is
  load-bearing.
- **Never put the VPN password on a command line.** It goes into a `0o600`
  config file passed via `--config` (see `LaunchOptions::write_private_config`
  and `child_config_path_for` in `proxy::manager`), and the file is deleted when
  the child exits. argv is world-readable to every local user. The file name is
  unique per start attempt (`gui_child.<generation>.<random>.toml`) so a losing
  concurrent `start()` can only ever delete its own file; `cleanup_stale_child_configs`
  sweeps leftovers at startup.
- **Secrets on disk go through `backend::fs_util`**, never `fs::write`/`File::create`:
  atomic rename, `O_NOFOLLOW`, `0o600`, and a protected user-only DACL on Windows
  applied to the still-open temp file before any plaintext is written. Use
  `write_private` for files only this process and its children read
  (`gui_child*.toml`), and `write_private_for_user` for files a later
  non-elevated launch must still open (`gui_settings.json`, pending-connect
  markers) — it hands ownership back to the invoking user under `sudo`/`pkexec`
  and adds the desktop shell SID under Over-the-Shoulder UAC.
- **Reading a secret back also goes through `backend::fs_util::read_private_for_user`**,
  never `fs::read`: `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`, a regular-file
  check, a single-link check (hardlink abuse), an owner check under elevation
  (must be the invoking user or root), and a hard byte cap. A plain `fs::read` on
  `gui_settings.json` under `sudo` lets any local user symlink it at another
  account's `0600` file and have root hand them the plaintext VPN password.
- **`scripts/build_linux_appimage.sh` is fail-closed on `linuxdeploy`**: it
  executes the AppImage it downloaded, so an unverified copy is a code-execution
  sink. `LINUXDEPLOY_SHA256` must be set, or the caller must explicitly pass
  `ALLOW_UNVERIFIED_LINUXDEPLOY=1`. The cached-copy branch applies the same gate —
  do not "optimize" it back into a skip.
- **Don't re-introduce a third-party proxifier** (ProxyBridge, Proxifier, ...)
  for the per-process proxy. It is implemented in `proxy::perproc`: WinDivert
  packet reflection on Windows, cgroup/eBPF socket-address rewriting on Linux.
  Both replace the library completely — no DLL/so loading, no in-process relay
  owned by someone else.
- **Never load or install an unverified `WinDivert.dll` / `WinDivert64.sys`.**
  Both files are pinned by SHA-256 in `proxy::windivert` (`DLL_SHA256`,
  `DRIVER_SHA256`) and every path that copies or loads one must go through
  `open_regular_nofollow_read` + `read_bounded` (or `verify_open_file_for_load`
  for an already-open handle) — the hash is computed over the bytes that are then
  used, never over a path that is re-opened afterwards. The DLL is loaded *by an
  elevated process* from a directory the user can write to, and the driver is
  loaded by the kernel: an unchecked swap is a local privilege escalation, and for
  the driver a bring-your-own-vulnerable-driver attack. `backend::digest` holds the
  hashing helpers (and is the only reason `sha2` is a dependency — keep it that
  way rather than declaring it unused).

## Where things live

```
src/
  backend/                     OS-agnostic core
    launch_options.rs          fields + normalize + validate + build_args;
                               password is written to a private --config file
                               (write_private_config), never into argv;
                               login_mode_device emits -login-mode
                               browser/device (never the core's `auto`)
    settings_store.rs          gui_settings.json (reapplies fixed defaults
                               on load AND save); with_legacy_dir reads a
                               pre-move file next to the executable once
    pending_connect_store.rs   gui_pending_connect.json with 5-min TTL
    fs_util.rs                 write_private: atomic temp+rename, O_NOFOLLOW,
                               0o600 on unix, user-only DACL on Windows
    digest.rs                  SHA-256 helpers for the pinned WinDivert binaries
    relaunch_args.rs           --resume-pending-connect --wait-parent-pid=N
    paths.rs                   resolve_app_dir() = parent of current_exe (the
                               read-only install dir: bundled binaries, captcha
                               PNG, child cwd); resolve_data_dir() = per-user
                               writable state (settings, pending marker,
                               instance lock)
    external_links.rs          open_eip (opens the EIP portal in the
                               configured browser — new window by default,
                               OS default handler when unset; never touches
                               the browser's proxy settings) + EIP_URL
    browser_detect.rs          installed-browser detection (Windows registry
                               StartMenuInternet + known paths, unix PATH
                               scan) + native file-picker fallback (PowerShell
                               / zenity / kdialog / yad / osascript)
    proxy/                     supervisor + helpers
      manager.rs               ProxyManager, supervise_child task,
                               retry/readiness/eip-open generation logic.
                               The automatic EIP open is latched once per GUI
                               run (`eip_opened`), never re-armed by a
                               reconnect
      perproc/                 per-process proxy (no third-party proxifier)
        mod.rs                 ProcessPolicy, PerProcProxy facade, is_active
        relay.rs               userspace SOCKS5 relay + NAT table/resolver
        socks5.rs              minimal SOCKS5 client (CONNECT + UDP ASSOCIATE,
                               RFC 1928/1929)
        udp.rs                 per-flow UDP pump over SOCKS5 associations
        packet.rs              IPv4/IPv6 TCP/UDP parse, rewrite, build
        windows.rs             WinDivert capture, SYN reflection (x86_64)
        linux.rs               aya loader: connect4+connect6 (TCP), connect4+
                               sendmsg4+recvmsg4+getpeername4 (UDP), sockops and
                               three sched tracepoints, plus the userspace
                               datagram relay
        ebpf/                  #![no_std] eBPF crate (workspace member)
      windivert.rs             WinDivert kernel driver ensure/install/start
                               (Windows only, no-op elsewhere)
      logs.rs                  chunked stream reader + prompt detection
      readiness.rs             HTTP-bind dial poll
      captcha.rs               60s deadline, size-stable file polling
      retry.rs                 ±20% jitter exponential backoff
    platform/                  cfg-gated: windows_impl.rs vs unix_impl.rs
                               public API: is_process_elevated,
                               relaunch_self_elevated, signal_child_to_quit,
                               wait_for_process_exit, escape_arg,
                               init_console_for_signaling,
                               acquire_single_instance, SingleInstanceGuard
  ui/                          cpui + cpui-desktop native desktop frontend
    mod.rs                     module exports
    app.rs                     ZjuConnectApp (cpui::App): settings/logs tabs,
                               debounced auto-save, modals, quit confirmation,
                               dual-fallback browser file picker, tray lifecycle
    bridge.rs                  CpuiBridge (UiBridge): bounded log buffer +
                               lossless control queue + cpui::Waker wakeup
    captcha.rs                 base64 PNG decode to cpui::Bitmap, normalized
                               click mapping, JSON stdin payload formatting
    linux_display.rs           Linux root (sudo) display env recovery (called
                               single-threaded before Tokio starts) and CJK
                               font fallbacks (including legacy glibc 2.24)
    tray.rs                    cpui-desktop Tray wrapper (created on UI thread,
                               dynamic tooltip and menu, graceful degradation)
  main.rs                      console init, Linux root display env recovery,
                               single-instance lock acquire, stale core cleanup,
                               background tokio runtime + ProxyManager,
                               elevation resume, main-thread cpui::run,
                               guaranteed graceful shutdown
tests/
  proxy_manager.rs             integration tests with shell-script mock binary
scripts/
  build_linux_legacy.sh        cargo-zigbuild build for aarch64 glibc <= 2.24
                               with GLIBC symbol & DT_NEEDED whitelist checks
  build_linux_appimage.sh      AppImage packaging (fail-closed on linuxdeploy)
```

## The zju-connect core

The GUI never bundles its own VPN implementation: it spawns `bin/zju-connect`
(`LaunchOptions::build_args` + `ProxyManager`). That binary is **built from
source** by `build-packages.yml`, not downloaded — the SCMCC gateway needs the
`-login-mode` switch, which no upstream release binary carries.

- Repo/branch: `silicer/zju-connect`. `ZJU_CONNECT_REF` at the top of the
  workflow names the `scmcc` branch, which is stable, so the build tracks its tip
  rather than a pinned commit. That means two builds of the same GUI commit can
  ship different cores — so the commit actually built is resolved at build time
  (`git rev-parse HEAD` after checkout), printed in the log, and baked into the
  version string. Never bake the ref name itself into the binary: with a branch
  ref it would read `scmcc`, which identifies nothing. Point `ZJU_CONNECT_REF` at
  a tag or SHA when reproducibility beats tracking.
- Toolchain: `ZJU_CONNECT_GO_VERSION`; the core's `go.mod` requires 1.25.6.
- Build: `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X
  main.zjuConnectVersion=<resolved sha>"`. No cgo, so every target cross-compiles
  from any runner. The core's own upstream workflow also sets `-X
  main.CommitID=<sha>`; we fold that into `zjuConnectVersion` instead, which the
  startup banner and `zju-connect -version` both print.
- `-login-mode` is always passed explicitly (`browser` by default, `device` when
  the UI's 客户端模式 box is ticked). Passing nothing would let the core's `auto`
  heuristic choose an identity the user did not ask for.
- Linux asserts the `zju-connect` core is statically linked; macOS cannot (every
  Mach-O binary links libSystem), and Windows is not asserted at all.

## Linux builds and the `legacy` (ARM64 glibc 2.24) target

`cpui`'s windowing stack (`winit` / `softbuffer`) loads `libX11`, `libwayland-client`,
and `libxkbcommon` via `dlopen` at runtime, so the GUI cannot be shipped as a
fully static `musl` binary.

- Standard Linux builds target `x86_64-unknown-linux-gnu` and
  `aarch64-unknown-linux-gnu`, and CI verifies that `DT_NEEDED` contains only
  base glibc/gcc libraries (`libc.so.6`, `libm.so.6`, `libdl.so.2`,
  `libpthread.so.0`, `librt.so.1`, `libgcc_s.so.1`, `ld-linux-*.so.*`).
- The **`legacy`** target (`scripts/build_linux_legacy.sh`) builds
  `aarch64-unknown-linux-gnu.2.24` with `--features prefer-x11`, `cargo-zigbuild`,
  and Zig `0.13.0`, asserting both that every required `GLIBC_*` symbol version
  is `<= 2.24` and that `DT_NEEDED` stays inside the minimal base whitelist.
- On non-elevated Linux desktops where `xdg-desktop-portal` is absent (common
  on older `glibc 2.24` X11 systems), `cpui::FileDialog` returns `Unavailable`
  and the UI automatically falls back to `browser_detect::pick_browser_file_dialog()`.
  Elevated launches always go straight to `browser_detect::pick_browser_file_dialog()`
  to preserve Unix `deescalate()`.

## Adding a new launch_options field

1. Add the field to `LaunchOptions` in `src/backend/launch_options.rs`.
2. If it has a default, add a `DEFAULT_*` constant and seed it in
   `normalize_launch_options`.
3. If it's user-tunable, add the control in `ZjuConnectApp::render_settings_tab`
   in `src/ui/app.rs` and call `self.mark_dirty(...)` (text inputs) or
   `self.persist_now(...)` (toggles/selects) on change.
4. Update `build_args` (or `write_private_config` for secrets) if it should reach
   the CLI.
5. Add a unit test in `launch_options.rs` if the value goes through validation
   or normalization.

## Adding a backend → UI event

1. Extend `ProxyEvent` in `src/backend/proxy/manager.rs`.
2. Emit it from the appropriate manager state transition.
3. Handle the variant in `ZjuConnectApp::handle_proxy_event` in `src/ui/app.rs`
   (and in `CpuiBridge::push_notification` in `src/ui/bridge.rs` if it should
   raise the window when closed to tray).

## Verification gates (run before committing)

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Windows-only code is cfg-gated out of a Linux host build, so check it explicitly:

```sh
cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings
```

macOS-only code is gated out of both, so check it too. `rustup target add
x86_64-apple-darwin` needs a full SDK download; `-Zbuild-std` builds the
standard library from `rust-src` instead, so a nightly toolchain is enough:

```sh
RUSTUP_TOOLCHAIN=nightly cargo clippy --target x86_64-apple-darwin \
  --all-targets -Zbuild-std=std,panic_abort -- -D warnings
```

Neither cross target can run the tests, so these are compile-only gates. A cfg
predicate that is wrong for a platform (a helper gated `all(unix,
not(macos))` while its only caller compiles everywhere) is caught by them but
never by the host build.

The eBPF object is built by `build.rs` and needs a nightly toolchain with
`rust-src` plus `bpf-linker`. Without one, `build.rs` writes an empty
placeholder and the per-process proxy refuses to start on Linux with an
actionable message — but that degraded mode is a **test blind spot**:
`linux.rs`'s object-structure unit test returns early on an empty object, so it
passes without testing anything. Set `ZJU_PERPROC_REQUIRE_EBPF=1` (as CI does)
to make a missing object a hard error, `ZJU_PERPROC_SKIP_EBPF=1` to skip the
attempt deliberately, or `ZJU_PERPROC_EBPF_TOOLCHAIN=<name>` to pick the
nightly. Setting both SKIP and REQUIRE panics on purpose.

## What's deferred (intentionally)

- macOS validation (compiles, not exercised on CI)

## Known build pitfalls

- On Windows, the MSVC toolchain (`stable-x86_64-pc-windows-msvc`) conflicts
  with `link.exe` from coreutils (a Unix hard-link tool). Build with
  `RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnullvm` instead. Requires
  MinGW-w64 (e.g. `scoop install mingw-mstorsjo-llvm-ucrt`).
