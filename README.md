# ZJU Connect GUI

Native desktop wrapper for the [`zju-connect`](https://github.com/Mythologyli/zju-connect) CLI,
built in Rust with [`cpui`](https://crates.io/crates/cpui) (a lightweight, CPU-rendered
immediate-mode GUI) and `cpui-desktop` (system tray).

No Electron, no Wails, no GPU context, and no local HTTP server — just a single native Rust
binary with a system tray icon.

## Building

Requires a stable Rust toolchain (pinned by `rust-toolchain.toml`).

```sh
# Linux
cargo build --release
cargo test

# Windows (see note below)
RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnullvm cargo build --release
```

### Windows build note

The host MSVC toolchain conflicts with `link.exe` from coreutils (a hard-link utility, not the
MSVC linker). The project uses the `x86_64-pc-windows-gnullvm` toolchain as a workaround, which
requires MinGW-w64 installed. See `.cargo/config.toml` for linker configuration. macOS and Linux
builds are unaffected.

### Linux builds (`gnu` + `legacy` ARM64 glibc 2.24)

Because `cpui`'s windowing stack loads X11 / Wayland / xkbcommon dynamically via `dlopen` at
runtime, the Linux GUI binaries target `*-unknown-linux-gnu` rather than static `musl`, while
still keeping `DT_NEEDED` restricted to base glibc/gcc libraries (`libc.so.6`, `libm.so.6`,
`libdl.so.2`, `libpthread.so.0`, `librt.so.1`, `libgcc_s.so.1`, `ld-linux-*.so.*`).

For older **ARM64 Linux (`glibc 2.24`)** environments, use the `legacy` build script (requires
Zig `0.13.x` and `cargo-zigbuild`):

```sh
bash scripts/build_linux_legacy.sh
# → target/aarch64-unknown-linux-gnu/release/zju-connect-gui
```

The script compiles with `cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.24`,
verifies that all required `GLIBC_*` symbol versions are `<= 2.24`, and asserts the minimal
`DT_NEEDED` whitelist. The `zju-connect` core itself remains a statically linked `CGO_ENABLED=0`
Go binary.

### Running as root on Linux (TUN / eBPF per-process proxy)

When running with `sudo`, preserve display environment variables so the GUI window can connect
to your Wayland or X11 session:

```sh
sudo -E ./zju-connect-gui
```

If started via plain `sudo` without `WAYLAND_DISPLAY`/`DISPLAY`, the app attempts to recover
them safely from `/run/user/<SUDO_UID>` and `/tmp/.X11-unix/`. Under X11, if access is still
denied, grant root local display access in your user terminal first: `xhost +SI:localuser:root`.

### Windows release builds

The official Windows artifacts link the VCRuntime **statically** while leaving the
Universal CRT dynamic (`static_vcruntime` in `build.rs`). The UCRT is a component of
Windows 10+, but `vcruntime140.dll` ships with the VC++ Redistributable — so the released
`.exe` runs on a stock Windows install with no prerequisites. The per-process proxy
additionally needs the bundled `windivert/` directory next to it (and admin rights, for
the WinDivert driver).

### Cross-compile from Linux to Windows

```sh
cargo build --release --target x86_64-pc-windows-gnu
# → target/x86_64-pc-windows-gnu/release/zju-connect-gui.exe
```

### Linux AppImage

The build script downloads `linuxdeploy` from its rolling `continuous` release and
refuses to run an unverified copy — that is the whole point of the gate, since the
downloader executes what it fetched. Pin the digest for the build you are making:

```sh
# Pin the digest of the linuxdeploy AppImage you trust, then build.
LINUXDEPLOY_SHA256=<sha256 of linuxdeploy-x86_64.AppImage> \
  bash scripts/build_linux_appimage.sh
# → zju-connect-gui-x86_64.AppImage
```

`linuxdeploy` publishes no `.sha256` sidecar and retags `continuous` on every
release, so there is nothing stable to hard-code. If you are building from a tree
you already trust and understand the risk, `ALLOW_UNVERIFIED_LINUXDEPLOY=1`
downgrades the gate to a warning:

```sh
ALLOW_UNVERIFIED_LINUXDEPLOY=1 bash scripts/build_linux_appimage.sh
```

## Release packages

`build-packages.yml` publishes one archive per platform (`.tar.gz` for Linux and
macOS, `.zip` for Windows):

- `zju-connect-gui-linux-x86_64.tar.gz`
- `zju-connect-gui-linux-arm64.tar.gz`
- `zju-connect-gui-linux-arm64-legacy.tar.gz` (`glibc <= 2.24`)
- `zju-connect-gui-macos-arm64.tar.gz`
- `zju-connect-gui-windows-x86_64` / `zju-connect-gui-windows-arm64`

Every archive unpacks to the same shape, with the GUI at the root and the
`zju-connect` core in `bin/` — the exact relative path the GUI launches, so
extracting the archive is all the setup there is:

```
zju-connect-gui          # zju-connect-gui.exe on Windows
bin/zju-connect          # bin\zju-connect.exe on Windows
```

The core is compiled from source at build time, from the `scmcc` branch of
[silicer/zju-connect](https://github.com/silicer/zju-connect) — a stable branch,
so the build tracks its tip rather than a pinned commit. The commit actually used
is resolved at build time, printed in the workflow log, and baked into the core's
version string (`zju-connect -version` and the startup banner), so any package
can be traced back to the exact source it contains. It is built rather than
downloaded because the SCMCC gateway needs the `-login-mode` switch (`browser` /
`device`), which no upstream release binary carries — that switch is the GUI's
客户端模式 setting.

The repository variables `ZJU_CONNECT_REPO`, `ZJU_CONNECT_REF` and
`ZJU_CONNECT_GO_VERSION` override those values without a code change. Point
`ZJU_CONNECT_REF` at a tag or a commit SHA when a reproducible build matters more
than tracking the branch.

Windows x86_64 additionally ships `windivert/` (`WinDivert.dll`,
`WinDivert64.sys`). The per-process proxy installs the signed WinDivert driver as
a kernel service the first time it runs, which needs administrator rights.
Windows arm64 has no `windivert/` — upstream publishes no ARM64 driver, and the
packet layer is compiled out there (the UI says so instead of offering a switch
that cannot work).

## Layout

```
src/
  backend/                   platform-agnostic core: launch options, settings
                             store, pending-connect store, fs_util, digest,
                             relaunch args, paths, external links (open EIP),
                             browser detection + file-picker fallback, proxy/
                             supervisor, and platform/ (windows elevation +
                             console signaling, unix impl)
  ui/                        cpui + cpui-desktop native frontend
    mod.rs                   module exports
    app.rs                   ZjuConnectApp: settings/logs tabs, modals, auto-save
    bridge.rs                CpuiBridge: bounded logs + lossless control queue
    captcha.rs               PNG decode to cpui::Bitmap & normalized click mapping
    linux_display.rs         Linux root display env recovery & CJK font fallbacks
    tray.rs                  cpui-desktop Tray wrapper (tooltip, dynamic menu)
  main.rs                    entrypoint: single-instance lock, ProxyManager init,
                             background tokio runtime, main-thread cpui::run,
                             graceful shutdown
  lib.rs                     re-exports backend and ui modules for tests
tests/
  proxy_manager.rs           integration tests (real shell-script mock binary)
assets/                      icons (gemini.png, gemini.ico, gemini.svg)
packaging/linux/             .desktop file + AppImage AppRun launcher
scripts/                     build_linux_legacy.sh + build_linux_appimage.sh
.github/workflows/           ci.yml + build-packages.yml
```

## Architecture notes

- `src/backend/proxy/manager.rs` directly spawns `zju-connect` via `tokio::process::Command`
  with stdin/stdout/stderr piped. Logs flow over pipes; `SubmitInput` writes to the child's stdin.
- On Windows, `src/backend/platform/windows_impl.rs` allocates a hidden console
  at startup so `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child_pid)` can
  deliver graceful shutdown to the child without a console window flashing.
  When TUN mode or per-process proxying is requested from a non-elevated process,
  the app calls `ShellExecuteW("runas")` to relaunch itself elevated, then quits;
  the elevated copy waits for the un-elevated parent's pid to exit, reads the
  pending-connect marker, and resumes the connection automatically.
- `cpui::run` runs on the main thread while a multi-thread `tokio` runtime drives
  `ProxyManager`, single-instance activation listening, OS termination signals,
  browser detection, and elevation handoff.
- Backend events cross threads via `CpuiBridge` (`src/ui/bridge.rs`), which keeps
  a bounded 1,000-line log buffer separately from a lossless control-event queue
  and wakes `App::update` through `cpui::Waker`. Events emitted before frame 1
  (e.g. during post-elevation resume) are retained and drained on startup.
- The system tray is provided by `cpui-desktop` (`src/ui/tray.rs`). It shows a
  dynamic status tooltip and a context menu (`显示主窗口` / `立即连接` or `断开连接`
  / `打开 EIP` / `退出`). Closing the main window hides to the tray when a tray
  icon is available (or exits directly when unavailable). Receiving an SMS or
  captcha prompt, or launching a second instance, automatically brings the main
  window back.
- Single-instance enforcement runs at startup
  (`platform::acquire_single_instance` in `src/main.rs`). Unix uses
  `flock(LOCK_EX|LOCK_NB)` on `data_dir/instance.lock`; Windows uses a
  `Local\` named mutex. A second launch signals the running instance to raise
  its window and exits cleanly with status 0.
- The browser file picker uses `cpui::FileDialog` on non-elevated launches and
  automatically falls back to `browser_detect::pick_browser_file_dialog()`
  (`zenity`/`kdialog`/`yad`/PowerShell/`osascript`) when elevated or when a
  desktop portal is unavailable (common on older `glibc 2.24` X11 systems).

## Per-process proxy

In "proxy only" mode (non-TUN) you can route a chosen set of applications
through the local SOCKS5 proxy instead of the whole machine. This is a
first-party implementation in `src/backend/proxy/perproc/`; no third-party
proxifier library is loaded.

Both platforms share the same userspace half: a small TCP relay that speaks
SOCKS5 to the zju-connect proxy, plus an interceptor that gets traffic to it.
They differ only in how the kernel side redirects — and in where the relay
listens: `0.0.0.0` on Windows (a reflected SYN targets the application's own
interface address, so a loopback-bound relay would never see it) and `127.0.0.1`
on Linux (the eBPF hook rewrites the destination to loopback up front).

- **Windows** (`perproc/windows.rs`): WinDivert captures outbound IPv4 TCP SYNs,
  looks up the owning process via `GetExtendedTcpTable`, and *reflects* the
  packet back in with the addresses swapped and the destination port replaced by
  the relay port. The application keeps thinking it talks to the real server;
  the relay learns the original destination from the accepted connection's
  local/peer addresses. Checksums are recomputed in-process (no dependency on
  `WinDivertHelperCalcChecksums`). A connection that cannot be attributed to a
  process is forwarded unchanged rather than dropped.
- **Linux** (`perproc/linux.rs` + the `ebpf/` crate): the aya-loaded eBPF object
  holds five cgroup socket-address programs, one sockops program and three
  scheduler tracepoints.
  `cgroup/connect4` and `cgroup/connect6` rewrite TCP `connect()` destinations to
  the loopback relay; `sockops/TCP_CONNECT_CB` records the original destination
  under the freshly-assigned source port (the `connect` hooks run before the port
  exists, so the mapping has to be written later). The three UDP programs are
  described below. The tracepoints keep the
  allowlist current between scans: `sched_process_exec` pushes the new thread
  group through a ring buffer that a dedicated thread wakes on immediately, so a
  program is proxied from its very first connection; `sched_process_exit` removes
  a dead thread group straight away instead of waiting for the 10-second scan;
  `sched_process_fork` extends the selection to a child that never execs (a daemon
  forking workers, which no exec tracepoint would ever report). The exec event is
  delivered asynchronously to a userspace thread, so a program that connects within
  microseconds of starting can still have its very first connection go out
  unproxied — the window is now the ring-buffer wakeup instead of the 10-second
  scan, but it is not zero.
  The cgroup programs are attached to the logged-in user's slice
  (`user-1000.slice`, or `user-<uid>.slice` for the invoking uid under
  `sudo`/`pkexec`/`doas`), not to this GUI's own leaf scope: on a systemd desktop
  a terminal-launched `xfreerdp` lives in a sibling `app-*.scope` — or, on X11,
  light-dm, SSH and tmux, in `session-<n>.scope` next to the manager unit — and
  would otherwise never be seen.

Notable design decisions, all of which exist to avoid the failure modes of
off-the-shelf proxifiers:

- **No per-source-port decision cache.** Decisions are keyed by the full
  4-tuple, and a fresh SYN always evicts any stale entry for its key, so
  ephemeral-port reuse cannot inherit an old verdict.
- **Proxy endpoint and self always bypass.** The relay's own upstream socket to
  the SOCKS proxy can never be captured back into the relay: on Windows the
  destination is compared against the configured proxy endpoint and our own pid
  is skipped, and on Linux our pid (plus the VPN client's) sits in a kernel-side
  exclusion array that wins over the allowlist. That is what makes a `*` process
  pattern safe.
- **The relay port is opened in the Windows Firewall.** Redirected connections
  arrive as inbound traffic, and VPN adapters are usually classified Public, so
  without an explicit inbound allow rule the firewall silently drops the
  reflected SYN: the proxy claims it started and the application just times out.
  The rule is scoped to this executable and the relay's TCP port, on all
  profiles, uses a fixed name so sessions do not accumulate rules, and is
  removed on stop.
- **Only the allowlist is redirected; the routing decision is made where the
  process list lives.** On Linux the kernel reports which process connected but
  the userspace relay resolves its executable name and decides between SOCKS5 and
  a direct dial, so editing the process list does not require reloading a
  program. The kernel only consults an allowlist of thread groups so that
  unrelated traffic is never rewritten.
- **Every connection is re-decided, and a live flow is never evicted.** A fresh
  SYN on a known 4-tuple ends the previous connection's bookkeeping before the
  new one is routed, and the NAT table only ages out entries that never got
  accepted or are already closed — an established RDP session is not swept away
  after a minute.
- **TCP and UDP on both backends.** On Windows every UDP flow of a listed
  process is relayed through the same SOCKS5 listener (one association per flow,
  replies synthesised back into the application's socket), so QUIC/HTTP3, DTLS
  and VOIP traffic is proxied too. On Linux the cgroup hooks need a source-port
  key: the `connect` hook fires before the kernel assigns one and the `sendmsg`
  hook is skipped for a socket that already called `connect()`, so
  `connect4` reserves a port itself with `bpf_bind` from a dedicated range
  (61000-61999); unconnected `sendto` sockets go through `cgroup/sendmsg4`
  instead, where the kernel has already autobound a port. Replies are restored by
  `cgroup/recvmsg4` and `cgroup/getpeername4`, so `getpeername()` still reports the
  real server (a QUIC stack validates it).
  Port 53 is deliberately exempt on both platforms: proxying a DNS query would make
  the SOCKS5 server dial the resolver outside the sangfor whitelist and get the whole
  tunnel shut down, which is worse than the local resolution documented below.

Limitations: needs administrator/root; on Windows it is IPv4-only (the
attribution table and the relay are IPv4) and x86_64-only (WinDivert ships no
ARM64 driver); on Linux the UDP path is IPv4-only as well (there is no
`sendmsg6`/`recvmsg6`/`getpeername6` pair, and a `sendmsg6`-only redirect cannot
restore the reply's source address), while TCP covers both families; on Linux it
needs kernel ≥ 5.8 (cgroup `connect` hooks, `bpf_link`
and `BPF_MAP_TYPE_RINGBUF` for the process-startup wakeup), attach rights on a
user-session cgroup, and a build that managed to compile the eBPF object. If the
scheduler tracepoints cannot be attached (no tracefs, no `CAP_PERFMON`) the three
of them are skipped together and the proxy logs that new processes may have their
first connection go out unproxied; the eBPF object's `kprobe`-equivalent paths are
deliberately not used as a fallback. A release built without nightly + `rust-src` +
`bpf-linker` still runs, but the per-process proxy refuses to start with an
actionable message. macOS has no backend, and the setting is ignored there with
a log line explaining why.

## Known limitations

- On Linux, `cpui::FileDialog` uses the desktop portal (or `zenity`/`kdialog`);
  when elevated or when no portal is available, the fallback file-picker uses
  `zenity`/`kdialog`/`yad`. On a desktop that ships none of them, pick a detected
  browser from the list instead.
- macOS compiles but is not exercised in CI.
- The per-process proxy has no macOS backend.
- **The per-process proxy does not put name resolution into the tunnel.** A
  proxied application still resolves hostnames locally, so
  `mstsc /v:<intranet-host>` / `xfreerdp /v:<intranet-host>` fails unless the
  name is in the local resolver's database; connecting by IP works. This is a
  real gap versus a TUN-mode launch, where DNS is hijacked through the tunnel
  interface.

  It is not closed by having a UDP path: both backends proxy UDP now (see below),
  but **port 53 is deliberately left direct** on both. The reason is the SOCKS5
  server, not the interceptor: proxying a DNS query would make zju-connect dial the
  resolver through the tunnel, and it refuses any destination outside the sangfor
  resource whitelist (a non-whitelisted destination terminates the whole L3 tunnel
  with a `SHUTDOWN` command). The association would be rejected and a rejected UDP
  associate turns into a resolver *timeout*, which is strictly worse than the local
  resolution this section documents. What a fix needs, and why it is deferred
  rather than half-done:

  1. `-dns-server-bind <loopback addr>` on the core. The core's own DNS server is
     the only resolver in this app that answers through the tunnel in proxy-only
     mode — it dials the server-issued DNS over the L3 stack, which is built
     whether or not TUN mode is on. The flag exists upstream
     (`init.go`, `main.go`); the address must stay inside 127.0.0.0/8 because the
     listener has no authentication and no source filtering.
  2. A **probe** before redirecting anything. The core logs "Starting DNS server
     at ..." *before* it binds, keeps running when the bind fails, and answers
     `NOERROR` with an empty answer section while the tunnel is coming up — an
     answer a stub resolver caches as "no such name". Redirecting only after a
     real answer has been observed is what keeps a failed tunnel from poisoning
     the resolver cache.
  3. A **third relay arm** pointing at the core's listener instead of the SOCKS5
     server, on both platforms. The UDP plumbing (hook arm, flow table, reply
     injection) already exists on both; what is missing is a UDP relay that
     forwards to `127.0.0.1:<core DNS port>` and a second destination arm for the
     hooks — the Linux `sendmsg4`/`connect4` path would send it to a different
     loopback port, and the Windows `handle_udp` path would hand it to a second
     pump. The eBPF side already has the shape it needs: `UDP_RELAY_PORT` is a
     single slot, so a `DNS_RELAY_PORT` slot plus a port-53 arm in `redirect_udp`
     is the whole kernel change.
  4. A decision about scope: redirecting *all* port 53 or only the allowlisted
     processes', and whether a truncated UDP answer may be retried over TCP 53
     (the core's listener is UDP-only, so hijacking the TCP retry would turn a
     slow lookup into a failure).

  Until that exists the honest workaround is a TUN-mode launch, or adding the
  name to the local resolver (`/etc/hosts`, or a Windows hosts entry).
- On GNOME the tray icon requires the AppIndicator/KStatusNotifierItem
  shell extension (KDE Plasma works out of the box).
- Credentials are stored in plaintext in `gui_settings.json` (`0600` on Unix)
  and passed to `zju-connect` via a temporary `0600` `--config` file (never on
  argv), which is deleted when the child exits.
