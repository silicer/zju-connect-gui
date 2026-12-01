//! Build script.
//!
//! Two jobs:
//!
//! 1. Windows only: embed the executable icon. `embed-resource` compiles
//!    `assets/app.rc` (which references `assets/gemini.ico` via a standard `ICON`
//!    statement) into a machine-appropriate resource object and links it into the
//!    binary via `cargo:rustc-link-arg`. The rc file is used instead of passing
//!    the .ico directly because the underlying compilers (rc.exe / windres) accept
//!    .ico inputs inconsistently, while `ICON` statements are universally
//!    supported.
//!
//!    Unlike a committed `.syso` file in the crate root — which rustc links
//!    unconditionally for *every* Windows target and would break aarch64 builds
//!    with an x64 machine-type mismatch — this generates the object for the exact
//!    target being built.
//!
//! 2. Linux only: cross-compile the eBPF object that implements per-process
//!    proxying (`src/backend/proxy/perproc/ebpf`) and drop it in `OUT_DIR`, where
//!    `linux.rs` embeds it with `aya::include_bytes_aligned!`.
//!
//! The eBPF half needs a nightly toolchain, `rust-src` and `bpf-linker`; it cannot
//! be built by the stable toolchain that builds the rest of the application. A
//! missing toolchain must not fail the whole build — a stable-only release still
//! works for TUN mode — so on failure we write an **empty** placeholder and print
//! a warning. `linux.rs` refuses to start with an actionable message when the
//! embedded object is empty. Set `ZJU_PERPROC_SKIP_EBPF=1` to skip the attempt, and
//! `ZJU_PERPROC_REQUIRE_EBPF=1` to make a failure fatal — release packaging sets the
//! latter, because a package that silently lacks the object ships a Linux build where
//! the feature the user asked for does nothing.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // `embed_resource` looks for `rc.exe`/`llvm-rc` on `PATH` and silently does
        // nothing when it cannot find one, which would ship a Windows binary without
        // its icon and manifest. Watch `PATH` so switching toolchains rebuilds.
        println!("cargo:rerun-if-env-changed=PATH");
        embed_resource::compile("assets/app.rc", embed_resource::NONE);
        println!("cargo:rerun-if-changed=assets/app.rc");
        println!("cargo:rerun-if-changed=assets/gemini.ico");
    }

    // Windows/MSVC only (a no-op on every other target): link the VCRuntime
    // statically while leaving the Universal CRT dynamic. The UCRT is part of
    // Windows 10+, but `vcruntime140.dll` ships with the VC++ Redistributable —
    // this keeps the release zip independent of it without paying the size cost
    // (and the UCRT pinning) of a fully static CRT.
    static_vcruntime::metabuild();

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        println!("cargo:rerun-if-changed={EBPF_DIR}/src");
        println!("cargo:rerun-if-changed={EBPF_DIR}/Cargo.toml");
        println!("cargo:rerun-if-changed=Cargo.lock");
        println!("cargo:rerun-if-env-changed=ZJU_PERPROC_SKIP_EBPF");
        println!("cargo:rerun-if-env-changed=ZJU_PERPROC_EBPF_TOOLCHAIN");
        println!("cargo:rerun-if-env-changed=ZJU_PERPROC_REQUIRE_EBPF");
        println!("cargo:rerun-if-env-changed=PATH");
        build_ebpf();
    }
}

/// Where the eBPF crate lives, relative to the manifest directory.
const EBPF_DIR: &str = "src/backend/proxy/perproc/ebpf";

/// Name of the eBPF artifact inside `OUT_DIR`, as consumed by `linux.rs`.
const EBPF_ARTIFACT: &str = "zju-perproc-ebpf";

/// Cross-compiling the eBPF object needs `aya-build`, which is declared under
/// `[target.'cfg(target_os = "linux")'.build-dependencies]`. Build dependencies
/// are resolved for the **host**, so that crate simply does not exist when this
/// script is compiled on Windows or macOS — every reference to it has to be
/// behind `cfg(target_os = "linux")` or the build fails with
/// `error[E0433]: use of undeclared crate or module 'aya_build'`.
///
/// The runtime check below (`CARGO_CFG_TARGET_OS`) is not enough on its own: it
/// only decides whether the function *runs*, not whether it *compiles*. The
/// non-Linux stub covers the one combination that can still reach this point —
/// a non-Linux host cross-compiling to a Linux target — where no eBPF object can
/// be produced at all.
#[cfg(target_os = "linux")]
fn build_ebpf() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is always set by cargo");
    let artifact = Path::new(&out_dir).join(EBPF_ARTIFACT);

    if skip_requested() {
        if require_requested() {
            panic!(
                "ZJU_PERPROC_SKIP_EBPF and ZJU_PERPROC_REQUIRE_EBPF are both set: refusing to ship \
                 a build that knowingly lacks the eBPF object"
            );
        }
        println!(
            "cargo:warning=ZJU_PERPROC_SKIP_EBPF is set: per-process proxying will not work in this build"
        );
        write_placeholder(&artifact);
        return;
    }

    // The toolchain is the one thing callers may need to override: CI pins an
    // exact nightly, and a local machine may only have one of several.
    let toolchain_override = std::env::var("ZJU_PERPROC_EBPF_TOOLCHAIN").ok();
    let toolchain = match toolchain_override.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() => aya_build::Toolchain::Custom(name),
        _ => aya_build::Toolchain::Nightly,
    };

    let package = aya_build::Package {
        name: EBPF_ARTIFACT,
        root_dir: EBPF_DIR,
        no_default_features: true,
        features: &[],
    };

    match aya_build::build_ebpf([package], toolchain) {
        Ok(()) => {
            let valid = std::fs::metadata(&artifact)
                .map(|m| m.is_file() && m.len() > 0)
                .unwrap_or(false);
            if !valid {
                // aya-build reports success but the artifact is missing or empty:
                // better to degrade (or fail when required) than to ship a stub.
                fail_or_degrade(format!(
                    "the eBPF build reported success but {EBPF_ARTIFACT} is missing or empty"
                ));
                write_placeholder(&artifact);
            }
        }
        Err(err) => {
            fail_or_degrade(format!(
                "could not build the eBPF object ({err:#}). Install the nightly toolchain with \
                 `rust-src`, install `bpf-linker`, and rebuild. Set \
                 ZJU_PERPROC_EBPF_TOOLCHAIN=<toolchain> to pick a specific nightly, or \
                 ZJU_PERPROC_SKIP_EBPF=1 to silence this."
            ));
            write_placeholder(&artifact);
        }
    }
}

/// Non-Linux host targeting Linux: `aya-build` is not available, so no object can
/// be produced. Degrade (or fail, when packaging demands the object).
#[cfg(not(target_os = "linux"))]
fn build_ebpf() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is always set by cargo");
    let artifact = Path::new(&out_dir).join(EBPF_ARTIFACT);
    if skip_requested() {
        if require_requested() {
            panic!(
                "ZJU_PERPROC_SKIP_EBPF and ZJU_PERPROC_REQUIRE_EBPF are both set: refusing to ship \
                 a build that knowingly lacks the eBPF object"
            );
        }
        println!(
            "cargo:warning=ZJU_PERPROC_SKIP_EBPF is set: per-process proxying will not work in this build"
        );
        write_placeholder(&artifact);
        return;
    }
    fail_or_degrade(
        "this host cannot build the eBPF object: cross-building it needs `aya-build`, which is a \
         Linux-only build dependency. Build the Linux package on a Linux host."
            .to_string(),
    );
    write_placeholder(&artifact);
}

/// A missing eBPF object is fatal when packaging needs it, a warning otherwise.
///
/// Degrading is right for a developer machine (the rest of the application still
/// works, and TUN mode does not need the object), but wrong for a release: the
/// feature would appear in the UI, start "successfully", and then proxy nothing —
/// with the only hint being a `cargo:warning` nobody reads in a CI log.
fn fail_or_degrade(reason: String) {
    if require_requested() {
        panic!("ZJU_PERPROC_REQUIRE_EBPF is set but {reason}");
    }
    println!("cargo:warning={reason} Per-process proxying will be unavailable in this build.");
}

fn require_requested() -> bool {
    env_flag("ZJU_PERPROC_REQUIRE_EBPF")
}

fn skip_requested() -> bool {
    env_flag("ZJU_PERPROC_SKIP_EBPF")
}

/// A boolean environment flag: unset, empty, `0`, `false` and `no` mean "off".
fn env_flag(name: &str) -> bool {
    match std::env::var(name) {
        Ok(value) => {
            let value = value.trim().to_ascii_lowercase();
            !value.is_empty() && value != "0" && value != "false" && value != "no"
        }
        Err(_) => false,
    }
}

/// `linux.rs` embeds this path unconditionally, so it must exist; an empty file
/// becomes an empty slice, which is exactly the "object not built" signal.
fn write_placeholder(path: &Path) {
    if let Err(err) = std::fs::write(path, []) {
        panic!(
            "cannot write the eBPF placeholder {}: {err}",
            path.display()
        );
    }
}
