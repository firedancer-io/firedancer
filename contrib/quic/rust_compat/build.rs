use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("failed to locate Firedancer root")
        .to_path_buf();

    for v in [
        "OBJDIR",
        "MACHINE",
        "CC",
        "PATH",
        "EXTRAS",
        "BASEDIR",
        "BUILDDIR",
        "BUILDDIR1",
    ] {
        println!("cargo:rerun-if-env-changed={}", v);
    }
    println!("cargo:rerun-if-changed=csrc/fd_slow_shim.c");
    println!("cargo:rerun-if-changed={}/Makefile", root.display());

    let cc_env = env::var("CC").unwrap_or_else(|_| "clang".to_string());
    let mut make_env_cmd = Command::new("make");
    make_env_cmd
        .args(["--silent", "--no-print-directory", "-C"])
        .arg(&root)
        .arg(format!("CC={}", cc_env))
        .arg("env");
    let out = make_env_cmd.output().expect("failed to run make env");
    assert!(
        out.status.success(),
        "make env failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mk_env = String::from_utf8(out.stdout).unwrap();
    let mk_var = |k: &str| {
        mk_env
            .lines()
            .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
            .map(|v| v.trim_matches('\'').to_string())
            .expect(k)
    };

    let objdir = PathBuf::from(env::var("OBJDIR").unwrap_or_else(|_| mk_var("OBJDIR")));
    let lib_dir = objdir.join("lib");
    let libs = ["fd_waltz", "fd_tls", "fd_ballet", "fd_util"];

    // Ensure Firedancer static libraries are built for this OBJDIR.
    let missing = libs
        .iter()
        .any(|l| !lib_dir.join(format!("lib{}.a", l)).exists());
    if missing {
        let mut make_lib = Command::new("make");
        make_lib
            .args(["-j", "-C"])
            .arg(&root)
            .arg(format!("CC={}", cc_env));
        for l in &libs {
            make_lib.arg(lib_dir.join(format!("lib{}.a", l)));
        }
        let status = make_lib.status().expect("failed to invoke make for libs");
        assert!(status.success(), "make static libs failed");
    }

    // Parse Firedancer's .flags so the C shim shares exact struct ABI flags
    // (notably FD_HAS_AESNI, FD_HAS_HOSTED, FD_HAS_THREADS, -march=native).
    let flags_path = objdir.join(".flags");
    println!("cargo:rerun-if-changed={}", flags_path.display());
    let flags_raw = fs::read_to_string(&flags_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", flags_path.display(), e));
    let parts: Vec<&str> = flags_raw.split('|').map(|s| s.trim()).collect();
    let mut build = cc::Build::new();
    build.compiler(&cc_env).file("csrc/fd_slow_shim.c");
    build.include(root.join("src"));
    if parts.len() >= 5 {
        for section in [parts[3], parts[4]] {
            let mut tokens = section.split_whitespace().peekable();
            while let Some(tok) = tokens.next() {
                if tok == "-isystem" {
                    if let Some(dir) = tokens.next() {
                        build.flag("-isystem").flag(root.join(dir));
                    }
                    continue;
                }
                if tok.starts_with("-Wl,") || tok.starts_with("-DFD_BUILD_INFO=") {
                    continue;
                }
                if tok == "-Xclang" {
                    if let Some(next) = tokens.next() {
                        build.flag("-Xclang").flag(next);
                    }
                    continue;
                }
                build.flag(tok);
            }
        }
    } else {
        build
            .flag("-std=c17")
            .flag("-march=native")
            .flag("-DFD_HAS_HOSTED=1")
            .flag("-DFD_HAS_THREADS=1")
            .flag("-DFD_HAS_DOUBLE=1")
            .flag("-DFD_HAS_INT128=1")
            .flag("-DFD_HAS_ALLOCA=1");
    }
    build.compile("fd_slow_shim");

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    for l in &libs {
        let a_path = lib_dir.join(format!("lib{}.a", l));
        println!("cargo:rerun-if-changed={}", a_path.display());
        println!("cargo:rustc-link-lib=static={}", l);
    }
    println!("cargo:rustc-link-lib=pthread");
    println!("cargo:rustc-link-lib=m");
    println!("cargo:rustc-link-lib=dl");
}
