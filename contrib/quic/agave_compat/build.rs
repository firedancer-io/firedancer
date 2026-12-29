use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn split_shell_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            Some('"') => match c {
                '"' => quote = None,
                '\\' => {
                    if let Some(next) = chars.next() {
                        if matches!(next, '$' | '`' | '"' | '\\' | '\n') {
                            cur.push(next);
                        } else {
                            cur.push('\\');
                            cur.push(next);
                        }
                    }
                }
                _ => cur.push(c),
            },
            None => match c {
                c if c.is_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut cur));
                        in_word = false;
                    }
                }
                '\'' | '"' => {
                    quote = Some(c);
                    in_word = true;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                        in_word = true;
                    }
                }
                _ => {
                    cur.push(c);
                    in_word = true;
                }
            },
            _ => unreachable!(),
        }
    }
    if in_word {
        words.push(cur);
    }
    words
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let firedancer_path = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("failed to locate Firedancer root")
        .to_path_buf();

    // build dir is compiler-keyed: take OBJDIR from the env or ask make;
    // every input to the key (env, compiler binary, make config) must
    // re-run this script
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
    let root = firedancer_path.to_str().unwrap();
    println!("cargo:rerun-if-changed={}/Makefile", root);
    println!("cargo:rerun-if-changed={}/config", root);
    let out = Command::new("make")
        .args(["--silent", "--no-print-directory", "-C", root, "env"])
        .output()
        .expect("failed to run make env");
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
    let cc_cmd = mk_var("CC");
    let mut cc_words = split_shell_words(&cc_cmd).into_iter();
    let cc_bin = cc_words.next().unwrap_or_else(|| "cc".to_string());
    if let Ok(out) = Command::new("sh")
        .args(["-c", &format!("command -v {}", cc_bin)])
        .output()
    {
        let cc = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if let Ok(cc) = fs::canonicalize(&cc) {
            println!("cargo:rerun-if-changed={}", cc.display());
        }
    }
    let objdir = env::var("OBJDIR").unwrap_or_else(|_| mk_var("OBJDIR"));
    let build_path = firedancer_path.join(&objdir);
    let lib_path = build_path.join("lib");
    let include_path = build_path.join("include");
    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());

    // Compile the shared thin fd_slow_udp driver using Firedancer's exact
    // .flags so struct ABIs (e.g. FD_HAS_AESNI) match libfd_waltz.a.
    let slow_udp_c = manifest_dir.parent().unwrap().join("fd_slow_udp.c");
    let slow_udp_h = manifest_dir.parent().unwrap().join("fd_slow_udp.h");
    let flags_path = build_path.join(".flags");
    println!("cargo:rerun-if-changed={}", slow_udp_c.display());
    println!("cargo:rerun-if-changed={}", slow_udp_h.display());
    println!("cargo:rerun-if-changed={}", flags_path.display());

    let obj_file = out_path.join("fd_slow_udp.o");
    let lib_file = out_path.join("libfd_slow_udp.a");
    let mut compile = Command::new(&cc_bin);
    compile.args(cc_words);
    if let Ok(flags_raw) = fs::read_to_string(&flags_path) {
        let parts: Vec<&str> = flags_raw.split('|').map(|s| s.trim()).collect();
        if parts.len() >= 5 {
            for section in [parts[3], parts[4]] {
                let mut tokens = split_shell_words(section).into_iter();
                while let Some(tok) = tokens.next() {
                    if tok == "-isystem" {
                        if let Some(dir) = tokens.next() {
                            compile.arg("-isystem").arg(firedancer_path.join(dir));
                        }
                        continue;
                    }
                    if tok.starts_with("-Wl,") || tok.starts_with("-DFD_BUILD_INFO=") {
                        continue;
                    }
                    compile.arg(tok);
                }
            }
        }
    } else {
        compile.args([
            "-std=c17",
            "-DFD_HAS_HOSTED=1",
            "-DFD_HAS_THREADS=1",
            "-DFD_HAS_DOUBLE=1",
            "-DFD_HAS_ALLOCA=1",
        ]);
    }
    compile
        .arg("-isystem")
        .arg(&include_path)
        .arg("-c")
        .arg(&slow_udp_c)
        .arg("-o")
        .arg(&obj_file);
    let status = compile.status().expect("failed to compile fd_slow_udp.c");
    assert!(status.success(), "failed to compile fd_slow_udp.c");

    let status = Command::new("ar")
        .args(["crs"])
        .arg(&lib_file)
        .arg(&obj_file)
        .status()
        .expect("failed to run ar");
    assert!(status.success(), "ar crs libfd_slow_udp.a failed");

    println!("cargo:rustc-link-search=native={}", out_path.display());
    println!("cargo:rustc-link-lib=static=fd_slow_udp");

    println!("cargo:rustc-link-search=native={}", lib_path.display());
    for lib in &[
        "fd_waltz",
        "fd_tls",
        "fd_ballet",
        "fd_util_extra",
        "fd_util",
    ] {
        println!("cargo:rustc-link-lib=static={}", lib);
        println!("cargo:rerun-if-changed={}/lib{}.a", lib_path.display(), lib);
    }
    println!("cargo:rustc-link-lib=pthread");
    println!("cargo:rustc-link-lib=m");
    println!("cargo:rustc-link-lib=dl");

    let bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .clang_args(&["-isystem", include_path.to_str().unwrap(), "-std=c17"])
        .allowlist_type("fd_.*")
        .allowlist_function("fd_.*")
        .allowlist_var("FD_.*")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("Unable to generate bindings");
    println!("cargo:rerun-if-changed=wrapper.h");

    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}
