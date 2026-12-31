use std::env;
use std::path::{Path, PathBuf};

fn find_libapfsrw_dir(manifest_dir: &Path) -> PathBuf {
    if let Ok(explicit) = env::var("NAI_LIBAPFSRW_DIR") {
        let p = PathBuf::from(explicit);
        if p.join("src/apfsrw.c").is_file() {
            return p;
        }
        panic!(
            "NAI_LIBAPFSRW_DIR={} does not contain src/apfsrw.c",
            p.display()
        );
    }

    // Search relative ancestors for the sibling PureDarwin checkout/worktree.
    let rel_candidates = [
        "puredarwin/.puredarwin-worktrees/exp-libapfsrw-io/projects/libapfsrw",
        "workspace/puredarwin/.puredarwin-worktrees/exp-libapfsrw-io/projects/libapfsrw",
        "puredarwin/projects/libapfsrw",
        "workspace/puredarwin/projects/libapfsrw",
    ];
    for anc in manifest_dir.ancestors().take(8) {
        for rel in &rel_candidates {
            let cand = anc.join(rel);
            if cand.join("src/apfsrw.c").is_file() {
                return cand;
            }
        }
    }

    panic!(
        "Could not locate PureDarwin libapfsrw sources. Run nix develop or set NAI_LIBAPFSRW_DIR=/path/to/projects/libapfsrw"
    );
}

fn compile_libapfsrw(libapfsrw_dir: &Path) {
    println!("cargo:rerun-if-env-changed=NAI_LIBAPFSRW_DIR");
    for rel in [
        "include/apfsrw/apfsrw.h",
        "include/apfsrw/apfsrw_port.h",
        "src/apfsrw.c",
        "src/apfsrw_lzvn.c",
        "src/apfsrw_name.c",
        "src/apfsrw_punch.c",
    ] {
        println!(
            "cargo:rerun-if-changed={}",
            libapfsrw_dir.join(rel).display()
        );
    }

    let mut core = cc::Build::new();
    core.std("c99")
        .opt_level(2)
        .warnings(true)
        .flag_if_supported("-Wno-unused-parameter")
        .include(libapfsrw_dir.join("include"))
        .include(libapfsrw_dir.join("src"))
        .include(libapfsrw_dir.join("third_party/lzfse"))
        .include(libapfsrw_dir.join("third_party/libzbitmap"))
        .include(libapfsrw_dir.join("third_party/utf8proc"))
        .file(libapfsrw_dir.join("src/apfsrw.c"))
        .file(libapfsrw_dir.join("src/apfsrw_lzvn.c"))
        .file(libapfsrw_dir.join("src/apfsrw_name.c"))
        .file(libapfsrw_dir.join("src/apfsrw_punch.c"));
    core.compile("apfsrw_core");

    let mut vendor = cc::Build::new();
    vendor
        .std("c99")
        .opt_level(2)
        .warnings(false)
        .include(libapfsrw_dir.join("third_party/lzfse"))
        .include(libapfsrw_dir.join("third_party/libzbitmap"))
        .file(libapfsrw_dir.join("third_party/lzfse/lzvn_decode_base.c"))
        .file(libapfsrw_dir.join("third_party/libzbitmap/libzbitmap.c"));
    vendor.compile("apfsrw_vendor");
}

fn compile_obd_ext2fs(manifest_dir: &Path) {
    println!("cargo:rerun-if-env-changed=E2FSPROGS_DIR");
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("csrc/obd_ext2fs.c").display()
    );
    println!("cargo:rustc-check-cfg=cfg(has_libext2fs)");

    let mut include_dirs: Vec<PathBuf> = Vec::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut found = false;

    if let Ok(dir) = env::var("E2FSPROGS_DIR") {
        let p = PathBuf::from(dir);
        if p.join("include/ext2fs/ext2fs.h").is_file() {
            include_dirs.push(p.join("include"));
            lib_dirs.push(p.join("lib"));
            found = true;
        }
    }

    if !found {
        if let Ok(lib) = pkg_config::Config::new()
            .cargo_metadata(false)
            .probe("ext2fs")
        {
            include_dirs.extend(lib.include_paths);
            lib_dirs.extend(lib.link_paths);
            found = true;
        }
    }

    if !found {
        for prefix in [
            "/opt/homebrew/opt/e2fsprogs",
            "/usr/local/opt/e2fsprogs",
            "/usr",
        ] {
            let p = Path::new(prefix);
            if p.join("include/ext2fs/ext2fs.h").is_file() {
                include_dirs.push(p.join("include"));
                if p.join("lib").is_dir() {
                    lib_dirs.push(p.join("lib"));
                }
                found = true;
                break;
            }
        }
    }

    if !found {
        println!("cargo:warning=libext2fs not found; building nai-pack without the ext4 backend");
        return;
    }

    let mut build = cc::Build::new();
    build
        .std("c99")
        .opt_level(2)
        .warnings(true)
        .flag_if_supported("-Wno-unused-parameter")
        .file(manifest_dir.join("csrc/obd_ext2fs.c"));
    for inc in &include_dirs {
        build.include(inc);
    }
    build.compile("obd_ext2fs");

    for ld in &lib_dirs {
        println!("cargo:rustc-link-search=native={}", ld.display());
    }
    println!("cargo:rustc-link-lib=ext2fs");
    println!("cargo:rustc-link-lib=com_err");
    println!("cargo:rustc-cfg=has_libext2fs");
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let libapfsrw_dir = find_libapfsrw_dir(&manifest_dir);
    compile_libapfsrw(&libapfsrw_dir);
    compile_obd_ext2fs(&manifest_dir);
}
