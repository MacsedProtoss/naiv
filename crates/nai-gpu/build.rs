use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=objc/pvg_bridge.h");
    println!("cargo:rerun-if-changed=objc/pvg_bridge.m");

    #[cfg(target_os = "macos")]
    {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
        let obj_path = out_dir.join("pvg_bridge.o");
        let lib_path = out_dir.join("libnai_pvg_bridge.a");

        // Always use Apple Clang (`/usr/bin/clang`) so Objective-C ARC and the
        // host macOS SDK (ParavirtualizedGraphics.framework + Metal.framework)
        // resolve natively without Nix stdenv SDK mismatches.
        let status = Command::new("/usr/bin/clang")
            .args([
                "-c",
                "-O2",
                "-fobjc-arc",
                "-arch",
                "arm64",
                "-Iobjc",
                "objc/pvg_bridge.m",
                "-o",
            ])
            .arg(&obj_path)
            .status()
            .expect("failed to invoke /usr/bin/clang");
        assert!(status.success(), "clang failed compiling objc/pvg_bridge.m");

        let status = Command::new("/usr/bin/ar")
            .args(["rcs"])
            .arg(&lib_path)
            .arg(&obj_path)
            .status()
            .expect("failed to invoke /usr/bin/ar");
        assert!(status.success(), "ar failed creating libnai_pvg_bridge.a");

        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=nai_pvg_bridge");
        println!("cargo:rustc-link-lib=framework=ParavirtualizedGraphics");
        println!("cargo:rustc-link-lib=framework=Metal");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=CoreGraphics");
        println!("cargo:rustc-link-lib=framework=ImageIO");
        println!("cargo:rustc-link-lib=framework=UniformTypeIdentifiers");
    }
}
