use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=objc/pvg_bridge.h");
    println!("cargo:rerun-if-changed=objc/pvg_bridge.m");
    println!("cargo:rerun-if-changed=objc/metal_window.h");
    println!("cargo:rerun-if-changed=objc/metal_window.m");
    println!("cargo:rerun-if-changed=objc/video_recorder.h");
    println!("cargo:rerun-if-changed=objc/video_recorder.m");

    #[cfg(target_os = "macos")]
    {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
        let pvg_obj = out_dir.join("pvg_bridge.o");
        let win_obj = out_dir.join("metal_window.o");
        let rec_obj = out_dir.join("video_recorder.o");
        let lib_path = out_dir.join("libnai_pvg_bridge.a");

        // Always use Apple Clang (`/usr/bin/clang`) so Objective-C ARC and the
        // host macOS SDK (ParavirtualizedGraphics + Metal + IOSurface + Cocoa +
        // VideoToolbox + AVFoundation) resolve natively without Nix stdenv SDK mismatches.
        for (src, obj) in [
            ("objc/pvg_bridge.m", &pvg_obj),
            ("objc/metal_window.m", &win_obj),
            ("objc/video_recorder.m", &rec_obj),
        ] {
            let status = Command::new("/usr/bin/clang")
                .args([
                    "-c",
                    "-O2",
                    "-fobjc-arc",
                    "-Wno-deprecated-declarations",
                    "-arch",
                    "arm64",
                    "-Iobjc",
                    src,
                    "-o",
                ])
                .arg(obj)
                .status()
                .expect("failed to invoke /usr/bin/clang");
            assert!(status.success(), "clang failed compiling {src}");
        }

        let status = Command::new("/usr/bin/ar")
            .args(["rcs"])
            .arg(&lib_path)
            .arg(&pvg_obj)
            .arg(&win_obj)
            .arg(&rec_obj)
            .status()
            .expect("failed to invoke /usr/bin/ar");
        assert!(status.success(), "ar failed creating libnai_pvg_bridge.a");

        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=nai_pvg_bridge");
        println!("cargo:rustc-link-lib=framework=ParavirtualizedGraphics");
        println!("cargo:rustc-link-lib=framework=Metal");
        println!("cargo:rustc-link-lib=framework=IOSurface");
        println!("cargo:rustc-link-lib=framework=CoreVideo");
        println!("cargo:rustc-link-lib=framework=CoreMedia");
        println!("cargo:rustc-link-lib=framework=VideoToolbox");
        println!("cargo:rustc-link-lib=framework=AVFoundation");
        println!("cargo:rustc-link-lib=framework=Cocoa");
        println!("cargo:rustc-link-lib=framework=QuartzCore");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=CoreGraphics");
        println!("cargo:rustc-link-lib=framework=ImageIO");
        println!("cargo:rustc-link-lib=framework=UniformTypeIdentifiers");
    }
}
