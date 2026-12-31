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
    println!("cargo:rerun-if-changed=objc/vt_streamer.h");
    println!("cargo:rerun-if-changed=objc/vt_streamer.m");
    println!("cargo:rerun-if-changed=objc/sw_surface.h");
    println!("cargo:rerun-if-changed=objc/sw_surface.m");

    #[cfg(target_os = "macos")]
    {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
        let pvg_obj = out_dir.join("pvg_bridge.o");
        let win_obj = out_dir.join("metal_window.o");
        let rec_obj = out_dir.join("video_recorder.o");
        let strm_obj = out_dir.join("vt_streamer.o");
        let sw_obj = out_dir.join("sw_surface.o");
        let lib_path = out_dir.join("libnai_pvg_bridge.a");

        // Use the configured C/archiver tools. Nix sets these to Xcode's clang and ar
        // so Objective-C ARC and the host macOS SDK (ParavirtualizedGraphics + Metal +
        // IOSurface + Cocoa + VideoToolbox + AVFoundation) resolve without Nix stdenv
        // SDK mismatches.
        let cc = env::var("CC").unwrap_or_else(|_| "clang".to_string());
        let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());
        for (src, obj) in [
            ("objc/pvg_bridge.m", &pvg_obj),
            ("objc/metal_window.m", &win_obj),
            ("objc/video_recorder.m", &rec_obj),
            ("objc/vt_streamer.m", &strm_obj),
            ("objc/sw_surface.m", &sw_obj),
        ] {
            let status = Command::new(&cc)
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
                .unwrap_or_else(|e| panic!("failed to invoke CC ({cc}): {e}"));
            assert!(status.success(), "clang failed compiling {src}");
        }

        let status = Command::new(&ar)
            .args(["rcs"])
            .arg(&lib_path)
            .arg(&pvg_obj)
            .arg(&win_obj)
            .arg(&rec_obj)
            .arg(&strm_obj)
            .arg(&sw_obj)
            .status()
            .unwrap_or_else(|e| panic!("failed to invoke AR ({ar}): {e}"));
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
        println!("cargo:rustc-link-lib=framework=UniformTypeIdentifiers");
    }
}
