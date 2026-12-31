use std::path::PathBuf;

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    println!("cargo:rerun-if-changed=objc/shim.m");
    println!("cargo:rerun-if-env-changed=NAI_VPHONE_HV_DIR");

    let hv_dir = PathBuf::from(
        std::env::var("NAI_VPHONE_HV_DIR")
            .expect("NAI_VPHONE_HV_DIR must be set (provided automatically by flake.nix)"),
    );
    let lib_dir = if hv_dir.join("build/libvphone_hv.a").is_file() {
        hv_dir.join("build")
    } else if hv_dir.join("libvphone_hv.a").is_file() {
        hv_dir.clone()
    } else {
        panic!(
            "libvphone_hv.a not found under NAI_VPHONE_HV_DIR={}",
            hv_dir.display()
        );
    };

    println!(
        "cargo:rerun-if-changed={}",
        lib_dir.join("libvphone_hv.a").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        hv_dir.join("vphone_hv_embed.h").display()
    );

    // Use the same Xcode SDK as the pinned Hypervisor library. The SDK in
    // the Nix compiler wrapper can predate the GIC and SME symbols it uses.
    let sdk = std::process::Command::new("/usr/bin/xcrun")
        .env_remove("SDKROOT")
        .env_remove("DEVELOPER_DIR")
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .expect("locate Xcode SDK");
    assert!(sdk.status.success(), "xcrun could not locate the macOS SDK");
    let sdk = String::from_utf8(sdk.stdout).unwrap();
    println!(
        "cargo:rustc-link-search=framework={}/System/Library/Frameworks",
        sdk.trim()
    );

    cc::Build::new()
        .file("objc/shim.m")
        .include(&hv_dir)
        .flag("-fobjc-arc")
        .flag("-Wno-deprecated-declarations")
        .compile("nai_vmm_vphone_shim");

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=vphone_hv");
    println!("cargo:rustc-link-lib=compression");
    println!("cargo:rustc-link-lib=bsm");

    for fw in [
        "Foundation",
        "CoreFoundation",
        "CoreGraphics",
        "IOSurface",
        "ImageIO",
        "Hypervisor",
        "ParavirtualizedGraphics",
        "Metal",
        "AudioToolbox",
        "AppKit",
        "QuartzCore",
    ] {
        println!("cargo:rustc-link-lib=framework={fw}");
    }
}
