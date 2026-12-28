use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn read_asset(name: &str) -> Vec<u8> {
    let path = format!("../../../{name}");
    println!("cargo:rerun-if-changed={path}");
    fs::read(&path).unwrap_or_else(|e| panic!("Cannot read {path}: {e}"))
}

fn window_icon() {
    const MASTER: &str = "assets/branding/lurker.svg";
    const ICON: &str = "assets/branding/generated/lurker-128.png";
    let manifest: serde_json::Value =
        serde_json::from_slice(&read_asset("assets/branding/generated/manifest.json")).unwrap();
    assert_eq!(manifest["source"], MASTER);
    let png = read_asset(ICON);
    for (bytes, expected) in [
        (&read_asset(MASTER), &manifest["source_sha256"]),
        (&png, &manifest["icons"][ICON]),
    ] {
        assert_eq!(
            expected.as_str().unwrap(),
            hex::encode(Sha256::digest(bytes)),
            "Stale application icon. Run python tools/lurker-build/src/packaging/desktop_icons.py --generate"
        );
    }
    // winit expects straight RGBA, including on the translucent rim of the badge.
    let pixels = image::load_from_memory_with_format(&png, image::ImageFormat::Png)
        .expect("invalid window icon")
        .into_rgba8();
    assert_eq!(pixels.dimensions(), (128, 128));
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("window-icon.rgba"), pixels.as_raw()).unwrap();
}

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").unwrap() != "macos" {
        window_icon();
    }

    // Winit loads X11/xkbcommon at runtime. NetBSD's loader does not search
    // the standard pkgsrc and native X11 directories unless the app records them.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("netbsd") {
        println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/pkg/lib");
        println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/X11R7/lib");
    }

    let config = slint_build::CompilerConfiguration::new().with_style("material".into());

    slint_build::compile_with_config("ui/app-window.slint", config)
        .expect("failed to compile Slint UI");
}
