use image::imageops::FilterType;
use image::ImageFormat;
use std::env;
use std::fs::File;
use std::io::{Cursor, Write};
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=src/asset/logo.png");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let ico_path = out_dir.join("app_icon.ico");

    let src = image::open("src/asset/logo.png").expect("Failed to open src/asset/logo.png");
    let sizes: &[u32] = &[16, 32, 48, 64, 128, 256];
    let mut png_blobs: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());

    for &sz in sizes {
        let resized = src.resize_exact(sz, sz, FilterType::Lanczos3);
        let mut buf = Cursor::new(Vec::new());
        resized
            .write_to(&mut buf, ImageFormat::Png)
            .expect("Failed to encode PNG icon frame");
        png_blobs.push((sz, buf.into_inner()));
    }

    let mut ico = File::create(&ico_path).expect("Failed to create app_icon.ico");
    let count = png_blobs.len() as u16;
    ico.write_all(&0u16.to_le_bytes()).unwrap();
    ico.write_all(&1u16.to_le_bytes()).unwrap();
    ico.write_all(&count.to_le_bytes()).unwrap();

    let mut offset: u32 = 6 + (count as u32) * 16;
    for (sz, blob) in &png_blobs {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        let len = blob.len() as u32;
        ico.write_all(&[dim, dim, 0, 0]).unwrap();
        ico.write_all(&1u16.to_le_bytes()).unwrap();
        ico.write_all(&32u16.to_le_bytes()).unwrap();
        ico.write_all(&len.to_le_bytes()).unwrap();
        ico.write_all(&offset.to_le_bytes()).unwrap();
        offset += len;
    }
    for (_, blob) in &png_blobs {
        ico.write_all(blob).unwrap();
    }
    drop(ico);

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.0.0".to_string());
    let file_ver = format!("{pkg_ver}.0");

    let mut res = winresource::WindowsResource::new();
    res.set_icon(ico_path.to_str().expect("Invalid icon path"));
    res.set("ProductName", "UnSnail");
    res.set("FileDescription", "UnSnail Windows Uninstaller");
    res.set("CompanyName", "UnSnail Project");
    res.set("OriginalFilename", "unsnail.exe");
    res.set("InternalName", "unsnail");
    res.set("FileVersion", &file_ver);
    res.set("ProductVersion", &pkg_ver);
    res.set("LegalCopyright", "Copyright (c) UnSnail Contributors. MIT License.");
    res.set_manifest(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>"#,
    );
    res.compile().expect("Failed to compile Windows icon resource");
}
