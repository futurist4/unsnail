use crate::apps::{extract_executable_path, lookup_msi_product_icon, InstalledApp, WindowsStoreApp};
use eframe::egui;
use image::imageops::FilterType;
use image::RgbaImage;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;
use windows_sys::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS,
};
use windows_sys::Win32::UI::Shell::{ExtractIconExW, SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, PrivateExtractIconsW, HICON, ICONINFO,
};

pub fn load_app_icon_image(app: &InstalledApp) -> Option<egui::ColorImage> {
    if let Some((path, index)) = parse_icon_spec(&app.display_icon) {
        if Path::new(&path).exists() {
            if let Some(img) = extract_icon_from_path(&path, index) {
                return Some(img);
            }
        }
    }
    if let Some(lnk) = find_start_menu_shortcut(&app.name) {
        if let Some(img) = extract_icon_from_path(&lnk.to_string_lossy(), 0) {
            return Some(img);
        }
    }
    if !app.install_location.is_empty() {
        if let Some(best_exe) = find_best_icon_in_install_dir(Path::new(&app.install_location), &app.name) {
            if let Some(img) = extract_icon_from_path(&best_exe.to_string_lossy(), 0) {
                return Some(img);
            }
        }
    }
    if let Some(exe) = extract_executable_path(&app.uninstall_string) {
        if exe.exists() {
            let p = exe.to_string_lossy().to_string();
            if let Some(img) = extract_icon_from_path(&p, 0) {
                return Some(img);
            }
        }
    }
    if let Some(ref guid) = app.product_guid {
        if let Some(msi_icon) = lookup_msi_product_icon(guid) {
            if let Some((path, index)) = parse_icon_spec(&msi_icon) {
                if Path::new(&path).exists() {
                    if let Some(img) = extract_icon_from_path(&path, index) {
                        return Some(img);
                    }
                }
            }
        }
    }
    None
}

fn start_menu_shortcuts() -> &'static Vec<(String, PathBuf)> {
    static CACHE: OnceLock<Vec<(String, PathBuf)>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut out = Vec::new();
        let mut roots = Vec::new();
        if let Ok(pd) = env::var("ProgramData") {
            roots.push(PathBuf::from(pd).join("Microsoft\\Windows\\Start Menu\\Programs"));
        }
        if let Ok(ad) = env::var("APPDATA") {
            roots.push(PathBuf::from(ad).join("Microsoft\\Windows\\Start Menu\\Programs"));
        }
        for root in roots {
            if !root.is_dir() {
                continue;
            }
            for entry in WalkDir::new(root).max_depth(4).into_iter().flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
                {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        let norm: String = stem
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .map(|c| c.to_ascii_lowercase())
                            .collect();
                        if norm.len() >= 3 && !norm.contains("uninstall") {
                            out.push((norm, p.to_path_buf()));
                        }
                    }
                }
            }
        }
        out
    })
}

fn find_start_menu_shortcut(app_name: &str) -> Option<PathBuf> {
    let norm: String = app_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if norm.len() < 3 {
        return None;
    }
    let shortcuts = start_menu_shortcuts();
    if let Some((_, p)) = shortcuts.iter().find(|(s, _)| *s == norm) {
        return Some(p.clone());
    }
    shortcuts
        .iter()
        .find(|(s, _)| norm.starts_with(s.as_str()) || s.starts_with(norm.as_str()))
        .map(|(_, p)| p.clone())
}

fn find_best_icon_in_install_dir(dir: &Path, app_name: &str) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    let norm_app: String = app_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut best: Option<(i32, PathBuf)> = None;
    let mut scan_dirs = vec![dir.to_path_buf()];
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten().take(32) {
            let p = e.path();
            if p.is_dir() {
                if let Some(n) = p.file_name().and_then(|s| s.to_str()) {
                    let nl = n.to_lowercase();
                    if nl == "bin" || nl == "bin64" || nl == "application" || nl.starts_with("app-") {
                        scan_dirs.push(p);
                    }
                }
            }
        }
    }
    for sd in scan_dirs {
        let Ok(entries) = fs::read_dir(sd) else {
            continue;
        };
        for entry in entries.flatten().take(40) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
            if ext != "exe" && ext != "ico" {
                continue;
            }
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
            if stem.contains("unins") || stem.contains("crash") || stem.contains("helper") || stem == "update" {
                continue;
            }
            let norm_stem: String = stem.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let mut score = if ext == "ico" { 15 } else { 10 };
            if !norm_stem.is_empty() && (norm_app.contains(&norm_stem) || norm_stem.contains(&norm_app)) {
                score += 50;
            }
            if best.as_ref().is_none_or(|(bs, _)| score > *bs) {
                best = Some((score, p));
            }
        }
    }
    best.map(|(_, p)| p)
}

pub fn load_windows_app_icon_image(app: &WindowsStoreApp) -> Option<egui::ColorImage> {
    if app.install_folder.is_empty() {
        return None;
    }
    let root = Path::new(&app.install_folder);
    if !root.is_dir() {
        return None;
    }

    let manifest_path = root.join("AppxManifest.xml");
    if let Ok(xml) = fs::read_to_string(&manifest_path) {
        for rel in extract_manifest_logo_paths(&xml) {
            if let Some(resolved) = resolve_mrt_asset(root, &rel) {
                if let Some(img) = load_png_icon(&resolved) {
                    return Some(img);
                }
            }
        }
    }

    let assets_dir = root.join("Assets");
    if assets_dir.is_dir() {
        if let Some(best) = find_best_png_in_dir(&assets_dir, None) {
            if let Some(img) = load_png_icon(&best) {
                return Some(img);
            }
        }
    }

    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten().take(24) {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            {
                if let Some(img) = extract_icon_from_path(&p.to_string_lossy(), 0) {
                    return Some(img);
                }
            }
        }
    }
    None
}

fn extract_manifest_logo_paths(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    for attr in [
        "Square44x44Logo=\"",
        "Square150x150Logo=\"",
        "Square30x30Logo=\"",
        "Logo=\"",
    ] {
        if let Some(start) = xml.find(attr) {
            let rest = &xml[start + attr.len()..];
            if let Some(end) = rest.find('"') {
                let val = rest[..end].trim();
                if !val.is_empty() && !out.iter().any(|x| x == val) {
                    out.push(val.to_string());
                }
            }
        }
    }
    if let Some(start) = xml.find("<Logo>") {
        let rest = &xml[start + 6..];
        if let Some(end) = rest.find("</Logo>") {
            let val = rest[..end].trim();
            if !val.is_empty() && !out.iter().any(|x| x == val) {
                out.push(val.to_string());
            }
        }
    }
    out
}

fn resolve_mrt_asset(root: &Path, rel: &str) -> Option<PathBuf> {
    let normalized = rel.replace('/', "\\");
    let full = root.join(&normalized);
    let parent = full.parent()?;
    let stem = full.file_stem()?.to_str()?.to_lowercase();
    if parent.is_dir() {
        if let Some(best) = find_best_png_in_dir(parent, Some(&stem)) {
            return Some(best);
        }
    }
    if full.is_file() {
        return Some(full);
    }
    None
}

fn find_best_png_in_dir(dir: &Path, stem_filter: Option<&str>) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let mut best: Option<(i32, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("png"));
        if !ext_ok {
            continue;
        }
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        if let Some(stem) = stem_filter {
            let exact = format!("{stem}.png");
            let prefix = format!("{stem}.");
            if fname != exact && !fname.starts_with(&prefix) {
                continue;
            }
        } else if !fname.contains("logo") && !fname.contains("44") && !fname.contains("icon") {
            continue;
        }

        let mut score = 10;
        if fname.contains("altform-unplated") {
            score += 40;
        }
        if fname.contains("targetsize-48") || fname.contains("targetsize-64") {
            score += 35;
        } else if fname.contains("targetsize-96") || fname.contains("targetsize-256") {
            score += 30;
        } else if fname.contains("targetsize-32") {
            score += 24;
        } else if fname.contains("scale-200") {
            score += 28;
        } else if fname.contains("scale-150") {
            score += 24;
        } else if fname.contains("scale-400") {
            score += 20;
        } else if fname.contains("scale-125") {
            score += 16;
        } else if fname.contains("scale-100") {
            score += 12;
        }
        if fname.contains("contrast-white") || fname.contains("contrast-black") {
            score -= 60;
        }
        if fname.contains("lightunplated") {
            score -= 10;
        }
        if best.as_ref().is_none_or(|(s, _)| score > *s) {
            best = Some((score, path));
        }
    }
    best.map(|(_, p)| p)
}

fn load_png_icon(path: &Path) -> Option<egui::ColorImage> {
    let img = image::open(path).ok()?.to_rgba8();
    if img.width() == 0 || img.height() == 0 {
        return None;
    }
    let resized = image::imageops::resize(&img, 64, 64, FilterType::Lanczos3);
    Some(egui::ColorImage::from_rgba_unmultiplied([64, 64], resized.as_raw()))
}

fn parse_icon_spec(raw: &str) -> Option<(String, i32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (path_part, idx_part) = if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end_q) = rest.find('"') {
            let p = &rest[..end_q];
            let after = rest[end_q + 1..].trim().trim_start_matches(',');
            (p, after)
        } else {
            (rest, "")
        }
    } else if let Some((p, idx)) = trimmed.rsplit_once(',') {
        (p.trim(), idx.trim())
    } else {
        (trimmed, "")
    };
    let clean_path = path_part.trim().trim_matches('"');
    if clean_path.len() < 4 {
        return None;
    }
    let idx = idx_part.parse::<i32>().unwrap_or(0);
    Some((clean_path.to_string(), idx))
}

fn extract_icon_from_path(path: &str, index: i32) -> Option<egui::ColorImage> {
    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();

    let mut hi_icon: HICON = std::ptr::null_mut();
    let mut icon_id: u32 = 0;
    let hi_count = unsafe {
        PrivateExtractIconsW(
            wide.as_ptr(),
            index,
            64,
            64,
            &mut hi_icon,
            &mut icon_id,
            1,
            0,
        )
    };
    if hi_count > 0 && !hi_icon.is_null() {
        let img = hicon_to_color_image(hi_icon);
        unsafe {
            DestroyIcon(hi_icon);
        }
        if img.is_some() {
            return img;
        }
    }

    let mut large_icon: HICON = std::ptr::null_mut();
    let count = unsafe {
        ExtractIconExW(
            wide.as_ptr(),
            index,
            &mut large_icon,
            std::ptr::null_mut(),
            1,
        )
    };
    if count > 0 && !large_icon.is_null() {
        let img = hicon_to_color_image(large_icon);
        unsafe {
            DestroyIcon(large_icon);
        }
        if img.is_some() {
            return img;
        }
    }

    let mut shfi: SHFILEINFOW = unsafe { std::mem::zeroed() };
    let res = unsafe {
        SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut shfi,
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if res != 0 && !shfi.hIcon.is_null() {
        let img = hicon_to_color_image(shfi.hIcon);
        unsafe {
            DestroyIcon(shfi.hIcon);
        }
        return img;
    }
    None
}

fn hicon_to_color_image(hicon: HICON) -> Option<egui::ColorImage> {
    unsafe {
        let mut info: ICONINFO = std::mem::zeroed();
        if GetIconInfo(hicon, &mut info) == 0 {
            return None;
        }
        let hbm = info.hbmColor;
        if hbm.is_null() {
            if !info.hbmMask.is_null() {
                DeleteObject(info.hbmMask);
            }
            return None;
        }

        let mut bmp: BITMAP = std::mem::zeroed();
        let got = GetObjectW(hbm, size_of::<BITMAP>() as i32, &mut bmp as *mut _ as *mut _);
        let w = bmp.bmWidth;
        let h = bmp.bmHeight;
        if got == 0 || w <= 0 || h <= 0 || w > 256 || h > 256 {
            DeleteObject(info.hbmColor);
            if !info.hbmMask.is_null() {
                DeleteObject(info.hbmMask);
            }
            return None;
        }

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };

        let mut pixels = vec![0u8; (w * h * 4) as usize];
        let hdc = GetDC(std::ptr::null_mut());
        let lines = GetDIBits(
            hdc,
            hbm,
            0,
            h as u32,
            pixels.as_mut_ptr() as *mut _,
            &mut bmi,
            DIB_RGB_COLORS,
        );
        ReleaseDC(std::ptr::null_mut(), hdc);
        DeleteObject(info.hbmColor);
        if !info.hbmMask.is_null() {
            DeleteObject(info.hbmMask);
        }

        if lines == 0 {
            return None;
        }

        let mut has_alpha = false;
        for chunk in pixels.chunks_exact_mut(4) {
            chunk.swap(0, 2);
            if chunk[3] != 0 {
                has_alpha = true;
            }
        }
        if !has_alpha {
            for chunk in pixels.chunks_exact_mut(4) {
                chunk[3] = 255;
            }
        }

        let target = 64u32;
        if w as u32 != target || h as u32 != target {
            if let Some(src_img) = RgbaImage::from_raw(w as u32, h as u32, pixels.clone()) {
                let resized = image::imageops::resize(&src_img, target, target, FilterType::Lanczos3);
                return Some(egui::ColorImage::from_rgba_unmultiplied(
                    [target as usize, target as usize],
                    resized.as_raw(),
                ));
            }
        }

        Some(egui::ColorImage::from_rgba_unmultiplied(
            [w as usize, h as usize],
            &pixels,
        ))
    }
}
