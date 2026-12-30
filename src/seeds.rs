use crate::apps::{extract_executable_path, extract_guid, InstalledApp, WindowsStoreApp};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct AppSeeds {
    pub install_location: Option<PathBuf>,
    pub registry_key_path: String,
    pub packed_product_guid: Option<String>,
    pub publisher_clean: Option<String>,
    pub exact_paths: Vec<String>,
    pub high_tokens: Vec<String>,
    pub medium_tokens: Vec<String>,
    pub exe_names: Vec<String>,
    pub inno_paths: Vec<String>,
}

const STOP_WORDS: &[&str] = &[
    "app", "appdata", "application", "apps", "backup", "backups", "bin", "browse", "browser",
    "cache", "cached", "clean", "cleaner", "client", "command", "commands", "common", "company",
    "component", "components", "config", "configuration", "connection", "connections", "console",
    "contacts", "control", "controls", "core", "corp", "corporation", "current", "data", "date",
    "debug", "default", "defaults", "design", "designs", "desktop", "desktops", "device",
    "devices", "disk", "disks", "document", "documents", "domain", "domains", "downloads",
    "drive", "driver", "drivers", "drivers32", "edit", "edition", "emulator", "enterprise",
    "execute", "exit", "explore", "explorer", "express", "extension", "extensions", "favorites",
    "file", "files", "firewall", "folder", "folders", "font", "fonts", "for", "framework", "free",
    "freeware", "full", "game", "games", "gateway", "gateways", "global", "group", "hardware",
    "help", "helper", "host", "hosting", "hotfix", "icon", "icons", "inc", "info", "install",
    "installer", "installers", "intel", "interactive", "international", "internet",
    "internetexplorer", "key", "keys", "launcher", "lib", "license", "light", "links", "llc",
    "local", "log", "logo", "logs", "ltd", "main", "manager", "media", "menu", "message",
    "messenger", "microsoft", "mobile", "module", "modules", "monitor", "monitors", "multimedia",
    "music", "net", "network", "networks", "object", "objects", "office", "online", "open",
    "option", "options", "panel", "panels", "personal", "phone", "phones", "pictures", "platform",
    "platforms", "player", "players", "plugin", "plugins", "point", "policies", "policy",
    "portable", "presentation", "print", "printers", "pro", "process", "processor", "product",
    "products", "professional", "profile", "profiles", "program", "programdata", "programfiles",
    "programs", "public", "reader", "register", "registration", "registry", "reinstall",
    "release", "remote", "remove", "report", "reports", "resource", "resources", "restore",
    "route", "router", "routers", "run", "runtime", "sample", "samples", "script", "scripts",
    "searches", "secure", "secured", "security", "server", "servers", "service", "services",
    "setting", "settings", "setup", "share", "shared", "shell", "skin", "skins", "soft",
    "software", "sound", "sounds", "source", "sources", "standard", "storage", "store", "studio",
    "style", "styles", "support", "system", "systems", "technologies", "technology", "temp",
    "template", "templates", "the", "time", "tool", "toolbar", "toolbars", "tools", "trial",
    "unin", "uninst", "uninstal", "uninstall", "uninstaller", "update", "updater", "updates",
    "user", "users", "util", "utilities", "utility", "value", "values", "version", "versions",
    "video", "videos", "win", "win32", "win64", "window", "windows", "winlogon", "wizard",
    "wizards", "workspace", "x64", "x86",
];

pub fn build_app_seeds(app: &InstalledApp) -> AppSeeds {
    let mut exact_paths = HashSet::new();
    let mut high_tokens = HashSet::new();
    let mut medium_tokens = HashSet::new();
    let mut exe_names = HashSet::new();
    let mut inno_paths = HashSet::new();

    let install_location = if !app.install_location.trim().is_empty() {
        let pb = PathBuf::from(app.install_location.trim().trim_end_matches('\\'));
        let lower = pb.to_string_lossy().to_lowercase();
        if !is_unsafe_seed_path(&lower) {
            exact_paths.insert(lower);
            for ancestor in collect_app_ancestors(&pb) {
                let anc_lower = ancestor.to_string_lossy().to_lowercase();
                if !is_unsafe_seed_path(&anc_lower) {
                    exact_paths.insert(anc_lower);
                }
                if let Some(leaf) = ancestor.file_name().and_then(|s| s.to_str()) {
                    if !is_version_folder_name(leaf) {
                        add_token(&mut high_tokens, leaf, 4);
                    }
                }
            }
        }
        Some(pb)
    } else {
        None
    };

    let resolved_guid = app
        .product_guid
        .clone()
        .or_else(|| extract_guid(&app.registry_key_name));
    let packed_product_guid = resolved_guid.as_deref().and_then(pack_msi_guid);

    if let Some(guid) = &resolved_guid {
        high_tokens.insert(guid.to_lowercase());
    }
    if let Some(packed) = &packed_product_guid {
        high_tokens.insert(packed.to_lowercase());
    }

    let cleaned_name = strip_version_suffix(&app.name);
    add_token(&mut high_tokens, &cleaned_name, 4);
    let compact_name: String = cleaned_name.chars().filter(|c| c.is_alphanumeric()).collect();
    add_token(&mut high_tokens, &compact_name, 5);

    let name_words: Vec<&str> = cleaned_name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    if let Some(&first_word) = name_words.first() {
        let fw = first_word.to_lowercase();
        if fw.len() >= 4 && !STOP_WORDS.contains(&fw.as_str()) && !is_major_platform_vendor(&fw) {
            add_token(&mut high_tokens, &fw, 4);
        }
    }

    if !app.registry_key_name.starts_with('{') {
        add_token(&mut high_tokens, &app.registry_key_name, 4);
    }

    for word in name_words {
        add_token(&mut medium_tokens, word, 5);
    }

    let clean_pub = clean_publisher(&app.publisher);
    let publisher_clean = if !clean_pub.is_empty() && !is_major_platform_vendor(&clean_pub) {
        add_token(&mut medium_tokens, &clean_pub, 4);
        let pub_compact: String = clean_pub.chars().filter(|c| c.is_alphanumeric()).collect();
        add_token(&mut medium_tokens, &pub_compact, 5);
        Some(clean_pub)
    } else {
        None
    };

    for cmd in [&app.display_icon, &app.uninstall_string, &app.quiet_uninstall_string] {
        if let Some(exe) = extract_executable_path(cmd) {
            if let Some(fname) = exe.file_name().and_then(|s| s.to_str()) {
                let fl = fname.to_lowercase();
                if fl.ends_with(".exe") && !is_generic_exe(&fl) {
                    exe_names.insert(fl.clone());
                    let stem = fl.trim_end_matches(".exe");
                    add_token(&mut medium_tokens, stem, 5);
                }
            }
        }
    }

    if let Some(dir) = &install_location {
        if dir.is_dir() {
            inspect_install_directory(dir, &mut exe_names, &mut high_tokens, &mut medium_tokens, &mut inno_paths);
        }
    }

    for ht in &high_tokens {
        medium_tokens.remove(ht);
    }

    AppSeeds {
        install_location,
        registry_key_path: app.registry_key_path.clone(),
        packed_product_guid,
        publisher_clean,
        exact_paths: exact_paths.into_iter().collect(),
        high_tokens: high_tokens.into_iter().collect(),
        medium_tokens: medium_tokens.into_iter().collect(),
        exe_names: exe_names.into_iter().collect(),
        inno_paths: inno_paths.into_iter().collect(),
    }
}

pub fn build_custom_seeds(raw_name: &str, raw_folder: &str) -> AppSeeds {
    let mut exact_paths = HashSet::new();
    let mut high_tokens = HashSet::new();
    let mut medium_tokens = HashSet::new();
    let mut exe_names = HashSet::new();
    let mut inno_paths = HashSet::new();

    let trimmed_name = raw_name.trim();
    if !trimmed_name.is_empty() {
        let cleaned = strip_version_suffix(trimmed_name);
        add_token(&mut high_tokens, &cleaned, 4);
        let compact: String = cleaned.chars().filter(|c| c.is_alphanumeric()).collect();
        add_token(&mut high_tokens, &compact, 5);
        for w in cleaned.split(|c: char| !c.is_alphanumeric()) {
            add_token(&mut medium_tokens, w, 5);
        }
    }

    let install_location = if !raw_folder.trim().is_empty() {
        let pb = PathBuf::from(raw_folder.trim().trim_matches('"').trim_end_matches('\\'));
        let lower = pb.to_string_lossy().to_lowercase();
        if !is_unsafe_seed_path(&lower) {
            exact_paths.insert(lower);
            for anc in collect_app_ancestors(&pb) {
                let anc_lower = anc.to_string_lossy().to_lowercase();
                if !is_unsafe_seed_path(&anc_lower) {
                    exact_paths.insert(anc_lower);
                }
                if let Some(leaf) = anc.file_name().and_then(|s| s.to_str()) {
                    if !is_version_folder_name(leaf) {
                        add_token(&mut high_tokens, leaf, 4);
                    }
                }
            }
        }
        if pb.is_dir() {
            inspect_install_directory(&pb, &mut exe_names, &mut high_tokens, &mut medium_tokens, &mut inno_paths);
        }
        Some(pb)
    } else {
        None
    };

    for ht in &high_tokens {
        medium_tokens.remove(ht);
    }

    AppSeeds {
        install_location,
        registry_key_path: String::new(),
        packed_product_guid: None,
        publisher_clean: None,
        exact_paths: exact_paths.into_iter().collect(),
        high_tokens: high_tokens.into_iter().collect(),
        medium_tokens: medium_tokens.into_iter().collect(),
        exe_names: exe_names.into_iter().collect(),
        inno_paths: inno_paths.into_iter().collect(),
    }
}

pub fn build_windows_app_seeds(app: &WindowsStoreApp) -> AppSeeds {
    let mut exact_paths = HashSet::new();
    let mut high_tokens = HashSet::new();
    let mut medium_tokens = HashSet::new();
    let mut exe_names = HashSet::new();
    let mut inno_paths = HashSet::new();

    add_token(&mut high_tokens, &app.family_name, 4);
    add_token(&mut high_tokens, &app.full_name, 4);
    add_token(&mut high_tokens, &app.display_name, 4);
    let compact_disp: String = app.display_name.chars().filter(|c| c.is_alphanumeric()).collect();
    add_token(&mut high_tokens, &compact_disp, 5);

    if let Some((pkg_prefix, _)) = app.family_name.rsplit_once('_') {
        add_token(&mut high_tokens, pkg_prefix, 5);
        for seg in pkg_prefix.split('.') {
            if !is_major_platform_vendor(seg) {
                add_token(&mut high_tokens, seg, 5);
            }
        }
    }

    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let pkg_data = PathBuf::from(&local_app).join("Packages").join(&app.family_name);
        if pkg_data.exists() {
            exact_paths.insert(pkg_data.to_string_lossy().to_lowercase());
        }
    }
    if let Ok(prog_data) = env::var("PROGRAMDATA") {
        let sys_pkg = PathBuf::from(prog_data).join("Packages").join(&app.family_name);
        if sys_pkg.exists() {
            exact_paths.insert(sys_pkg.to_string_lossy().to_lowercase());
        }
    }

    let install_location = if !app.install_folder.trim().is_empty() {
        let pb = PathBuf::from(app.install_folder.trim().trim_end_matches('\\'));
        let lower = pb.to_string_lossy().to_lowercase();
        if !is_unsafe_seed_path(&lower) {
            exact_paths.insert(lower);
        }
        if pb.is_dir() {
            inspect_install_directory(
                &pb,
                &mut exe_names,
                &mut high_tokens,
                &mut medium_tokens,
                &mut inno_paths,
            );
        }
        Some(pb)
    } else {
        None
    };

    for ht in &high_tokens {
        medium_tokens.remove(ht);
    }

    AppSeeds {
        install_location,
        registry_key_path: format!(
            "HKCU\\SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages\\{}",
            app.full_name
        ),
        packed_product_guid: None,
        publisher_clean: None,
        exact_paths: exact_paths.into_iter().collect(),
        high_tokens: high_tokens.into_iter().collect(),
        medium_tokens: medium_tokens.into_iter().collect(),
        exe_names: exe_names.into_iter().collect(),
        inno_paths: inno_paths.into_iter().collect(),
    }
}

pub fn pack_msi_guid(guid: &str) -> Option<String> {
    let hex: String = guid
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 32 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = String::with_capacity(32);
    for &b in bytes[0..8].iter().rev() {
        out.push(b as char);
    }
    for &b in bytes[8..12].iter().rev() {
        out.push(b as char);
    }
    for &b in bytes[12..16].iter().rev() {
        out.push(b as char);
    }
    let mut i = 16;
    while i + 1 < 32 {
        out.push(bytes[i + 1] as char);
        out.push(bytes[i] as char);
        i += 2;
    }
    Some(out)
}

fn inspect_install_directory(
    dir: &Path,
    exe_names: &mut HashSet<String>,
    high_tokens: &mut HashSet<String>,
    medium_tokens: &mut HashSet<String>,
    inno_paths: &mut HashSet<String>,
) {
    let mut inspected_pe = 0usize;
    for entry in walkdir::WalkDir::new(dir)
        .max_depth(2)
        .follow_links(false)
        .into_iter()
        .flatten()
        .take(400)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let fl = fname.to_lowercase();

        if (fl.starts_with("unins") && fl.ends_with(".dat"))
            || matches!(
                fl.as_str(),
                "install.log" | "uninstall.log" | "setup.ilg" | "install_manifest.txt"
            )
        {
            extract_installer_log_paths(path, inno_paths);
        } else if fl == "package.json" {
            if let Ok(raw) = fs::read_to_string(path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                        add_token(high_tokens, name, 4);
                    }
                    if let Some(prod) = val.get("productName").and_then(|v| v.as_str()) {
                        add_token(high_tokens, prod, 4);
                    }
                }
            }
        } else if fl == "appxmanifest.xml" {
            if let Ok(raw) = fs::read_to_string(path) {
                for seg in raw.split('"') {
                    let sl = seg.trim().to_lowercase();
                    if sl.ends_with(".exe") {
                        let base = sl.rsplit('\\').next().unwrap_or(&sl);
                        if !is_generic_exe(base) {
                            exe_names.insert(base.to_string());
                        }
                    }
                }
            }
        } else if fl.ends_with(".exe") && !is_generic_exe(&fl) {
            exe_names.insert(fl.clone());
            let stem = fl.trim_end_matches(".exe");
            add_token(medium_tokens, stem, 5);
            if inspected_pe < 6 {
                inspected_pe += 1;
                extract_pe_version_tokens(path, high_tokens, medium_tokens);
            }
        } else if fl.ends_with(".dll") && inspected_pe < 8 {
            let stem = fl.trim_end_matches(".dll");
            if stem.len() >= 6
                && (stem.contains("shell") || stem.contains("ext") || stem.contains("hook") || stem.contains("ctx"))
            {
                add_token(medium_tokens, stem, 6);
                inspected_pe += 1;
                extract_pe_version_tokens(path, high_tokens, medium_tokens);
            }
        }
    }
}

fn extract_installer_log_paths(dat_path: &Path, out: &mut HashSet<String>) {
    let Ok(bytes) = fs::read(dat_path) else {
        return;
    };
    if bytes.len() > 16 * 1024 * 1024 {
        return;
    }
    let mut cur = Vec::new();
    for &b in &bytes {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= 6 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    collect_path_candidate(s, out);
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 6 {
        if let Ok(s) = std::str::from_utf8(&cur) {
            collect_path_candidate(s, out);
        }
    }

    for offset in [0usize, 1usize] {
        let mut u16_cur = Vec::new();
        let mut i = offset;
        while i + 1 < bytes.len() {
            let u = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            if (0x20..=0x7E).contains(&u) || (u >= 0xA0 && u < 0xD800) {
                u16_cur.push(u);
            } else {
                if u16_cur.len() >= 6 {
                    if let Ok(s) = String::from_utf16(&u16_cur) {
                        collect_path_candidate(&s, out);
                    }
                }
                u16_cur.clear();
            }
            i += 2;
        }
        if u16_cur.len() >= 6 {
            if let Ok(s) = String::from_utf16(&u16_cur) {
                collect_path_candidate(&s, out);
            }
        }
    }
}

fn collect_path_candidate(s: &str, out: &mut HashSet<String>) {
    let trimmed = s.trim();
    if trimmed.len() >= 6
        && trimmed.as_bytes().get(1) == Some(&b':')
        && trimmed.as_bytes().get(2) == Some(&b'\\')
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
    {
        let lower = trimmed.to_lowercase();
        if !is_unsafe_seed_path(&lower) && out.len() < 4000 {
            out.insert(trimmed.to_string());
        }
    }
}

fn extract_pe_version_tokens(
    exe_path: &Path,
    high_tokens: &mut HashSet<String>,
    medium_tokens: &mut HashSet<String>,
) {
    let Ok(meta) = fs::metadata(exe_path) else {
        return;
    };
    if meta.len() > 24 * 1024 * 1024 {
        return;
    }
    let Ok(bytes) = fs::read(exe_path) else {
        return;
    };
    let keys = [
        ("InternalName", true),
        ("ProductName", true),
        ("CompanyName", false),
    ];
    for (key, is_high) in keys {
        if let Some(val) = find_utf16le_version_field(&bytes, key) {
            if is_high {
                add_token(high_tokens, &val, 4);
            } else if !is_major_platform_vendor(&val) {
                add_token(medium_tokens, &val, 4);
            }
        }
    }
}

fn find_utf16le_version_field(bytes: &[u8], field: &str) -> Option<String> {
    let mut needle = Vec::with_capacity((field.len() + 1) * 2);
    for ch in field.encode_utf16() {
        needle.extend_from_slice(&ch.to_le_bytes());
    }
    needle.extend_from_slice(&[0u8, 0u8]);

    let pos = bytes.windows(needle.len()).position(|w| w == needle.as_slice())?;
    let mut idx = pos + needle.len();
    while idx + 1 < bytes.len() && bytes[idx] == 0 && bytes[idx + 1] == 0 {
        idx += 2;
    }
    let mut units = Vec::new();
    while idx + 1 < bytes.len() && units.len() < 96 {
        let u = u16::from_le_bytes([bytes[idx], bytes[idx + 1]]);
        if u == 0 {
            break;
        }
        if (0x20..=0x7E).contains(&u) {
            units.push(u);
        } else {
            break;
        }
        idx += 2;
    }
    if units.len() >= 4 {
        String::from_utf16(&units).ok().map(|s| s.trim().to_string())
    } else {
        None
    }
}

fn strip_version_suffix(name: &str) -> String {
    let base = name.split(" - ").next().unwrap_or(name);
    let mut parts = Vec::new();
    for tok in base.split_whitespace() {
        let clean = tok.trim_matches(|c: char| c == '(' || c == ')' || c == '[' || c == ']');
        let lower = clean.to_lowercase();
        if lower == "for" && !parts.is_empty() {
            break;
        }
        let is_ver = clean.starts_with('v') && clean[1..].chars().next().is_some_and(|c| c.is_ascii_digit())
            || clean.chars().next().is_some_and(|c| c.is_ascii_digit()) && clean.contains('.');
        let is_arch = matches!(lower.as_str(), "x64" | "x86" | "64-bit" | "32-bit" | "arm64");
        if is_ver || is_arch {
            break;
        }
        parts.push(tok);
    }
    if parts.is_empty() {
        name.trim().to_string()
    } else {
        parts.join(" ")
    }
}

fn collect_app_ancestors(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut cur = Some(path);
    let mut depth = 0usize;
    while let Some(p) = cur {
        let lower = p.to_string_lossy().to_lowercase();
        if is_unsafe_seed_path(&lower) || is_user_container_dir(&lower) || depth > 4 {
            break;
        }
        out.push(p.to_path_buf());
        let is_ver_like = p
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(is_version_folder_name);
        if !is_ver_like && depth >= 1 {
            break;
        }
        cur = p.parent();
        depth += 1;
    }
    out
}

fn is_version_folder_name(name: &str) -> bool {
    let l = name.to_lowercase();
    l == "versions"
        || l == "bin"
        || l == "app"
        || l == "current"
        || l == "64bit"
        || l == "32bit"
        || l.starts_with("version-")
        || l.starts_with("app-")
}

fn is_user_container_dir(lower: &str) -> bool {
    let trimmed = lower.trim_end_matches('\\');
    trimmed.ends_with("\\appdata")
        || trimmed.ends_with("\\appdata\\local")
        || trimmed.ends_with("\\appdata\\roaming")
        || trimmed.ends_with("\\appdata\\locallow")
        || trimmed.ends_with("\\appdata\\local\\programs")
        || trimmed.ends_with("\\program files")
        || trimmed.ends_with("\\program files (x86)")
        || trimmed.ends_with("\\programdata")
}

fn clean_publisher(pub_str: &str) -> String {
    let mut s = pub_str.trim().to_string();
    for suffix in [", Inc.", " Inc.", ", LLC", " LLC", ", Ltd.", " Ltd.", " Corp.", " Corporation", " GmbH", " S.r.l."] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped.trim().to_string();
        }
    }
    s
}

fn add_token(set: &mut HashSet<String>, raw: &str, min_len: usize) {
    let t = raw.trim().to_lowercase();
    if t.len() < min_len {
        return;
    }
    if STOP_WORDS.contains(&t.as_str()) {
        return;
    }
    if t.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c == '_') {
        return;
    }
    set.insert(t);
}

fn is_generic_exe(fl: &str) -> bool {
    matches!(
        fl,
        "unins000.exe"
            | "unins001.exe"
            | "uninstall.exe"
            | "uninst.exe"
            | "setup.exe"
            | "update.exe"
            | "updater.exe"
            | "msiexec.exe"
            | "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "launcher.exe"
            | "helper.exe"
            | "crashpad_handler.exe"
            | "crashreporter.exe"
    )
}

fn is_major_platform_vendor(s: &str) -> bool {
    let l = s.to_lowercase();
    matches!(
        l.as_str(),
        "microsoft" | "google" | "apple" | "nvidia" | "amd" | "intel" | "valve" | "mozilla" | "adobe"
    )
}

fn is_unsafe_seed_path(lower: &str) -> bool {
    let trimmed = lower.trim_end_matches('\\');
    if trimmed.len() <= 3 {
        return true;
    }
    let sys_drive = env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .to_lowercase();
    let blocked = [
        format!("{sys_drive}\\windows"),
        format!("{sys_drive}\\windows\\system32"),
        format!("{sys_drive}\\windows\\syswow64"),
        format!("{sys_drive}\\program files"),
        format!("{sys_drive}\\program files (x86)"),
        format!("{sys_drive}\\programdata"),
        format!("{sys_drive}\\users"),
    ];
    blocked.iter().any(|b| trimmed == b) || crate::scanner::is_protected_fs_path(Path::new(trimmed))
}
