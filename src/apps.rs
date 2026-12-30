use std::collections::HashMap;
use std::env;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, FILETIME, HANDLE};
use windows_sys::Win32::System::Registry::{RegQueryInfoKeyW, HKEY};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList,
    QueryInformationJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW,
    WaitForSingleObject, INFINITE, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
use winreg::RegKey;

#[derive(Clone, Debug)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub modify_path: String,
    pub url_info_about: String,
    pub display_icon: String,
    pub install_date: String,
    pub estimated_size_kb: u64,
    pub registry_key_path: String,
    pub registry_key_name: String,
    pub product_guid: Option<String>,
    pub hive_name: String,
    pub is_64bit: bool,
}

pub fn enumerate_installed_apps() -> Vec<InstalledApp> {
    let sources = [
        (HKEY_LOCAL_MACHINE, "HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", KEY_READ | KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, "HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", KEY_READ | KEY_WOW64_32KEY),
        (HKEY_CURRENT_USER, "HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", KEY_READ | KEY_WOW64_64KEY),
        (HKEY_CURRENT_USER, "HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", KEY_READ | KEY_WOW64_32KEY),
    ];

    let dir_index = InstallDirIndex::scan();
    let mut by_key: HashMap<String, (i32, InstalledApp)> = HashMap::with_capacity(256);

    for (hkey, hive_name, subkey_path, flags) in sources {
        let root = RegKey::predef(hkey);
        let Ok(uninstall_key) = root.open_subkey_with_flags(subkey_path, flags) else {
            continue;
        };
        let is_wow64 = (flags & KEY_WOW64_32KEY) != 0 && hive_name == "HKLM";
        let display_base = if is_wow64 {
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
        } else {
            subkey_path
        };

        for key_name in uninstall_key.enum_keys().flatten() {
            let Ok(app_key) = uninstall_key.open_subkey_with_flags(&key_name, flags) else {
                continue;
            };
            if let Some(app) = read_app_from_reg_key(
                &app_key,
                hive_name,
                display_base,
                &key_name,
                (flags & KEY_WOW64_32KEY) == 0,
                false,
                &dir_index,
            ) {
                insert_better_app(&mut by_key, app, 10);
            }
        }
    }

    enumerate_hkey_users_apps(&mut by_key, &dir_index);
    enumerate_installer_userdata_apps(&mut by_key, &dir_index);

    let mut apps: Vec<InstalledApp> = by_key.into_values().map(|(_, a)| a).collect();
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

fn enumerate_hkey_users_apps(
    by_key: &mut HashMap<String, (i32, InstalledApp)>,
    dir_index: &InstallDirIndex,
) {
    let hku = RegKey::predef(HKEY_USERS);
    for sid in hku.enum_keys().flatten() {
        let low = sid.to_lowercase();
        if low == ".default" || low.ends_with("_classes") || !sid.starts_with("S-1-5-21-") {
            continue;
        }
        for (rel_sub, is_64) in [
            ("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", true),
            ("SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", false),
        ] {
            let full_sub = format!("{sid}\\{rel_sub}");
            let Ok(uninst_key) = hku.open_subkey_with_flags(&full_sub, KEY_READ | KEY_WOW64_64KEY) else {
                continue;
            };
            for key_name in uninst_key.enum_keys().flatten() {
                let Ok(app_key) = uninst_key.open_subkey_with_flags(&key_name, KEY_READ | KEY_WOW64_64KEY) else {
                    continue;
                };
                if let Some(app) =
                    read_app_from_reg_key(&app_key, "HKU", &full_sub, &key_name, is_64, false, dir_index)
                {
                    insert_better_app(by_key, app, 8);
                }
            }
        }
    }
}

fn read_arp_slow_info_cache(key_name: &str) -> Option<(u64, String)> {
    let sub = format!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Management\\ARPCache\\{key_name}");
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for flags in [KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY] {
            let Ok(k) = RegKey::predef(hive).open_subkey_with_flags(&sub, flags) else {
                continue;
            };
            let Ok(raw) = k.get_raw_value("SlowInfoCache") else {
                continue;
            };
            let bytes = raw.bytes;
            if bytes.len() < 16 {
                continue;
            }
            let size_bytes = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
            let size_kb = if size_bytes > 0 && size_bytes < (1u64 << 46) {
                size_bytes / 1024
            } else {
                0
            };
            let mut path_str = String::new();
            if bytes.len() > 28 {
                let u16s: Vec<u16> = bytes[28..]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&w| w != 0)
                    .collect();
                let s = String::from_utf16_lossy(&u16s).trim().to_string();
                if s.len() >= 4 && s.contains('\\') {
                    path_str = s;
                }
            }
            if size_kb > 0 || !path_str.is_empty() {
                return Some((size_kb, path_str));
            }
        }
    }
    None
}

fn enumerate_installer_userdata_apps(
    by_key: &mut HashMap<String, (i32, InstalledApp)>,
    dir_index: &InstallDirIndex,
) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let base = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData";
    let Ok(ud_key) = hklm.open_subkey_with_flags(base, KEY_READ | KEY_WOW64_64KEY) else {
        return;
    };
    for sid in ud_key.enum_keys().flatten() {
        let products_path = format!("{base}\\{sid}\\Products");
        let Ok(products_key) = hklm.open_subkey_with_flags(&products_path, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        for packed_id in products_key.enum_keys().flatten() {
            let props_sub = format!("{packed_id}\\InstallProperties");
            let Ok(props_key) = products_key.open_subkey_with_flags(&props_sub, KEY_READ | KEY_WOW64_64KEY) else {
                continue;
            };
            let unpacked = unpack_msi_guid(&packed_id).unwrap_or_else(|| packed_id.clone());
            if let Some(mut app) = read_app_from_reg_key(
                &props_key,
                "HKLM",
                &products_path,
                &props_sub,
                true,
                true,
                dir_index,
            ) {
                if app.product_guid.is_none() && unpacked.starts_with('{') {
                    app.product_guid = Some(unpacked.clone());
                }
                if app.uninstall_string.is_empty() && unpacked.starts_with('{') {
                    app.uninstall_string = format!("MsiExec.exe /X{unpacked}");
                }
                if app.display_icon.is_empty() {
                    if let Some(icon) = lookup_msi_product_icon_packed(&packed_id) {
                        app.display_icon = icon;
                    }
                }
                insert_better_app(by_key, app, 5);
            }
        }
    }
}

fn read_app_from_reg_key(
    app_key: &RegKey,
    hive_name: &str,
    display_base: &str,
    key_name: &str,
    is_64bit: bool,
    from_installer_userdata: bool,
    dir_index: &InstallDirIndex,
) -> Option<InstalledApp> {
    let system_component: u32 = app_key.get_value("SystemComponent").unwrap_or(0);
    if system_component == 1 {
        return None;
    }
    let parent_key: String = app_key.get_value("ParentKeyName").unwrap_or_default();
    if !parent_key.trim().is_empty() {
        return None;
    }
    let release_type: String = app_key.get_value("ReleaseType").unwrap_or_default();
    if is_windows_update_release_type(&release_type) {
        return None;
    }
    let name: String = app_key.get_value("DisplayName").unwrap_or_default();
    let name = name.trim().to_string();
    if name.is_empty() {
        return None;
    }

    let mut uninstall_string: String = app_key.get_value("UninstallString").unwrap_or_default();
    let quiet_uninstall_string: String = app_key.get_value("QuietUninstallString").unwrap_or_default();
    let modify_path: String = app_key.get_value("ModifyPath").unwrap_or_default();
    let windows_installer: u32 = app_key.get_value("WindowsInstaller").unwrap_or(0);

    let product_guid = extract_guid(key_name)
        .or_else(|| extract_guid(&uninstall_string))
        .or_else(|| extract_guid(&modify_path));

    if uninstall_string.trim().is_empty() && quiet_uninstall_string.trim().is_empty() {
        if windows_installer == 1 || from_installer_userdata {
            if let Some(ref g) = product_guid {
                uninstall_string = format!("MsiExec.exe /X{g}");
            }
        }
    }
    if uninstall_string.trim().is_empty()
        && quiet_uninstall_string.trim().is_empty()
        && modify_path.trim().is_empty()
        && !from_installer_userdata
    {
        return None;
    }

    let publisher: String = app_key.get_value("Publisher").unwrap_or_default();
    let version: String = app_key.get_value("DisplayVersion").unwrap_or_default();
    let url_info: String = app_key
        .get_value("URLInfoAbout")
        .or_else(|_| app_key.get_value("HelpLink"))
        .unwrap_or_default();
    let mut display_icon: String = app_key.get_value("DisplayIcon").unwrap_or_default();
    if display_icon.trim().is_empty() {
        if let Some(ref g) = product_guid {
            if let Some(icon) = lookup_msi_product_icon(g) {
                display_icon = icon;
            }
        }
    }
    let raw_date: String = app_key.get_value("InstallDate").unwrap_or_default();
    let mut estimated_size_kb: u64 = app_key.get_value::<u32, _>("EstimatedSize").unwrap_or(0) as u64;
    let raw_loc: String = app_key.get_value("InstallLocation").unwrap_or_default();

    if estimated_size_kb == 0 || display_icon.trim().is_empty() || raw_loc.trim().is_empty() {
        if let Some((arp_kb, arp_path)) = read_arp_slow_info_cache(key_name) {
            if estimated_size_kb == 0 && arp_kb > 0 {
                estimated_size_kb = arp_kb;
            }
            if display_icon.trim().is_empty() && !arp_path.is_empty() {
                display_icon = arp_path;
            }
        }
    }

    let install_location = resolve_install_location(
        &raw_loc,
        &display_icon,
        &uninstall_string,
        &name,
        publisher.trim(),
        dir_index,
    );
    let install_date = resolve_install_date(&raw_date, app_key, &install_location, &uninstall_string);
    let reg_full_path = format!("{hive_name}\\{display_base}\\{key_name}");

    Some(InstalledApp {
        id: reg_full_path.clone(),
        name,
        publisher: publisher.trim().to_string(),
        version: version.trim().to_string(),
        install_location,
        uninstall_string: uninstall_string.trim().to_string(),
        quiet_uninstall_string: quiet_uninstall_string.trim().to_string(),
        modify_path: modify_path.trim().to_string(),
        url_info_about: url_info.trim().to_string(),
        display_icon: display_icon.trim().to_string(),
        install_date,
        estimated_size_kb,
        registry_key_path: reg_full_path,
        registry_key_name: key_name.to_string(),
        product_guid,
        hive_name: hive_name.to_string(),
        is_64bit,
    })
}

fn is_windows_update_release_type(rt: &str) -> bool {
    let lower = rt.trim().to_lowercase();
    matches!(
        lower.as_str(),
        "update" | "security update" | "hotfix" | "update rollup" | "servicepack"
    )
}

fn insert_better_app(
    by_key: &mut HashMap<String, (i32, InstalledApp)>,
    app: InstalledApp,
    source_priority: i32,
) {
    let dedup_key = if let Some(ref g) = app.product_guid {
        format!("guid:{}", g.to_lowercase())
    } else {
        format!(
            "nv:{}|{}",
            app.name.to_lowercase(),
            app.version.to_lowercase()
        )
    };
    let score = source_priority
        + if !app.uninstall_string.is_empty() { 4 } else { 0 }
        + if !app.install_location.is_empty() { 3 } else { 0 }
        + if !app.display_icon.is_empty() { 2 } else { 0 }
        + if !app.install_date.is_empty() { 1 } else { 0 }
        + if app.estimated_size_kb > 0 { 1 } else { 0 };

    match by_key.get_mut(&dedup_key) {
        Some((existing_score, existing)) => {
            if score > *existing_score {
                let mut merged = app;
                if merged.install_location.is_empty() {
                    merged.install_location = existing.install_location.clone();
                }
                if merged.display_icon.is_empty() {
                    merged.display_icon = existing.display_icon.clone();
                }
                if merged.install_date.is_empty() {
                    merged.install_date = existing.install_date.clone();
                }
                if merged.estimated_size_kb < existing.estimated_size_kb {
                    merged.estimated_size_kb = existing.estimated_size_kb;
                }
                *existing = merged;
                *existing_score = score;
            } else {
                if existing.install_location.is_empty() && !app.install_location.is_empty() {
                    existing.install_location = app.install_location;
                }
                if existing.display_icon.is_empty() && !app.display_icon.is_empty() {
                    existing.display_icon = app.display_icon;
                }
                if existing.install_date.is_empty() && !app.install_date.is_empty() {
                    existing.install_date = app.install_date;
                }
                if existing.estimated_size_kb < app.estimated_size_kb {
                    existing.estimated_size_kb = app.estimated_size_kb;
                }
            }
        }
        None => {
            by_key.insert(dedup_key, (score, app));
        }
    }
}

fn resolve_install_date(
    raw_date: &str,
    app_key: &RegKey,
    install_location: &str,
    uninstall_string: &str,
) -> String {
    if let Some(norm) = normalize_install_date(raw_date) {
        return norm;
    }
    if let Some(ft_date) = reg_key_last_write_yyyymmdd(app_key) {
        return ft_date;
    }
    if !install_location.is_empty() {
        if let Some(d) = path_timestamp_yyyymmdd(Path::new(install_location)) {
            return d;
        }
    }
    if let Some(exe) = extract_executable_path(uninstall_string) {
        if let Some(d) = path_timestamp_yyyymmdd(&exe) {
            return d;
        }
    }
    String::new()
}

fn normalize_install_date(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 8 {
        let y: u32 = digits[0..4].parse().ok()?;
        let m: u32 = digits[4..6].parse().ok()?;
        let d: u32 = digits[6..8].parse().ok()?;
        if (1995..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
            return Some(digits);
        }
        let y2: u32 = digits[4..8].parse().ok()?;
        let m2: u32 = digits[0..2].parse().ok()?;
        let d2: u32 = digits[2..4].parse().ok()?;
        if (1995..=2100).contains(&y2) && (1..=12).contains(&m2) && (1..=31).contains(&d2) {
            return Some(format!("{y2:04}{m2:02}{d2:02}"));
        }
    }
    None
}

fn reg_key_last_write_yyyymmdd(key: &RegKey) -> Option<String> {
    let mut ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let status = unsafe {
        RegQueryInfoKeyW(
            key.raw_handle() as HKEY,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut ft,
        )
    };
    if status != 0 {
        return None;
    }
    let ft64 = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    if ft64 == 0 {
        return None;
    }
    let unix_secs = (ft64 / 10_000_000) as i64 - 11_644_473_600;
    chrono::DateTime::from_timestamp(unix_secs, 0).map(|dt| dt.format("%Y%m%d").to_string())
}

fn path_timestamp_yyyymmdd(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    let st = meta.created().or_else(|_| meta.modified()).ok()?;
    let secs = st.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    chrono::DateTime::from_timestamp(secs, 0).map(|dt| dt.format("%Y%m%d").to_string())
}

struct InstallDirIndex {
    by_norm: HashMap<String, PathBuf>,
}

impl InstallDirIndex {
    fn scan() -> Self {
        let mut by_norm = HashMap::with_capacity(256);
        let mut roots = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "ProgramData"] {
            if let Ok(v) = env::var(var) {
                let p = PathBuf::from(v);
                if p.is_dir() {
                    roots.push((p.clone(), var != "LOCALAPPDATA" && var != "ProgramData"));
                    if var == "LOCALAPPDATA" {
                        let progs = p.join("Programs");
                        if progs.is_dir() {
                            roots.push((progs, true));
                        }
                    }
                }
            }
        }
        for (root, scan_vendor_children) in roots {
            let Ok(entries) = std::fs::read_dir(&root) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() || is_generic_system_dir(&p) {
                    continue;
                }
                let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let nf = normalize_token(fname);
                if nf.len() >= 3 {
                    by_norm.entry(nf.clone()).or_insert_with(|| p.clone());
                }
                if scan_vendor_children
                    && !matches!(
                        nf.as_str(),
                        "windowsapps"
                            | "commonfiles"
                            | "internetexplorer"
                            | "windowsnt"
                            | "windowspowershell"
                            | "windowsdefender"
                            | "msbuild"
                            | "referenceassemblies"
                            | "dotnet"
                    )
                {
                    if let Ok(children) = std::fs::read_dir(&p) {
                        for child in children.flatten().take(24) {
                            let cp = child.path();
                            if !cp.is_dir() {
                                continue;
                            }
                            if let Some(cname) = cp.file_name().and_then(|n| n.to_str()) {
                                let nc = normalize_token(cname);
                                if nc.len() >= 4 {
                                    by_norm.entry(nc).or_insert(cp);
                                }
                            }
                        }
                    }
                }
            }
        }
        Self { by_norm }
    }

    fn find(&self, display_name: &str, publisher: &str) -> Option<PathBuf> {
        let norm_name = normalize_token(display_name);
        if norm_name.len() < 3 {
            return None;
        }
        if let Some(p) = self.by_norm.get(&norm_name) {
            return Some(p.clone());
        }
        let norm_pub = normalize_token(publisher);
        if norm_pub.len() >= 3 {
            if let Some(pub_dir) = self.by_norm.get(&norm_pub) {
                let sub = pub_dir.join(display_name);
                if sub.is_dir() {
                    return Some(sub);
                }
            }
        }
        None
    }
}

pub struct AppDataIndex {
    by_norm: HashMap<String, Vec<PathBuf>>,
}

impl AppDataIndex {
    pub fn scan() -> Self {
        let mut by_norm: HashMap<String, Vec<PathBuf>> = HashMap::with_capacity(256);
        let mut roots = Vec::new();
        for var in ["LOCALAPPDATA", "APPDATA", "ProgramData"] {
            if let Ok(root_str) = env::var(var) {
                let p = PathBuf::from(root_str);
                if var == "LOCALAPPDATA" {
                    let pkgs = p.join("Packages");
                    if pkgs.is_dir() {
                        roots.push(pkgs);
                    }
                }
                roots.push(p);
            }
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            let locallow = PathBuf::from(profile).join("AppData\\LocalLow");
            if locallow.is_dir() {
                roots.push(locallow);
            }
        }
        for root in roots {
            if let Ok(entries) = std::fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !p.is_dir() || is_generic_system_dir(&p) {
                        continue;
                    }
                    if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                        let nf = normalize_token(fname);
                        if nf.len() >= 4 {
                            by_norm.entry(nf).or_default().push(p);
                        }
                    }
                }
            }
        }
        Self { by_norm }
    }
}

fn resolve_install_location(
    raw_loc: &str,
    display_icon: &str,
    uninstall_string: &str,
    display_name: &str,
    publisher: &str,
    dir_index: &InstallDirIndex,
) -> String {
    let cleaned = expand_env_vars(raw_loc.trim().trim_matches('"').trim_end_matches('\\'));
    if !cleaned.is_empty() {
        let p = PathBuf::from(&cleaned);
        if p.exists() && !is_generic_system_dir(&p) {
            return promote_app_root(&p).to_string_lossy().to_string();
        }
    }
    for candidate in [display_icon, uninstall_string] {
        let expanded = expand_env_vars(candidate);
        if let Some(dir) = extract_parent_dir_from_command(&expanded) {
            let promoted = promote_app_root(&dir);
            if !is_generic_system_dir(&promoted) && promoted.exists() {
                return promoted.to_string_lossy().to_string();
            }
        }
    }
    if let Some(found) = dir_index.find(display_name, publisher) {
        return found.to_string_lossy().to_string();
    }
    cleaned
}

fn promote_app_root(dir: &Path) -> PathBuf {
    let mut cur = dir.to_path_buf();
    for _ in 0..2 {
        let Some(leaf) = cur.file_name().and_then(|n| n.to_str()) else {
            break;
        };
        let lower = leaf.to_lowercase();
        let is_nested = matches!(
            lower.as_str(),
            "bin" | "bin64" | "uninst" | "uninstall" | "installer" | "application" | "current"
        ) || lower.starts_with("app-")
            || lower.chars().all(|c| c.is_ascii_digit() || c == '.');
        if !is_nested {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if is_generic_system_dir(parent) {
            break;
        }
        cur = parent.to_path_buf();
    }
    cur
}

fn normalize_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn calculate_app_disk_size_kb(app: &InstalledApp, index: &AppDataIndex) -> u64 {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if !app.install_location.is_empty() {
        let p = PathBuf::from(&app.install_location);
        if p.is_dir() && !is_generic_system_dir(&p) {
            dirs.push(p);
        }
    }

    let mut match_tokens = Vec::new();
    let n_name = normalize_token(&app.name);
    if n_name.len() >= 4 {
        match_tokens.push(n_name);
    }
    if !app.install_location.is_empty() {
        if let Some(leaf) = Path::new(&app.install_location)
            .file_name()
            .and_then(|n| n.to_str())
        {
            let nl = normalize_token(leaf);
            if nl.len() >= 4 && !match_tokens.contains(&nl) {
                match_tokens.push(nl);
            }
        }
    }

    for tok in &match_tokens {
        if let Some(paths) = index.by_norm.get(tok) {
            dirs.extend(paths.iter().cloned());
        }
    }

    let mut unique: Vec<PathBuf> = Vec::new();
    dirs.sort_by_key(|p| p.to_string_lossy().len());
    for d in dirs {
        let dl = d.to_string_lossy().to_lowercase();
        let covered = unique.iter().any(|u| {
            let ul = u.to_string_lossy().to_lowercase();
            dl == ul || dl.starts_with(&format!("{ul}\\"))
        });
        if !covered {
            unique.push(d);
        }
    }

    let mut total_bytes = 0u64;
    for dir in unique {
        for entry in walkdir::WalkDir::new(dir)
            .max_depth(10)
            .follow_links(false)
            .into_iter()
            .flatten()
            .take(60_000)
        {
            if entry.file_type().is_file() {
                if let Ok(m) = entry.metadata() {
                    total_bytes = total_bytes.saturating_add(m.len());
                }
            }
        }
    }

    let disk_kb = total_bytes / 1024;
    disk_kb.max(app.estimated_size_kb)
}

pub fn lookup_msi_product_icon(guid: &str) -> Option<String> {
    let packed = pack_msi_guid(guid)?;
    lookup_msi_product_icon_packed(&packed)
}

fn lookup_msi_product_icon_packed(packed: &str) -> Option<String> {
    let candidates = [
        (HKEY_LOCAL_MACHINE, format!("SOFTWARE\\Classes\\Installer\\Products\\{packed}")),
        (HKEY_CURRENT_USER, format!("Software\\Microsoft\\Installer\\Products\\{packed}")),
    ];
    for (hive, path) in candidates {
        if let Ok(k) = RegKey::predef(hive).open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY) {
            if let Ok(icon) = k.get_value::<String, _>("ProductIcon") {
                let t = icon.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn pack_msi_guid(guid: &str) -> Option<String> {
    let hex: String = guid.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let b = hex.as_bytes();
    let mut out = String::with_capacity(32);
    for &(start, len) in &[(0usize, 8usize), (8, 4), (12, 4)] {
        for i in (start..start + len).rev() {
            out.push(b[i] as char);
        }
    }
    for i in (16..32).step_by(2) {
        out.push(b[i + 1] as char);
        out.push(b[i] as char);
    }
    Some(out.to_uppercase())
}

fn unpack_msi_guid(packed: &str) -> Option<String> {
    if packed.len() != 32 || !packed.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let b = packed.as_bytes();
    let mut raw = String::with_capacity(32);
    for &(start, len) in &[(0usize, 8usize), (8, 4), (12, 4)] {
        for i in (start..start + len).rev() {
            raw.push(b[i] as char);
        }
    }
    for i in (16..32).step_by(2) {
        raw.push(b[i + 1] as char);
        raw.push(b[i] as char);
    }
    Some(format!(
        "{{{}-{}-{}-{}-{}}}",
        &raw[0..8],
        &raw[8..12],
        &raw[12..16],
        &raw[16..20],
        &raw[20..32]
    ))
}

pub fn extract_executable_path(cmd: &str) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        let lower = trimmed.to_lowercase();
        if let Some(idx) = lower.find(".exe") {
            &trimmed[..idx + 4]
        } else if let Some(idx) = lower.find(".ico") {
            &trimmed[..idx + 4]
        } else {
            trimmed.split(',').next().unwrap_or(trimmed).split_whitespace().next().unwrap_or("")
        }
    };
    let clean = path_str.split(',').next().unwrap_or(path_str).trim().trim_matches('"');
    if clean.len() < 4 || !clean.contains('\\') {
        return None;
    }
    Some(PathBuf::from(clean))
}

fn extract_parent_dir_from_command(cmd: &str) -> Option<PathBuf> {
    let exe = extract_executable_path(cmd)?;
    let lower = exe.to_string_lossy().to_lowercase();
    if lower.contains("msiexec") || lower.contains("rundll32") || lower.contains("cmd.exe") {
        return None;
    }
    exe.parent().map(|p| p.to_path_buf())
}

fn is_generic_system_dir(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    let blocked = [
        "c:\\windows",
        "c:\\windows\\system32",
        "c:\\windows\\syswow64",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
    ];
    blocked.iter().any(|b| lower == *b) || crate::scanner::is_protected_fs_path(path)
}

pub fn extract_guid(input: &str) -> Option<String> {
    let start = input.find('{')?;
    let end = input[start..].find('}')?;
    let slice = &input[start..=start + end];
    if slice.len() == 38 && slice.chars().filter(|&c| c == '-').count() == 4 {
        Some(slice.to_uppercase())
    } else {
        None
    }
}

pub fn run_native_uninstaller(app: &InstalledApp, quiet: bool) -> Result<i32, String> {
    let raw_cmd = if quiet && !app.quiet_uninstall_string.is_empty() {
        &app.quiet_uninstall_string
    } else if !app.uninstall_string.is_empty() {
        &app.uninstall_string
    } else {
        &app.quiet_uninstall_string
    };
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return Err("No uninstall command registered for this application".to_string());
    }

    let expanded = expand_env_vars(trimmed);
    let final_cmd = normalize_msi_command(&expanded, quiet);

    match spawn_and_wait_with_job(&final_cmd) {
        Ok(code) => Ok(code),
        Err((err_code, _)) if err_code == 740 => run_via_shell_execute(&final_cmd),
        Err(_) => {
            let cmd_fallback = format!("cmd.exe /D /C \"{final_cmd}\"");
            spawn_and_wait_with_job(&cmd_fallback)
                .map_err(|(_, msg)| format!("Failed to launch uninstaller: {msg}"))
        }
    }
}

pub fn run_modify_command(app: &InstalledApp) -> Result<i32, String> {
    let trimmed = app.modify_path.trim();
    if trimmed.is_empty() {
        return Err("No modify command registered for this application".to_string());
    }
    let expanded = expand_env_vars(trimmed);
    match spawn_and_wait_with_job(&expanded) {
        Ok(code) => Ok(code),
        Err((err_code, _)) if err_code == 740 => run_via_shell_execute(&expanded),
        Err(_) => {
            let cmd_fallback = format!("cmd.exe /D /C \"{expanded}\"");
            spawn_and_wait_with_job(&cmd_fallback)
                .map_err(|(_, msg)| format!("Failed to launch modifier: {msg}"))
        }
    }
}

fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end_rel) = chars[i + 1..].iter().position(|&c| c == '%') {
                let var_name: String = chars[i + 1..i + 1 + end_rel].iter().collect();
                if !var_name.is_empty() {
                    if let Ok(val) = env::var(&var_name) {
                        out.push_str(&val);
                        i += end_rel + 2;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn normalize_msi_command(cmd: &str, quiet: bool) -> String {
    let lower = cmd.to_lowercase();
    let mut result = cmd.to_string();
    if lower.contains("msiexec") {
        if quiet {
            if let Some(pos) = lower.find("/i") {
                let after = lower.as_bytes().get(pos + 2).copied().unwrap_or(b' ');
                if after == b' ' || after == b'{' {
                    result.replace_range(pos..pos + 2, "/X");
                }
            }
            if !lower.contains("/q") {
                result.push_str(" /qn /norestart");
            }
        }
        return result;
    }
    if quiet && lower.contains("unins00") && !lower.contains("silent") {
        result.push_str(" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART");
    }
    result
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn spawn_and_wait_with_job(cmd_line: &str) -> Result<i32, (u32, String)> {
    let mut wide_cmd = to_wide_null(cmd_line);
    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNORMAL as u16;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

        let created = CreateProcessW(
            std::ptr::null(),
            wide_cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            0,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        );
        if created == 0 {
            let err = GetLastError();
            return Err((err, format!("CreateProcessW error {err}")));
        }

        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let job_assigned = !job.is_null() && AssignProcessToJobObject(job, pi.hProcess) != 0;

        CloseHandle(pi.hThread);

        WaitForSingleObject(pi.hProcess, INFINITE);
        let mut exit_code = 0u32;
        GetExitCodeProcess(pi.hProcess, &mut exit_code);
        CloseHandle(pi.hProcess);

        if job_assigned {
            wait_for_job_children(job);
        }
        if !job.is_null() {
            CloseHandle(job);
        }

        Ok(exit_code as i32)
    }
}

fn wait_for_job_children(job: HANDLE) {
    let deadline = Instant::now() + Duration::from_secs(600);
    let mut buf = vec![0usize; 68];
    let byte_len = (buf.len() * std::mem::size_of::<usize>()) as u32;
    loop {
        if Instant::now() >= deadline {
            break;
        }
        let mut ret_len = 0u32;
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr() as *mut _,
                byte_len,
                &mut ret_len,
            )
        };
        if ok == 0 {
            break;
        }
        let list = unsafe { &*(buf.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST) };
        let count = list.NumberOfProcessIdsInList as usize;
        if count == 0 {
            break;
        }
        let pids = unsafe { std::slice::from_raw_parts(list.ProcessIdList.as_ptr(), count) };
        let has_active_uninstaller = pids.iter().any(|&pid| !is_ignored_child_process(pid as u32));
        if !has_active_uninstaller {
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn is_ignored_child_process(pid: u32) -> bool {
    let Some(image_name) = process_image_basename(pid) else {
        return true;
    };
    matches!(
        image_name.as_str(),
        "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "brave.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "waterfox.exe"
            | "iexplore.exe"
            | "explorer.exe"
            | "notepad.exe"
            | "conhost.exe"
            | "dllhost.exe"
            | "werfault.exe"
            | "runtimebroker.exe"
            | "smartscreen.exe"
            | "backgroundtaskhost.exe"
    )
}

fn process_image_basename(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        let name = full.rsplit('\\').next().unwrap_or(&full).to_lowercase();
        Some(name)
    }
}

fn run_via_shell_execute(cmd_line: &str) -> Result<i32, String> {
    let (file, params) = split_command_and_args(cmd_line);
    let wide_file = to_wide_null(&file);
    let wide_params = to_wide_null(&params);
    unsafe {
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpFile = wide_file.as_ptr();
        sei.lpParameters = if params.is_empty() {
            std::ptr::null()
        } else {
            wide_params.as_ptr()
        };
        sei.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut sei) == 0 {
            return Err(format!("ShellExecuteExW failed ({})", GetLastError()));
        }
        let mut exit_code = 0u32;
        if !sei.hProcess.is_null() {
            WaitForSingleObject(sei.hProcess, INFINITE);
            GetExitCodeProcess(sei.hProcess, &mut exit_code);
            CloseHandle(sei.hProcess);
        }
        Ok(exit_code as i32)
    }
}

fn split_command_and_args(cmd: &str) -> (String, String) {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
    }
    let lower = trimmed.to_lowercase();
    if let Some(idx) = lower.find(".exe") {
        return (trimmed[..idx + 4].to_string(), trimmed[idx + 4..].trim().to_string());
    }
    match trimmed.split_once(char::is_whitespace) {
        Some((exe, args)) => (exe.to_string(), args.trim().to_string()),
        None => (trimmed.to_string(), String::new()),
    }
}

#[derive(Clone, Debug)]
pub struct WindowsStoreApp {
    pub full_name: String,
    pub family_name: String,
    pub display_name: String,
    pub version: String,
    pub install_folder: String,
}

pub fn enumerate_windows_apps() -> Vec<WindowsStoreApp> {
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let base = "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages";
    let Ok(pkgs) = root.open_subkey_with_flags(base, KEY_READ | KEY_WOW64_64KEY) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for full_name in pkgs.enum_keys().flatten() {
        let lower = full_name.to_lowercase();
        if lower.starts_with("microsoft.vclibs")
            || lower.starts_with("microsoft.ui.xaml")
            || lower.starts_with("microsoft.net.native")
            || lower.starts_with("microsoft.services.store")
            || lower.starts_with("microsoft.windowsappruntime")
            || lower.starts_with("microsoft.directxruntime")
            || lower.contains("_neutral_")
        {
            continue;
        }
        let Ok(sub) = pkgs.open_subkey_with_flags(&full_name, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        let raw_display: String = sub.get_value("DisplayName").unwrap_or_default();
        let install_folder: String = sub.get_value("PackageRootFolder").unwrap_or_default();
        let parts: Vec<&str> = full_name.split('_').collect();
        let pkg_name = parts.first().copied().unwrap_or(&full_name);
        let version = parts.get(1).copied().unwrap_or("").to_string();
        let pub_id = parts.last().copied().unwrap_or("");
        let family_name = if !pub_id.is_empty() && pkg_name != pub_id {
            format!("{pkg_name}_{pub_id}")
        } else {
            pkg_name.to_string()
        };
        let display_name = if raw_display.trim().is_empty() || raw_display.starts_with("@{") {
            pkg_name.to_string()
        } else {
            raw_display.trim().to_string()
        };
        out.push(WindowsStoreApp {
            full_name,
            family_name,
            display_name,
            version,
            install_folder,
        });
    }
    out.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
    out
}

pub fn uninstall_windows_app(app: &WindowsStoreApp) -> Result<i32, String> {
    let escaped = app.full_name.replace('\'', "''");
    let script = format!("Remove-AppxPackage -Package '{escaped}' -ErrorAction Stop");
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x08000000)
        .status()
        .map_err(|e| format!("Failed to invoke Remove-AppxPackage: {e}"))?;
    Ok(status.code().unwrap_or(0))
}
