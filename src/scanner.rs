use crate::seeds::AppSeeds;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{FSCTL_ENUM_USN_DATA, MFT_ENUM_DATA_V0, USN_RECORD_V2};
use windows_sys::Win32::System::IO::DeviceIoControl;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
use winreg::RegKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    Safe,
    Moderate,
    Advanced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    High,
    Medium,
    #[allow(dead_code)]
    Low,
}

#[derive(Clone, Debug)]
pub struct FileLeftover {
    pub path: PathBuf,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub confidence: Confidence,
    pub reason: String,
    pub selected: bool,
}

#[derive(Clone, Debug)]
pub struct RegistryLeftover {
    pub hive: String,
    pub key_path: String,
    pub value_name: Option<String>,
    pub value_preview: String,
    pub confidence: Confidence,
    pub reason: String,
    pub selected: bool,
    pub wow64_32: bool,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub files: Vec<FileLeftover>,
    pub registry: Vec<RegistryLeftover>,
}

struct TokenMatcher {
    high_ac: Option<AhoCorasick>,
    med_ac: Option<AhoCorasick>,
    exe_ac: Option<AhoCorasick>,
    exact_paths: Vec<String>,
    high_tokens: Vec<String>,
    med_tokens: Vec<String>,
}

impl TokenMatcher {
    fn from_seeds(seeds: &AppSeeds) -> Self {
        let build = |list: &[String]| -> Option<AhoCorasick> {
            if list.is_empty() {
                None
            } else {
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::LeftmostFirst)
                    .build(list)
                    .ok()
            }
        };
        Self {
            high_ac: build(&seeds.high_tokens),
            med_ac: build(&seeds.medium_tokens),
            exe_ac: build(&seeds.exe_names),
            exact_paths: seeds.exact_paths.clone(),
            high_tokens: seeds.high_tokens.clone(),
            med_tokens: seeds.medium_tokens.clone(),
        }
    }

    fn match_text(&self, text: &str) -> Option<(Confidence, String)> {
        if !self.exact_paths.is_empty() && text.contains('\\') {
            let lower = text.to_lowercase();
            for ep in &self.exact_paths {
                if lower.contains(ep) {
                    return Some((Confidence::High, "Exact install path reference".to_string()));
                }
            }
        }
        if let Some(ac) = &self.high_ac {
            if let Some(m) = ac.find(text) {
                let tok = &self.high_tokens[m.pattern().as_usize()];
                if has_token_boundary(text, m.start(), m.end()) {
                    return Some((Confidence::High, format!("Token match: {tok}")));
                }
            }
        }
        if let Some(ac) = &self.exe_ac {
            if ac.find(text).is_some() {
                return Some((Confidence::High, "Executable name match".to_string()));
            }
        }
        if let Some(ac) = &self.med_ac {
            if let Some(m) = ac.find(text) {
                let tok = &self.med_tokens[m.pattern().as_usize()];
                if has_token_boundary(text, m.start(), m.end()) {
                    return Some((Confidence::Medium, format!("Vendor/keyword match: {tok}")));
                }
            }
        }
        None
    }
}

fn has_token_boundary(s: &str, start: usize, end: usize) -> bool {
    let bytes = s.as_bytes();
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
    left_ok && right_ok
}

pub fn run_deep_scan(seeds: &AppSeeds, mode: ScanMode) -> ScanReport {
    let matcher = TokenMatcher::from_seeds(seeds);

    let (mut registry, hop2_paths) = scan_registry(seeds, &matcher, mode);

    let (mut files, _used_mft) = scan_filesystem(seeds, &matcher, &hop2_paths, mode);

    files.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| b.is_dir.cmp(&a.is_dir))
            .then_with(|| a.path.cmp(&b.path))
    });
    registry.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| a.hive.cmp(&b.hive))
            .then_with(|| a.key_path.cmp(&b.key_path))
    });

    ScanReport {
        files,
        registry,
    }
}

fn scan_registry(
    seeds: &AppSeeds,
    matcher: &TokenMatcher,
    mode: ScanMode,
) -> (Vec<RegistryLeftover>, Vec<String>) {
    let mut targets: Vec<(&'static str, &'static str, u32, usize, bool)> = vec![
        ("HKCU", "SOFTWARE", KEY_READ | KEY_WOW64_64KEY, 3, false),
        ("HKLM", "SOFTWARE", KEY_READ | KEY_WOW64_64KEY, 3, false),
        ("HKLM", "SOFTWARE", KEY_READ | KEY_WOW64_32KEY, 3, true),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Eventlog\\Application", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Management\\ARPCache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Management\\ARPCache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Shared Tools\\MSConfig\\startupreg", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Installer\\Products", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Installer\\UpgradeCodes", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Classes\\Installer\\Assemblies", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\SystemAppData", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\ActivatableClasses\\Package", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\Extensions\\ContractId", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Families", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ApplicationAssociationToasts", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKLM", "SOFTWARE\\Classes\\*\\shellex\\ContextMenuHandlers", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Classes\\Directory\\shellex\\ContextMenuHandlers", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\Cpls", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ControlPanel\\NameSpace", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\HTML Help", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\RegisteredApplications", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\RegisteredApplications", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKCU", "SOFTWARE\\RegisteredApplications", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Clients", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKLM", "SOFTWARE\\Clients", KEY_READ | KEY_WOW64_32KEY, 2, true),
        ("HKCU", "SOFTWARE\\Clients", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Persisted", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Internet Explorer\\ProtocolExecute", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MenuOrder\\Start Menu2\\Programs", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\ARP", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\SHC", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\ARP", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\SHC", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\DirectInput", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\RADAR\\HeapLeakDetection\\DiagnosedApplications", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\Folders", KEY_READ | KEY_WOW64_64KEY, 1, false),
    ];

    if mode != ScanMode::Safe {
        targets.push(("HKCU", "SOFTWARE\\Classes", KEY_READ | KEY_WOW64_64KEY, 3, false));
        targets.push(("HKCU", "SOFTWARE\\Classes\\CLSID", KEY_READ | KEY_WOW64_64KEY, 3, false));
        targets.push(("HKCU", "SOFTWARE\\Classes\\Applications", KEY_READ | KEY_WOW64_64KEY, 2, false));
        targets.push(("HKLM", "SOFTWARE\\Classes", KEY_READ | KEY_WOW64_64KEY, 1, false));
        targets.push(("HKLM", "SOFTWARE\\Classes\\Applications", KEY_READ | KEY_WOW64_64KEY, 2, false));
        targets.push(("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved", KEY_READ | KEY_WOW64_64KEY, 1, false));
        targets.push(("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved", KEY_READ | KEY_WOW64_32KEY, 1, true));
    }
    if mode == ScanMode::Advanced {
        targets.push(("HKLM", "SOFTWARE\\Classes\\CLSID", KEY_READ | KEY_WOW64_64KEY, 1, false));
        targets.push(("HKLM", "SOFTWARE\\Classes\\WOW6432Node\\CLSID", KEY_READ | KEY_WOW64_64KEY, 1, false));
        targets.push(("HKLM", "SOFTWARE\\Classes\\AppID", KEY_READ | KEY_WOW64_64KEY, 1, false));
        targets.push(("HKLM", "SOFTWARE\\Classes\\TypeLib", KEY_READ | KEY_WOW64_64KEY, 1, false));
    }

    let results: Vec<(Vec<RegistryLeftover>, Vec<String>)> = targets
        .into_par_iter()
        .map(|(hive, base_path, flags, max_depth, wow64_32)| {
            let hkey = if hive == "HKCU" {
                HKEY_CURRENT_USER
            } else {
                HKEY_LOCAL_MACHINE
            };
            let mut local_hits = Vec::new();
            let mut local_hop2 = Vec::new();
            let root = RegKey::predef(hkey);
            if let Ok(key) = root.open_subkey_with_flags(base_path, flags) {
                walk_reg_key(
                    &key,
                    hive,
                    base_path,
                    flags,
                    wow64_32,
                    0,
                    max_depth,
                    matcher,
                    mode,
                    &mut local_hits,
                    &mut local_hop2,
                );
            }
            (local_hits, local_hop2)
        })
        .collect();

    let mut all_hits = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut hop2_set = HashSet::new();

    if let Some((hive_str, sub)) = seeds.registry_key_path.split_once('\\') {
        let (hkey, wow32) = match hive_str {
            "HKCU" => (HKEY_CURRENT_USER, false),
            _ => (HKEY_LOCAL_MACHINE, sub.to_lowercase().contains("wow6432node")),
        };
        let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        let open_sub = if wow32 {
            sub.replace("WOW6432Node\\", "")
        } else {
            sub.to_string()
        };
        if RegKey::predef(hkey).open_subkey_with_flags(&open_sub, flags).is_ok() {
            let dedup = format!("{hive_str}|{open_sub}|");
            if seen_keys.insert(dedup) {
                all_hits.push(RegistryLeftover {
                    hive: hive_str.to_string(),
                    key_path: open_sub,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "Uninstall registration key".to_string(),
                    selected: true,
                    wow64_32: wow32,
                });
            }
        }
    }

    if let Some(packed) = &seeds.packed_product_guid {
        scan_msi_database(packed, &mut all_hits, &mut seen_keys, &mut hop2_set);
    }

    for (hits, hops) in results {
        for h in hits {
            let dedup = format!(
                "{}|{}|{}",
                h.hive,
                h.key_path.to_lowercase(),
                h.value_name.as_deref().unwrap_or("").to_lowercase()
            );
            if seen_keys.insert(dedup) {
                all_hits.push(h);
            }
        }
        for hp in hops {
            hop2_set.insert(hp);
        }
    }

    (all_hits, hop2_set.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
fn walk_reg_key(
    key: &RegKey,
    hive: &str,
    current_path: &str,
    flags: u32,
    wow64_32: bool,
    depth: usize,
    max_depth: usize,
    matcher: &TokenMatcher,
    mode: ScanMode,
    hits: &mut Vec<RegistryLeftover>,
    hop2: &mut Vec<String>,
) {
    if is_protected_registry_path(current_path) {
        return;
    }

    for val_res in key.enum_values() {
        let Ok((val_name, reg_val)) = val_res else {
            continue;
        };
        let val_str = reg_val.to_string();
        let matched = matcher
            .match_text(&val_name)
            .or_else(|| matcher.match_text(&val_str));

        if let Some((conf, reason)) = matched {
            if conf == Confidence::Medium && mode == ScanMode::Safe {
                continue;
            }
            if let Some(dir) = extract_dir_from_reg_value(&val_str) {
                hop2.push(dir);
            }
            if let Some(dir) = extract_dir_from_reg_value(&val_name) {
                hop2.push(dir);
            }
            let selected = match mode {
                ScanMode::Safe => conf == Confidence::High,
                ScanMode::Moderate => conf <= Confidence::Medium,
                ScanMode::Advanced => conf <= Confidence::Medium,
            };
            hits.push(RegistryLeftover {
                hive: hive.to_string(),
                key_path: current_path.to_string(),
                value_name: Some(val_name),
                value_preview: truncate_str(&val_str, 120),
                confidence: conf,
                reason,
                selected,
                wow64_32,
            });
        }
    }

    if depth >= max_depth {
        return;
    }

    for sub_name in key.enum_keys().flatten() {
        if current_path.eq_ignore_ascii_case("SOFTWARE")
            && (sub_name.eq_ignore_ascii_case("Classes")
                || sub_name.eq_ignore_ascii_case("WOW6432Node")
                || sub_name.eq_ignore_ascii_case("Microsoft"))
        {
            continue;
        }
        if current_path.eq_ignore_ascii_case("SOFTWARE\\Classes")
            && matches!(
                sub_name.to_lowercase().as_str(),
                "clsid"
                    | "interface"
                    | "typelib"
                    | "appid"
                    | "wow6432node"
                    | "installer"
                    | "packagedcom"
                    | "activatableclasses"
                    | "extensions"
                    | "local settings"
            )
        {
            continue;
        }
        let next_path = format!("{current_path}\\{sub_name}");
        if is_protected_registry_path(&next_path) {
            continue;
        }
        if let Some((conf, reason)) = matcher.match_text(&sub_name) {
            if !(conf == Confidence::Medium && mode == ScanMode::Safe) {
                if let Ok(matched_key) = key.open_subkey_with_flags(&sub_name, flags) {
                    collect_hop2_from_key(&matched_key, flags, 0, hop2);
                }
                let selected = match mode {
                    ScanMode::Safe => conf == Confidence::High,
                    ScanMode::Moderate | ScanMode::Advanced => conf <= Confidence::Medium,
                };
                hits.push(RegistryLeftover {
                    hive: hive.to_string(),
                    key_path: next_path,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: conf,
                    reason,
                    selected,
                    wow64_32,
                });
                continue;
            }
        }
        if let Ok(sub_key) = key.open_subkey_with_flags(&sub_name, flags) {
            walk_reg_key(
                &sub_key,
                hive,
                &next_path,
                flags,
                wow64_32,
                depth + 1,
                max_depth,
                matcher,
                mode,
                hits,
                hop2,
            );
        }
    }
}

fn scan_filesystem(
    seeds: &AppSeeds,
    matcher: &TokenMatcher,
    hop2_paths: &[String],
    mode: ScanMode,
) -> (Vec<FileLeftover>, bool) {
    let mut found: Vec<FileLeftover> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for ep in &seeds.exact_paths {
        let p = PathBuf::from(ep);
        if p.exists() && !is_protected_fs_path(&p) {
            let key = p.to_string_lossy().to_lowercase();
            if seen.insert(key) {
                found.push(FileLeftover {
                    path: p.clone(),
                    is_dir: p.is_dir(),
                    size_bytes: 0,
                    confidence: Confidence::High,
                    reason: "Remaining install directory".to_string(),
                    selected: true,
                });
            }
        }
    }

    for p_str in &seeds.inno_paths {
        let p = PathBuf::from(p_str);
        if p.exists() && !is_protected_fs_path(&p) {
            let key = p.to_string_lossy().to_lowercase();
            if seen.insert(key) {
                found.push(FileLeftover {
                    path: p.clone(),
                    is_dir: p.is_dir(),
                    size_bytes: 0,
                    confidence: Confidence::High,
                    reason: "Inno Setup manifest path".to_string(),
                    selected: true,
                });
            }
        }
    }

    for hp in hop2_paths {
        let p = PathBuf::from(hp);
        if p.exists() && !is_protected_fs_path(&p) {
            let key = p.to_string_lossy().to_lowercase();
            if seen.insert(key) {
                found.push(FileLeftover {
                    path: p.clone(),
                    is_dir: p.is_dir(),
                    size_bytes: 0,
                    confidence: Confidence::High,
                    reason: "Connected registry/MSI path reference".to_string(),
                    selected: true,
                });
            }
        }
    }

    for item in scan_shortcuts(matcher) {
        let key = item.path.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            found.push(item);
        }
    }
    for item in scan_prefetch_and_crashdumps(seeds) {
        let key = item.path.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            found.push(item);
        }
    }

    for item in scan_scheduled_tasks(matcher) {
        let key = item.path.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            found.push(item);
        }
    }

    let volumes = enumerate_fixed_drives(seeds.install_location.as_deref());

    let mut used_mft = false;
    let mut mft_hits = Vec::new();
    for vol in &volumes {
        if let Ok(hits) = scan_ntfs_mft(*vol, matcher, mode) {
            used_mft = true;
            mft_hits.extend(hits);
        }
    }

    if used_mft {
        for item in mft_hits {
            let key = item.path.to_string_lossy().to_lowercase();
            if seen.insert(key) {
                found.push(item);
            }
        }
    } else {
        let walk_hits = scan_filesystem_walkdir(matcher, mode);
        for item in walk_hits {
            let key = item.path.to_string_lossy().to_lowercase();
            if seen.insert(key) {
                found.push(item);
            }
        }
    }

    let mut collapsed = collapse_nested_paths(found);
    collapsed.par_iter_mut().for_each(|item| {
        if item.size_bytes == 0 {
            item.size_bytes = compute_path_size(&item.path);
        }
    });
    (collapsed, used_mft)
}

fn scan_ntfs_mft(
    drive_letter: char,
    matcher: &TokenMatcher,
    mode: ScanMode,
) -> Result<Vec<FileLeftover>, String> {
    let vol_path = format!("\\\\.\\{drive_letter}:");
    let wide: Vec<u16> = OsStr::new(&vol_path).encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0x80000000,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err("Unable to open NTFS volume (requires Administrator)".to_string());
    }

    let mut mft_data = MFT_ENUM_DATA_V0 {
        StartFileReferenceNumber: 0,
        LowUsn: 0,
        HighUsn: i64::MAX,
    };

    let mut buf = vec![0u8; 1024 * 1024];
    let mut bytes_returned: u32 = 0;

    let mut nodes: HashMap<u64, (u64, String, bool)> = HashMap::with_capacity(98_304);
    let mut candidate_frns: Vec<(u64, Confidence, String)> = Vec::new();
    let mut name_buf = String::with_capacity(260);

    loop {
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_ENUM_USN_DATA,
                &mft_data as *const _ as *const _,
                std::mem::size_of::<MFT_ENUM_DATA_V0>() as u32,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || bytes_returned <= 8 {
            break;
        }

        let next_frn = u64::from_le_bytes(buf[0..8].try_into().unwrap_or([0; 8]));
        let mut offset = 8usize;
        let limit = bytes_returned as usize;

        while offset + std::mem::size_of::<USN_RECORD_V2>() <= limit {
            let rec = unsafe { &*(buf.as_ptr().add(offset) as *const USN_RECORD_V2) };
            let rec_len = rec.RecordLength as usize;
            if rec_len == 0 || offset + rec_len > limit {
                break;
            }
            let name_len = rec.FileNameLength as usize;
            let name_off = offset + rec.FileNameOffset as usize;
            if name_len > 0 && name_off + name_len <= limit {
                let u16_slice = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().add(name_off) as *const u16,
                        name_len / 2,
                    )
                };
                name_buf.clear();
                for ch in std::char::decode_utf16(u16_slice.iter().copied()) {
                    name_buf.push(ch.unwrap_or('\u{FFFD}'));
                }
                let is_dir = (rec.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let frn = rec.FileReferenceNumber & 0x0000_FFFF_FFFF_FFFF;
                let parent_frn = rec.ParentFileReferenceNumber & 0x0000_FFFF_FFFF_FFFF;

                let matched = matcher.match_text(&name_buf);
                let keep_match = if let Some((conf, reason)) = matched {
                    if !(conf == Confidence::Medium && mode == ScanMode::Safe) {
                        candidate_frns.push((frn, conf, reason));
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if is_dir || keep_match {
                    nodes.insert(frn, (parent_frn, name_buf.clone(), is_dir));
                }
            }
            offset += rec_len;
        }
        mft_data.StartFileReferenceNumber = next_frn;
    }

    unsafe {
        CloseHandle(handle);
    }

    let mut out = Vec::new();
    let drive_prefix = format!("{drive_letter}:\\");
    for (frn, conf, reason) in candidate_frns {
        let Some((full_path, is_dir)) = reconstruct_mft_path(frn, &nodes, &drive_prefix) else {
            continue;
        };
        if !full_path.exists() || is_protected_fs_path(&full_path) {
            continue;
        }
        let lower = full_path.to_string_lossy().to_lowercase();
        if !is_allowed_mft_app_path(&lower, is_dir) {
            continue;
        }
        if mode != ScanMode::Advanced && is_noisy_non_app_path(&lower) {
            continue;
        }
        let selected = match mode {
            ScanMode::Safe => conf == Confidence::High,
            ScanMode::Moderate => conf <= Confidence::Medium,
            ScanMode::Advanced => conf == Confidence::High,
        };
        out.push(FileLeftover {
            size_bytes: 0,
            path: full_path,
            is_dir,
            confidence: conf,
            reason: format!("MFT: {reason}"),
            selected,
        });
    }

    Ok(out)
}

fn reconstruct_mft_path(
    frn: u64,
    nodes: &HashMap<u64, (u64, String, bool)>,
    drive_prefix: &str,
) -> Option<(PathBuf, bool)> {
    let (_, _, is_dir) = nodes.get(&frn)?;
    let mut parts = Vec::new();
    let mut cur = frn;
    let mut guard = 0usize;
    while let Some((parent, name, _)) = nodes.get(&cur) {
        parts.push(name.as_str());
        if *parent == cur || *parent == 5 || guard > 64 {
            break;
        }
        cur = *parent;
        guard += 1;
    }
    parts.reverse();
    let mut pb = PathBuf::from(drive_prefix);
    for p in parts {
        pb.push(p);
    }
    Some((pb, *is_dir))
}

fn scan_filesystem_walkdir(matcher: &TokenMatcher, mode: ScanMode) -> Vec<FileLeftover> {
    let mut roots: Vec<(PathBuf, usize)> = Vec::new();
    let push_env = |roots: &mut Vec<(PathBuf, usize)>, var: &str, suffix: &str, depth: usize| {
        if let Ok(v) = env::var(var) {
            let p = if suffix.is_empty() {
                PathBuf::from(v)
            } else {
                PathBuf::from(v).join(suffix)
            };
            if p.exists() {
                roots.push((p, depth));
            }
        }
    };

    push_env(&mut roots, "APPDATA", "", 3);
    push_env(&mut roots, "APPDATA", "Microsoft\\Windows\\Start Menu\\Programs", 3);
    push_env(&mut roots, "LOCALAPPDATA", "", 3);
    push_env(&mut roots, "USERPROFILE", "AppData\\LocalLow", 3);
    push_env(&mut roots, "LOCALAPPDATA", "VirtualStore", 4);
    push_env(&mut roots, "PROGRAMDATA", "", 3);
    push_env(&mut roots, "PROGRAMDATA", "Microsoft\\Windows\\Start Menu\\Programs", 3);
    push_env(&mut roots, "ProgramFiles", "", 2);
    push_env(&mut roots, "ProgramFiles", "Common Files", 2);
    push_env(&mut roots, "ProgramFiles(x86)", "", 2);
    push_env(&mut roots, "ProgramFiles(x86)", "Common Files", 2);
    push_env(&mut roots, "USERPROFILE", "Saved Games", 2);
    push_env(&mut roots, "TEMP", "", 2);
    let windir = env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
    roots.push((PathBuf::from(&windir).join("Prefetch"), 1));
    roots.push((PathBuf::from(&windir).join("System32\\Tasks"), 3));

    roots
        .into_par_iter()
        .flat_map(|(root, max_depth)| {
            let mut local = Vec::new();
            let mut it = WalkDir::new(&root).max_depth(max_depth).into_iter();
            while let Some(entry_res) = it.next() {
                let Ok(entry) = entry_res else {
                    continue;
                };
                if entry.depth() == 0 {
                    continue;
                }
                let path = entry.path();
                if is_protected_fs_path(path) {
                    if entry.file_type().is_dir() {
                        it.skip_current_dir();
                    }
                    continue;
                }
                let name = entry.file_name().to_string_lossy();
                if let Some((conf, reason)) = matcher.match_text(&name) {
                    if conf == Confidence::Medium && mode == ScanMode::Safe {
                        continue;
                    }
                    let is_dir = entry.file_type().is_dir();
                    let selected = match mode {
                        ScanMode::Safe => conf == Confidence::High,
                        ScanMode::Moderate => conf <= Confidence::Medium,
                        ScanMode::Advanced => conf == Confidence::High,
                    };
                    local.push(FileLeftover {
                        path: path.to_path_buf(),
                        is_dir,
                        size_bytes: 0,
                        confidence: conf,
                        reason,
                        selected,
                    });
                    if is_dir {
                        it.skip_current_dir();
                    }
                }
            }
            local
        })
        .collect()
}

fn collapse_nested_paths(mut items: Vec<FileLeftover>) -> Vec<FileLeftover> {
    items.sort_by_key(|i| i.path.to_string_lossy().len());
    let mut kept_dirs: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for item in items {
        let lower = item.path.to_string_lossy().to_lowercase();
        let covered = kept_dirs
            .iter()
            .any(|d| lower.starts_with(d) && lower.as_bytes().get(d.len()) == Some(&b'\\'));
        if covered {
            continue;
        }
        if item.is_dir {
            kept_dirs.push(lower);
        }
        out.push(item);
    }
    out
}

fn compute_path_size(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    let mut total = 0u64;
    let mut count = 0usize;
    for entry in WalkDir::new(path).max_depth(6).into_iter().flatten() {
        if entry.file_type().is_file() {
            total = total.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
            count += 1;
            if count > 4000 {
                break;
            }
        }
    }
    total
}

fn extract_dir_from_reg_value(val: &str) -> Option<String> {
    let cleaned = val.trim().trim_matches('"');
    let stripped = cleaned
        .strip_prefix("\\??\\")
        .or_else(|| cleaned.strip_prefix("\\SystemRoot\\"))
        .unwrap_or(cleaned);
    let raw_path = PathBuf::from(stripped);
    if raw_path.is_dir() && !is_protected_fs_path(&raw_path) {
        return Some(raw_path.to_string_lossy().to_string());
    }
    let candidate = crate::apps::extract_executable_path(stripped).or_else(|| {
        if stripped.len() >= 4
            && stripped.as_bytes().get(1) == Some(&b':')
            && stripped.as_bytes().get(2) == Some(&b'\\')
        {
            Some(PathBuf::from(stripped))
        } else {
            None
        }
    })?;
    let parent = if candidate.is_dir() {
        candidate.as_path()
    } else {
        candidate.parent()?
    };
    if !is_protected_fs_path(parent) && parent.exists() {
        Some(parent.to_string_lossy().to_string())
    } else {
        None
    }
}

fn scan_msi_database(
    packed_guid: &str,
    hits: &mut Vec<RegistryLeftover>,
    seen_keys: &mut HashSet<String>,
    hop2_set: &mut HashSet<String>,
) {
    let flags = KEY_READ | KEY_WOW64_64KEY;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let direct_keys = [
        format!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\{packed_guid}"),
        format!("SOFTWARE\\Classes\\Installer\\Products\\{packed_guid}"),
        format!("SOFTWARE\\Classes\\Installer\\Features\\{packed_guid}"),
    ];
    for key_path in direct_keys {
        if hklm.open_subkey_with_flags(&key_path, flags).is_ok() {
            let dedup = format!("HKLM|{}|", key_path.to_lowercase());
            if seen_keys.insert(dedup) {
                hits.push(RegistryLeftover {
                    hive: "HKLM".to_string(),
                    key_path,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "MSI product registration".to_string(),
                    selected: true,
                    wow64_32: false,
                });
            }
        }
    }

    for upgrade_root_path in [
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UpgradeCodes",
        "SOFTWARE\\Classes\\Installer\\UpgradeCodes",
    ] {
        if let Ok(upgrade_root) = hklm.open_subkey_with_flags(upgrade_root_path, flags) {
            for code_name in upgrade_root.enum_keys().flatten() {
                let sub_path = format!("{upgrade_root_path}\\{code_name}");
                if let Ok(sub) = hklm.open_subkey_with_flags(&sub_path, flags) {
                    if sub.get_raw_value(packed_guid).is_ok() {
                        let dedup = format!("HKLM|{}|{}", sub_path.to_lowercase(), packed_guid.to_lowercase());
                        if seen_keys.insert(dedup) {
                            hits.push(RegistryLeftover {
                                hive: "HKLM".to_string(),
                                key_path: sub_path,
                                value_name: Some(packed_guid.to_string()),
                                value_preview: String::new(),
                                confidence: Confidence::High,
                                reason: "MSI upgrade code".to_string(),
                                selected: true,
                                wow64_32: false,
                            });
                        }
                    }
                }
            }
        }
    }

    let comp_root_path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Components";
    let Ok(comp_root) = hklm.open_subkey_with_flags(comp_root_path, flags) else {
        return;
    };
    let comp_names: Vec<String> = comp_root.enum_keys().flatten().collect();
    let matched: Vec<(String, String)> = comp_names
        .into_par_iter()
        .filter_map(|comp_id| {
            let root = RegKey::predef(HKEY_LOCAL_MACHINE);
            let sub_path = format!("{comp_root_path}\\{comp_id}");
            let sub = root.open_subkey_with_flags(&sub_path, flags).ok()?;
            let val: String = sub.get_value(packed_guid).ok()?;
            Some((sub_path, val))
        })
        .collect();

    for (sub_path, val) in matched {
        let dedup = format!("HKLM|{}|{}", sub_path.to_lowercase(), packed_guid.to_lowercase());
        if seen_keys.insert(dedup) {
            hits.push(RegistryLeftover {
                hive: "HKLM".to_string(),
                key_path: sub_path,
                value_name: Some(packed_guid.to_string()),
                value_preview: truncate_str(&val, 120),
                confidence: Confidence::High,
                reason: "MSI installed component".to_string(),
                selected: true,
                wow64_32: false,
            });
        }
        let cleaned = val.trim();
        if !cleaned.is_empty() && !cleaned.starts_with('0') && cleaned.as_bytes().get(1) == Some(&b':') {
            let p = PathBuf::from(cleaned);
            if p.exists() && !is_protected_fs_path(&p) {
                hop2_set.insert(p.to_string_lossy().to_string());
                if let Some(parent) = p.parent() {
                    if !is_protected_fs_path(parent) && parent.exists() {
                        hop2_set.insert(parent.to_string_lossy().to_string());
                    }
                }
            }
        }
    }
}

fn scan_shortcuts(matcher: &TokenMatcher) -> Vec<FileLeftover> {
    let mut dirs = Vec::new();
    for (var, sub) in [
        ("APPDATA", "Microsoft\\Windows\\Start Menu\\Programs"),
        ("PROGRAMDATA", "Microsoft\\Windows\\Start Menu\\Programs"),
        ("USERPROFILE", "Desktop"),
        ("PUBLIC", "Desktop"),
        ("APPDATA", "Microsoft\\Internet Explorer\\Quick Launch"),
        ("APPDATA", "Microsoft\\Windows\\SendTo"),
    ] {
        if let Ok(base) = env::var(var) {
            let p = PathBuf::from(base).join(sub);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }

    let mut out = Vec::new();
    for dir in dirs {
        for entry in WalkDir::new(&dir).max_depth(4).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let ext_is_lnk = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
            if !ext_is_lnk {
                continue;
            }
            let fname = entry.file_name().to_string_lossy();
            let mut matched = matcher.match_text(&fname).map(|(c, r)| (c, format!("Shortcut name: {r}")));
            let mut target_dir: Option<PathBuf> = None;

            if let Ok(bytes) = fs::read(path) {
                for candidate in extract_lnk_paths(&bytes) {
                    if let Some((c, r)) = matcher.match_text(&candidate) {
                        if matched.is_none() {
                            matched = Some((c, format!("Shortcut target: {r}")));
                        }
                        let tp = PathBuf::from(&candidate);
                        let dir_cand = if tp.is_dir() {
                            Some(tp)
                        } else {
                            tp.parent().map(|p| p.to_path_buf())
                        };
                        if let Some(dc) = dir_cand {
                            if dc.exists() && !is_protected_fs_path(&dc) {
                                target_dir = Some(dc);
                            }
                        }
                    }
                }
            }

            if let Some((conf, reason)) = matched {
                out.push(FileLeftover {
                    size_bytes: compute_path_size(path),
                    path: path.to_path_buf(),
                    is_dir: false,
                    confidence: conf,
                    reason,
                    selected: conf == Confidence::High,
                });
                if let Some(td) = target_dir {
                    out.push(FileLeftover {
                        size_bytes: compute_path_size(&td),
                        path: td,
                        is_dir: true,
                        confidence: Confidence::High,
                        reason: "Connected shortcut target directory".to_string(),
                        selected: true,
                    });
                }
            }
        }
    }
    out
}

fn scan_prefetch_and_crashdumps(seeds: &AppSeeds) -> Vec<FileLeftover> {
    if seeds.exe_names.is_empty() {
        return Vec::new();
    }
    let exe_upper: Vec<String> = seeds
        .exe_names
        .iter()
        .filter(|e| e.len() >= 5)
        .map(|e| e.to_uppercase())
        .collect();
    if exe_upper.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();

    let windir = env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
    let prefetch_dir = PathBuf::from(&windir).join("Prefetch");
    if let Ok(entries) = fs::read_dir(&prefetch_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_uppercase();
            if !fname.ends_with(".PF") {
                continue;
            }
            if exe_upper.iter().any(|exe| fname.starts_with(&format!("{exe}-"))) {
                out.push(FileLeftover {
                    path: p,
                    is_dir: false,
                    size_bytes: 0,
                    confidence: Confidence::High,
                    reason: "Windows Prefetch trace".to_string(),
                    selected: true,
                });
            }
        }
    }

    if let Ok(local) = env::var("LOCALAPPDATA") {
        let dumps_dir = PathBuf::from(local).join("CrashDumps");
        if let Ok(entries) = fs::read_dir(&dumps_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_uppercase();
                if !fname.ends_with(".DMP") {
                    continue;
                }
                if exe_upper.iter().any(|exe| fname.starts_with(exe)) {
                    out.push(FileLeftover {
                        path: p,
                        is_dir: false,
                        size_bytes: 0,
                        confidence: Confidence::High,
                        reason: "Application crash dump".to_string(),
                        selected: true,
                    });
                }
            }
        }
    }

    out
}

fn extract_lnk_paths(bytes: &[u8]) -> Vec<String> {
    let mut paths = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= 6 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    if is_drive_path_str(s) {
                        paths.push(s.to_string());
                    }
                }
            }
            cur.clear();
        }
    }

    let mut u16_cur = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let u = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if (0x20..=0x7E).contains(&u) {
            u16_cur.push(u);
        } else {
            if u16_cur.len() >= 6 {
                if let Ok(s) = String::from_utf16(&u16_cur) {
                    if is_drive_path_str(&s) {
                        paths.push(s);
                    }
                }
            }
            u16_cur.clear();
        }
        i += 2;
    }
    paths
}

fn is_drive_path_str(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 6 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

fn scan_scheduled_tasks(matcher: &TokenMatcher) -> Vec<FileLeftover> {
    let windir = env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
    let tasks_dir = PathBuf::from(windir).join("System32\\Tasks");
    if !tasks_dir.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in WalkDir::new(&tasks_dir).max_depth(3).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.to_string_lossy().to_lowercase().contains("\\microsoft\\windows\\") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > 256 * 1024 {
            continue;
        }
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        let text = decode_task_xml(&bytes);
        if let Some((conf, reason)) = matcher.match_text(&text) {
            if conf == Confidence::High {
                out.push(FileLeftover {
                    path: path.to_path_buf(),
                    is_dir: false,
                    size_bytes: meta.len(),
                    confidence: conf,
                    reason: format!("Scheduled task XML: {reason}"),
                    selected: true,
                });
            }
        }
    }
    out
}

fn decode_task_xml(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

fn truncate_str(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_len).collect();
        out.push_str("...");
        out
    }
}

fn enumerate_fixed_drives(install_location: Option<&Path>) -> Vec<char> {
    let mut drives = Vec::new();
    let sys_drive = env::var("SystemDrive")
        .ok()
        .and_then(|s| s.chars().next())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C');
    drives.push(sys_drive);

    if let Some(inst) = install_location {
        if let Some(c) = inst.to_string_lossy().chars().next() {
            let u = c.to_ascii_uppercase();
            if u.is_ascii_alphabetic() && !drives.contains(&u) {
                drives.push(u);
            }
        }
    }
    drives
}

fn is_protected_fs_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    let trimmed = lower.trim_end_matches('\\');
    if trimmed.len() <= 3 {
        return true;
    }
    let sys_drive = sys_drive_lower();
    if let Some(rest) = trimmed.strip_prefix(sys_drive) {
        if matches!(
            rest,
            "\\windows"
                | "\\windows\\system32"
                | "\\windows\\syswow64"
                | "\\windows\\winsxs"
                | "\\program files"
                | "\\program files (x86)"
                | "\\program files\\common files"
                | "\\programdata"
                | "\\programdata\\microsoft"
                | "\\users"
        ) {
            return true;
        }
        if rest.starts_with("\\windows\\winsxs")
            || rest.starts_with("\\windows\\servicing")
            || rest.starts_with("\\windows\\assembly")
        {
            return true;
        }
    }
    if trimmed.contains("\\$recycle.bin")
        || trimmed.contains("\\system volume information")
        || trimmed.contains("\\unsnail\\backups")
        || trimmed.contains("\\revo-rs\\backups")
    {
        return true;
    }
    false
}

fn collect_hop2_from_key(key: &RegKey, flags: u32, depth: usize, hop2: &mut Vec<String>) {
    for val_res in key.enum_values() {
        let Ok((_, reg_val)) = val_res else {
            continue;
        };
        let val_str = reg_val.to_string();
        if let Some(dir) = extract_dir_from_reg_value(&val_str) {
            hop2.push(dir);
        }
    }
    if depth >= 3 {
        return;
    }
    for sub_name in key.enum_keys().flatten().take(32) {
        if let Ok(sub) = key.open_subkey_with_flags(&sub_name, flags) {
            collect_hop2_from_key(&sub, flags, depth + 1, hop2);
        }
    }
}

fn sys_drive_lower() -> &'static str {
    static SYS_DRIVE: OnceLock<String> = OnceLock::new();
    SYS_DRIVE.get_or_init(|| {
        env::var("SystemDrive")
            .unwrap_or_else(|_| "C:".to_string())
            .to_lowercase()
    })
}

fn is_allowed_mft_app_path(lower: &str, is_dir: bool) -> bool {
    let sys_drive = sys_drive_lower();
    if !lower.starts_with(sys_drive) || lower.as_bytes().get(sys_drive.len()) != Some(&b'\\') {
        return !lower.contains("\\.git\\") && !lower.contains("\\node_modules\\");
    }
    let rest = &lower[sys_drive.len()..];
    if rest.starts_with("\\program files\\")
        || rest.starts_with("\\program files (x86)\\")
        || rest.starts_with("\\programdata\\")
        || rest.starts_with("\\windows\\prefetch\\")
        || rest.starts_with("\\windows\\system32\\tasks\\")
        || rest.starts_with("\\windows\\temp\\")
    {
        return true;
    }
    if lower.contains("\\appdata\\local\\")
        || lower.contains("\\appdata\\roaming\\")
        || lower.contains("\\appdata\\locallow\\")
        || lower.contains("\\start menu\\programs\\")
        || lower.contains("\\saved games\\")
    {
        return true;
    }
    if !is_dir && lower.ends_with(".lnk") && lower.contains("\\desktop\\") {
        return true;
    }
    false
}

fn is_noisy_non_app_path(lower: &str) -> bool {
    lower.contains("\\.git\\")
        || lower.contains("\\node_modules\\")
        || lower.contains("\\.cargo\\registry\\")
        || lower.contains("\\windows\\installer\\$patchcache$")
        || lower.contains("\\indexeddb\\")
        || lower.contains("\\nvbackend\\")
}

fn is_protected_registry_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.starts_with("software\\microsoft\\windows\\currentversion\\component based servicing")
        || lower.starts_with("software\\microsoft\\windows\\currentversion\\sidebyside")
        || lower.starts_with("software\\microsoft\\windowsselfhost")
        || lower.starts_with("software\\microsoft\\windows defender")
        || lower.starts_with("software\\microsoft\\windowsruntime")
        || lower.starts_with("software\\microsoft\\systemcertificates")
        || lower.starts_with("software\\policies\\microsoft")
}
