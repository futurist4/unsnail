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
    RegType, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY,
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
    exact_ac: Option<AhoCorasick>,
    high_ac: Option<AhoCorasick>,
    med_ac: Option<AhoCorasick>,
    exe_ac: Option<AhoCorasick>,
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
            exact_ac: build(&seeds.exact_paths),
            high_ac: build(&seeds.high_tokens),
            med_ac: build(&seeds.medium_tokens),
            exe_ac: build(&seeds.exe_names),
            high_tokens: seeds.high_tokens.clone(),
            med_tokens: seeds.medium_tokens.clone(),
        }
    }

    fn has_exact_paths(&self) -> bool {
        self.exact_ac.is_some()
    }

    fn matches_exact_path(&self, text: &str) -> bool {
        let Some(ac) = &self.exact_ac else {
            return false;
        };
        if !text.contains('\\') && !text.contains('/') {
            return false;
        }
        for m in ac.find_iter(text) {
            if has_path_prefix_boundary(text, m.start(), m.end()) {
                return true;
            }
        }
        false
    }

    fn match_text(&self, text: &str) -> Option<(Confidence, String)> {
        if self.matches_exact_path(text) {
            return Some((Confidence::High, "Exact install path reference".to_string()));
        }
        if let Some(ac) = &self.high_ac {
            for m in ac.find_iter(text) {
                if has_token_boundary(text, m.start(), m.end()) {
                    let tok = &self.high_tokens[m.pattern().as_usize()];
                    return Some((Confidence::High, format!("Token match: {tok}")));
                }
            }
        }
        if let Some(ac) = &self.exe_ac {
            for m in ac.find_iter(text) {
                if has_token_boundary(text, m.start(), m.end()) {
                    return Some((Confidence::High, "Executable name match".to_string()));
                }
            }
        }
        if let Some(ac) = &self.med_ac {
            for m in ac.find_iter(text) {
                if has_token_boundary(text, m.start(), m.end()) {
                    let tok = &self.med_tokens[m.pattern().as_usize()];
                    return Some((Confidence::Medium, format!("Vendor/keyword match: {tok}")));
                }
            }
        }
        None
    }

    fn match_server_binary(&self, raw_cmd: &str) -> Option<String> {
        let trimmed = raw_cmd.trim();
        if trimmed.is_empty() {
            return None;
        }
        if self.matches_exact_path(trimmed) {
            return Some("COM server in install directory".to_string());
        }
        if is_core_windows_com_host(trimmed) {
            return None;
        }
        if let Some(ac) = &self.exe_ac {
            for m in ac.find_iter(trimmed) {
                if has_token_boundary(trimmed, m.start(), m.end()) {
                    return Some("COM server executable match".to_string());
                }
            }
        }
        if let Some(ac) = &self.high_ac {
            for m in ac.find_iter(trimmed) {
                if has_token_boundary(trimmed, m.start(), m.end()) {
                    let tok = &self.high_tokens[m.pattern().as_usize()];
                    return Some(format!("COM server token match: {tok}"));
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

fn has_path_prefix_boundary(s: &str, start: usize, end: usize) -> bool {
    let bytes = s.as_bytes();
    let left_ok = start == 0
        || matches!(
            bytes[start - 1],
            b'"' | b'\'' | b' ' | b'=' | b';' | b',' | b'|' | b'@' | b'\\'
        );
    let right_ok = end >= bytes.len()
        || matches!(
            bytes[end],
            b'\\' | b'/' | b'"' | b'\'' | b',' | b';' | b'|' | b' ' | b'\0'
        );
    left_ok && right_ok
}

fn is_core_windows_com_host(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    (lower.contains("\\windows\\system32\\") || lower.contains("\\windows\\syswow64\\"))
        && (lower.contains("mscoree.dll")
            || lower.contains("shell32.dll")
            || lower.contains("ole32.dll")
            || lower.contains("oleaut32.dll")
            || lower.contains("rundll32.exe")
            || lower.contains("dllhost.exe")
            || lower.contains("svchost.exe")
            || lower.contains("explorer.exe")
            || lower.contains("scrobj.dll"))
}

pub fn run_deep_scan(seeds: &AppSeeds, mode: ScanMode) -> ScanReport {
    let matcher = TokenMatcher::from_seeds(seeds);

    let ((mut registry, hop2_paths), mut files) = rayon::join(
        || scan_registry(seeds, &matcher, mode),
        || scan_filesystem_core(seeds, &matcher, mode),
    );

    finalize_filesystem_hits(&mut files, &hop2_paths);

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

    ScanReport { files, registry }
}

fn scan_registry(
    seeds: &AppSeeds,
    matcher: &TokenMatcher,
    mode: ScanMode,
) -> (Vec<RegistryLeftover>, Vec<String>) {
    let targets: Vec<(&'static str, &'static str, u32, usize, bool)> = vec![
        ("HKCU", "SOFTWARE", KEY_READ | KEY_WOW64_64KEY, 3, false),
        ("HKCU", "SOFTWARE", KEY_READ | KEY_WOW64_32KEY, 3, true),
        ("HKLM", "SOFTWARE", KEY_READ | KEY_WOW64_64KEY, 3, false),
        ("HKLM", "SOFTWARE", KEY_READ | KEY_WOW64_32KEY, 3, true),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Eventlog\\Application", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Eventlog\\System", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile\\AuthorizedApplications\\List", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile\\AuthorizedApplications\\List", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Management\\ARPCache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Management\\ARPCache", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Management\\ARPCache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Shared Tools\\MSConfig\\startupreg", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Installer\\Products", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Installer\\Features", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Installer\\UpgradeCodes", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\SystemAppData", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Storage", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\MrtCache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\ActivatableClasses\\Package", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\Extensions\\ContractId", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Families", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ApplicationAssociationToasts", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppSync\\DEH", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKLM", "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\Cpls", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\HTML Help", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\HTML Help", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Tracing", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Tracing", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKCU", "SOFTWARE\\Microsoft\\Tracing", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\UserData\\UninstallTimes", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\RegisteredApplications", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\RegisteredApplications", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKCU", "SOFTWARE\\RegisteredApplications", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Clients", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKLM", "SOFTWARE\\Clients", KEY_READ | KEY_WOW64_32KEY, 2, true),
        ("HKCU", "SOFTWARE\\Clients", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\ShellNoRoam\\MUICache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Persisted", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Internet Explorer\\ProtocolExecute", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MenuOrder\\Start Menu2\\Programs", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\ARP", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\SHC", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\ARP", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\SHC", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\DirectInput", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\RADAR\\HeapLeakDetection\\DiagnosedApplications", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\InstallService\\State\\CategoryCache", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Print\\Printers", KEY_READ | KEY_WOW64_32KEY, 1, true),
        ("HKLM", "SOFTWARE\\Microsoft\\Internet Explorer\\Extensions", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Internet Explorer\\Extensions", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Internet Explorer\\Explorer Bars", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Internet Explorer\\Explorer Bars", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Internet Explorer\\Toolbar", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Internet Explorer\\Toolbar", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Classes\\Record", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKLM", "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages", KEY_READ | KEY_WOW64_64KEY, 1, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SettingSync", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Ext", KEY_READ | KEY_WOW64_64KEY, 2, false),
        ("HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Ext", KEY_READ | KEY_WOW64_64KEY, 2, false),
    ];

    let ((walk_results, hku_results), (com_results, (msi_results, task_results))) = rayon::join(
        || {
            rayon::join(
                || {
                    targets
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
                        .collect::<Vec<_>>()
                },
                || scan_hkey_users_software(matcher, mode),
            )
        },
        || {
            rayon::join(
                || scan_com_and_classes(seeds, matcher, mode),
                || {
                    rayon::join(
                        || scan_msi_database(seeds, matcher),
                        || scan_task_cache_linked(matcher, mode),
                    )
                },
            )
        },
    );

    let mut all_hits = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut hop2_set = HashSet::new();

    if let Some((hive_str, sub)) = seeds.registry_key_path.split_once('\\') {
        let (hkey, wow32) = match hive_str {
            "HKCU" => (HKEY_CURRENT_USER, false),
            "HKU" => (HKEY_USERS, false),
            _ => (HKEY_LOCAL_MACHINE, sub.to_ascii_lowercase().contains("wow6432node")),
        };
        let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        let open_sub = if wow32 {
            sub.replace("WOW6432Node\\", "")
        } else {
            sub.to_string()
        };
        if RegKey::predef(hkey).open_subkey_with_flags(&open_sub, flags).is_ok() {
            push_unique_reg(
                &mut all_hits,
                &mut seen_keys,
                RegistryLeftover {
                    hive: hive_str.to_string(),
                    key_path: open_sub,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "Uninstall registration key".to_string(),
                    selected: true,
                    wow64_32: wow32,
                },
            );
        }
    }

    for (hits, hops) in walk_results
        .into_iter()
        .chain(std::iter::once(hku_results))
        .chain(std::iter::once(com_results))
        .chain(std::iter::once(msi_results))
        .chain(std::iter::once(task_results))
    {
        for h in hits {
            push_unique_reg(&mut all_hits, &mut seen_keys, h);
        }
        for hp in hops {
            hop2_set.insert(hp);
        }
    }

    promote_single_child_vendor_keys(seeds, &mut all_hits, &mut seen_keys);

    (all_hits, hop2_set.into_iter().collect())
}

fn push_unique_reg(
    out: &mut Vec<RegistryLeftover>,
    seen: &mut HashSet<String>,
    item: RegistryLeftover,
) {
    let dedup = format!(
        "{}|{}|{}|{}",
        item.hive,
        if item.wow64_32 { "32" } else { "64" },
        item.key_path.to_ascii_lowercase(),
        item.value_name.as_deref().unwrap_or("").to_ascii_lowercase()
    );
    if seen.insert(dedup) {
        out.push(item);
    }
}

fn scan_hkey_users_software(
    matcher: &TokenMatcher,
    mode: ScanMode,
) -> (Vec<RegistryLeftover>, Vec<String>) {
    let mut hits = Vec::new();
    let mut hop2 = Vec::new();
    let hku = RegKey::predef(HKEY_USERS);
    let sids: Vec<String> = hku
        .enum_keys()
        .flatten()
        .filter(|sid| {
            let low = sid.to_ascii_lowercase();
            low != ".default" && !low.ends_with("_classes") && sid.starts_with("S-1-5-21-")
        })
        .collect();
    for sid in sids {
        for sub in [
            format!("{sid}\\SOFTWARE"),
            format!("{sid}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ] {
            if let Ok(k) = hku.open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY) {
                let depth = if sub.ends_with("\\SOFTWARE") { 2 } else { 1 };
                walk_reg_key(
                    &k,
                    "HKU",
                    &sub,
                    KEY_READ | KEY_WOW64_64KEY,
                    false,
                    0,
                    depth,
                    matcher,
                    mode,
                    &mut hits,
                    &mut hop2,
                );
            }
        }
    }
    (hits, hop2)
}

fn scan_com_and_classes(
    seeds: &AppSeeds,
    matcher: &TokenMatcher,
    mode: ScanMode,
) -> (Vec<RegistryLeftover>, Vec<String>) {
    if mode == ScanMode::Safe && !matcher.has_exact_paths() && seeds.exe_names.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut hits = Vec::new();
    let mut hop2 = Vec::new();
    let mut matched_clsids: HashSet<String> = HashSet::new();
    let mut matched_progids: HashSet<String> = HashSet::new();
    let mut matched_typelibs: HashSet<String> = HashSet::new();
    let mut matched_appids: HashSet<String> = HashSet::new();

    let clsid_views = [
        ("HKCU", true, KEY_READ | KEY_WOW64_64KEY, false),
        ("HKCU", true, KEY_READ | KEY_WOW64_32KEY, true),
        ("HKLM", false, KEY_READ | KEY_WOW64_64KEY, false),
        ("HKLM", false, KEY_READ | KEY_WOW64_32KEY, true),
    ];

    let clsid_results: Vec<(
        RegistryLeftover,
        String,
        Vec<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = clsid_views
        .par_iter()
        .flat_map(|&(hive_name, is_hkcu, flags, wow32)| {
            let root = RegKey::predef(if is_hkcu {
                HKEY_CURRENT_USER
            } else {
                HKEY_LOCAL_MACHINE
            });
            let Ok(clsid_root) = root.open_subkey_with_flags("SOFTWARE\\Classes\\CLSID", flags)
            else {
                return Vec::new();
            };
            let names: Vec<String> = clsid_root.enum_keys().flatten().collect();
            names
                .par_chunks(256)
                .flat_map_iter(|chunk| {
                    let r = RegKey::predef(if is_hkcu {
                        HKEY_CURRENT_USER
                    } else {
                        HKEY_LOCAL_MACHINE
                    });
                    let base_opt = r.open_subkey_with_flags("SOFTWARE\\Classes\\CLSID", flags).ok();
                    chunk.iter().filter_map(move |clsid| {
                        let base = base_opt.as_ref()?;
                        let sub = base.open_subkey_with_flags(clsid, flags).ok()?;
                        let mut match_reason = None;
                        let mut server_preview = String::new();
                        let mut found_dir = None;

                        for srv_sub in [
                            "InprocServer32",
                            "LocalServer32",
                            "InprocHandler32",
                            "DefaultIcon",
                            "Shell\\Open\\Command",
                        ] {
                            if let Ok(sk) = sub.open_subkey_with_flags(srv_sub, flags) {
                                if let Ok(def_val) = sk.get_value::<String, _>("") {
                                    if let Some(reason) = matcher.match_server_binary(&def_val) {
                                        match_reason = Some(reason);
                                        server_preview = truncate_str(&def_val, 120);
                                        found_dir = extract_dir_from_reg_value(&def_val);
                                        break;
                                    }
                                }
                                if srv_sub == "InprocServer32" {
                                    for net_val in ["CodeBase", "Class", "Assembly"] {
                                        if let Ok(v) = sk.get_value::<String, _>(net_val) {
                                            let norm_v =
                                                v.replace("file:///", "").replace('/', "\\");
                                            if let Some(reason) =
                                                matcher.match_server_binary(&norm_v)
                                            {
                                                match_reason = Some(reason);
                                                server_preview = truncate_str(&norm_v, 120);
                                                found_dir = extract_dir_from_reg_value(&norm_v);
                                                break;
                                            }
                                        }
                                    }
                                    if match_reason.is_some() {
                                        break;
                                    }
                                }
                            }
                        }

                        if match_reason.is_none() {
                            if let Some((Confidence::High, r)) = matcher.match_text(clsid) {
                                match_reason = Some(r);
                            }
                        }

                        let reason = match_reason?;
                        let mut progids = Vec::new();
                        for pid_sub in ["ProgID", "VersionIndependentProgID"] {
                            if let Ok(pk) = sub.open_subkey_with_flags(pid_sub, flags) {
                                if let Ok(pid) = pk.get_value::<String, _>("") {
                                    let t = pid.trim();
                                    if !t.is_empty() {
                                        progids.push(t.to_string());
                                    }
                                }
                            }
                        }
                        let typelib = sub
                            .open_subkey_with_flags("TypeLib", flags)
                            .ok()
                            .and_then(|tk| tk.get_value::<String, _>("").ok())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        let appid = sub
                            .get_value::<String, _>("AppID")
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());

                        let item = RegistryLeftover {
                            hive: hive_name.to_string(),
                            key_path: format!("SOFTWARE\\Classes\\CLSID\\{clsid}"),
                            value_name: None,
                            value_preview: server_preview,
                            confidence: Confidence::High,
                            reason,
                            selected: true,
                            wow64_32: wow32,
                        };
                        Some((
                            item,
                            clsid.to_ascii_lowercase(),
                            progids,
                            typelib,
                            appid,
                            found_dir,
                        ))
                    })
                })
                .collect::<Vec<_>>()
        })
        .collect();

    for (item, clsid_low, progids, typelib, appid, dir_opt) in clsid_results {
        hits.push(item);
        matched_clsids.insert(clsid_low);
        for p in progids {
            matched_progids.insert(p.to_ascii_lowercase());
        }
        if let Some(tl) = typelib {
            matched_typelibs.insert(tl.to_ascii_lowercase());
        }
        if let Some(aid) = appid {
            matched_appids.insert(aid.to_ascii_lowercase());
        }
        if let Some(d) = dir_opt {
            hop2.push(d);
        }
    }

    for (hive_name, is_hkcu) in [("HKCU", true), ("HKLM", false)] {
        let flags = KEY_READ | KEY_WOW64_64KEY;
        let root = RegKey::predef(if is_hkcu { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE });
        let Ok(classes_root) = root.open_subkey_with_flags("SOFTWARE\\Classes", flags) else {
            continue;
        };
        let all_names: Vec<String> = classes_root.enum_keys().flatten().collect();
        let mut ext_names = Vec::new();
        let mut progid_names = Vec::new();
        for n in all_names {
            if n.starts_with('.') {
                ext_names.push(n);
            } else if !is_structural_classes_key(&n) {
                progid_names.push(n);
            }
        }

        let matched_clsids_ref = &matched_clsids;
        let matched_progids_snap = matched_progids.clone();
        let prog_hits: Vec<(RegistryLeftover, String, Option<String>, Option<String>)> = progid_names
            .par_chunks(256)
            .flat_map_iter(|chunk| {
                let r = RegKey::predef(if is_hkcu { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE });
                let base_opt = r.open_subkey_with_flags("SOFTWARE\\Classes", flags).ok();
                let pid_snap = &matched_progids_snap;
                chunk.iter().filter_map(move |pname| {
                    let base = base_opt.as_ref()?;
                    let sub = base.open_subkey_with_flags(pname, flags).ok()?;
                    let plow = pname.to_ascii_lowercase();
                    let mut reason_opt = None;
                    let mut conf = Confidence::High;
                    let mut found_dir = None;
                    let mut linked_clsid = None;

                    if pid_snap.contains(&plow) {
                        reason_opt = Some("Linked COM ProgID".to_string());
                    }

                    if let Ok(ck) = sub.open_subkey_with_flags("CLSID", flags) {
                        if let Ok(cg) = ck.get_value::<String, _>("") {
                            let cglow = cg.trim().to_ascii_lowercase();
                            if matched_clsids_ref.contains(&cglow) {
                                reason_opt = Some("ProgID linked to application CLSID".to_string());
                            } else if !cglow.is_empty() {
                                linked_clsid = Some(cg.trim().to_string());
                            }
                        }
                    }

                    for cmd_sub in [
                        "shell\\open\\command",
                        "shell\\edit\\command",
                        "shell\\play\\command",
                        "DefaultIcon",
                    ] {
                        if let Ok(sk) = sub.open_subkey_with_flags(cmd_sub, flags) {
                            if let Ok(cmd) = sk.get_value::<String, _>("") {
                                if let Some(r) = matcher.match_server_binary(&cmd) {
                                    reason_opt = Some(r);
                                    found_dir = extract_dir_from_reg_value(&cmd);
                                    break;
                                }
                            }
                        }
                    }

                    if reason_opt.is_none() {
                        if let Ok(app_sub) = sub.open_subkey_with_flags("Application", flags) {
                            for field in ["AppUserModelID", "ApplicationName", "ApplicationCompany"] {
                                if let Ok(v) = app_sub.get_value::<String, _>(field) {
                                    if let Some((Confidence::High, r)) = matcher.match_text(&v) {
                                        reason_opt = Some(format!("ProgID Application: {r}"));
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if reason_opt.is_none() && mode != ScanMode::Safe {
                        if let Some((c, r)) = matcher.match_text(pname) {
                            if c == Confidence::High {
                                conf = c;
                                reason_opt = Some(r);
                            }
                        }
                    }

                    let reason = reason_opt?;
                    let item = RegistryLeftover {
                        hive: hive_name.to_string(),
                        key_path: format!("SOFTWARE\\Classes\\{pname}"),
                        value_name: None,
                        value_preview: String::new(),
                        confidence: conf,
                        reason,
                        selected: conf == Confidence::High || mode != ScanMode::Safe,
                        wow64_32: false,
                    };
                    Some((item, plow, linked_clsid, found_dir))
                })
            })
            .collect();

        for (item, plow, linked_clsid, dir_opt) in prog_hits {
            hits.push(item);
            matched_progids.insert(plow);
            if let Some(d) = dir_opt {
                hop2.push(d);
            }
            if let Some(cg) = linked_clsid {
                let clsid_path = format!("SOFTWARE\\Classes\\CLSID\\{cg}");
                if root.open_subkey_with_flags(&clsid_path, flags).is_ok() {
                    matched_clsids.insert(cg.to_ascii_lowercase());
                    hits.push(RegistryLeftover {
                        hive: hive_name.to_string(),
                        key_path: clsid_path,
                        value_name: None,
                        value_preview: String::new(),
                        confidence: Confidence::High,
                        reason: "CLSID linked from matched ProgID".to_string(),
                        selected: true,
                        wow64_32: false,
                    });
                }
            }
        }

        let pid_ref = &matched_progids;
        let ext_hits: Vec<RegistryLeftover> = ext_names
            .par_chunks(256)
            .flat_map_iter(|chunk| {
                let r = RegKey::predef(if is_hkcu { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE });
                let base_opt = r.open_subkey_with_flags("SOFTWARE\\Classes", flags).ok();
                chunk.iter().flat_map(move |ext| {
                    let mut local = Vec::new();
                    let Some(base) = base_opt.as_ref() else {
                        return local;
                    };
                    let Ok(sub) = base.open_subkey_with_flags(ext, flags) else {
                        return local;
                    };
                    if let Ok(def_prog) = sub.get_value::<String, _>("") {
                        let dlow = def_prog.trim().to_ascii_lowercase();
                        if !dlow.is_empty() && pid_ref.contains(&dlow) {
                            let has_subkeys = sub.enum_keys().next().is_some();
                            let val_count = sub.enum_values().take(3).count();
                            if !has_subkeys && val_count <= 1 {
                                local.push(RegistryLeftover {
                                    hive: hive_name.to_string(),
                                    key_path: format!("SOFTWARE\\Classes\\{ext}"),
                                    value_name: None,
                                    value_preview: def_prog,
                                    confidence: Confidence::High,
                                    reason: "File extension owned by application ProgID".to_string(),
                                    selected: true,
                                    wow64_32: false,
                                });
                                return local;
                            } else {
                                local.push(RegistryLeftover {
                                    hive: hive_name.to_string(),
                                    key_path: format!("SOFTWARE\\Classes\\{ext}"),
                                    value_name: Some(String::new()),
                                    value_preview: def_prog,
                                    confidence: Confidence::High,
                                    reason: "File extension default ProgID reference".to_string(),
                                    selected: true,
                                    wow64_32: false,
                                });
                            }
                        }
                    }
                    if let Ok(owp) = sub.open_subkey_with_flags("OpenWithProgids", flags) {
                        for (vn, _) in owp.enum_values().flatten() {
                            let vlow = vn.trim().to_ascii_lowercase();
                            if !vlow.is_empty()
                                && (pid_ref.contains(&vlow)
                                    || matches!(matcher.match_text(&vn), Some((Confidence::High, _))))
                            {
                                local.push(RegistryLeftover {
                                    hive: hive_name.to_string(),
                                    key_path: format!("SOFTWARE\\Classes\\{ext}\\OpenWithProgids"),
                                    value_name: Some(vn),
                                    value_preview: String::new(),
                                    confidence: Confidence::High,
                                    reason: "OpenWithProgids handler reference".to_string(),
                                    selected: true,
                                    wow64_32: false,
                                });
                            }
                        }
                    }
                    if let Ok(owl) = sub.open_subkey_with_flags("OpenWithList", flags) {
                        for sub_exe in owl.enum_keys().flatten() {
                            if matches!(matcher.match_text(&sub_exe), Some((Confidence::High, _))) {
                                local.push(RegistryLeftover {
                                    hive: hive_name.to_string(),
                                    key_path: format!(
                                        "SOFTWARE\\Classes\\{ext}\\OpenWithList\\{sub_exe}"
                                    ),
                                    value_name: None,
                                    value_preview: String::new(),
                                    confidence: Confidence::High,
                                    reason: "OpenWithList executable association".to_string(),
                                    selected: true,
                                    wow64_32: false,
                                });
                            }
                        }
                    }
                    local
                })
            })
            .collect();
        hits.extend(ext_hits);

        if let Ok(apps_key) = root.open_subkey_with_flags("SOFTWARE\\Classes\\Applications", flags) {
            for app_sub in apps_key.enum_keys().flatten() {
                let mut matched_reason = None;
                if let Some((Confidence::High, r)) = matcher.match_text(&app_sub) {
                    matched_reason = Some(r);
                } else if let Ok(ak) = apps_key.open_subkey_with_flags(&app_sub, flags) {
                    for cmd_sub in ["shell\\open\\command", "DefaultIcon"] {
                        if let Ok(ck) = ak.open_subkey_with_flags(cmd_sub, flags) {
                            if let Ok(v) = ck.get_value::<String, _>("") {
                                if let Some(r) = matcher.match_server_binary(&v) {
                                    matched_reason = Some(r);
                                    break;
                                }
                            }
                        }
                    }
                }
                if let Some(reason) = matched_reason {
                    hits.push(RegistryLeftover {
                        hive: hive_name.to_string(),
                        key_path: format!("SOFTWARE\\Classes\\Applications\\{app_sub}"),
                        value_name: None,
                        value_preview: String::new(),
                        confidence: Confidence::High,
                        reason,
                        selected: true,
                        wow64_32: false,
                    });
                }
            }
        }
    }

    for (hive_name, is_hkcu, flags, wow32) in clsid_views {
        let root = RegKey::predef(if is_hkcu { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE });
        for tlb in &matched_typelibs {
            let tpath = format!("SOFTWARE\\Classes\\TypeLib\\{tlb}");
            if root.open_subkey_with_flags(&tpath, flags).is_ok() {
                hits.push(RegistryLeftover {
                    hive: hive_name.to_string(),
                    key_path: tpath,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "Linked COM TypeLib".to_string(),
                    selected: true,
                    wow64_32: wow32,
                });
            }
        }
        for aid in &matched_appids {
            let apath = format!("SOFTWARE\\Classes\\AppID\\{aid}");
            if root.open_subkey_with_flags(&apath, flags).is_ok() {
                hits.push(RegistryLeftover {
                    hive: hive_name.to_string(),
                    key_path: apath,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "Linked COM AppID".to_string(),
                    selected: true,
                    wow64_32: wow32,
                });
            }
        }
        for exe in &seeds.exe_names {
            let apath = format!("SOFTWARE\\Classes\\AppID\\{exe}");
            if root.open_subkey_with_flags(&apath, flags).is_ok() {
                hits.push(RegistryLeftover {
                    hive: hive_name.to_string(),
                    key_path: apath,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "Executable COM AppID".to_string(),
                    selected: true,
                    wow64_32: wow32,
                });
            }
        }

        if mode != ScanMode::Safe && (!matched_clsids.is_empty() || !matched_typelibs.is_empty()) {
            if let Ok(iface_root) = root.open_subkey_with_flags("SOFTWARE\\Classes\\Interface", flags)
            {
                let inames: Vec<String> = iface_root.enum_keys().flatten().collect();
                let cls_ref = &matched_clsids;
                let tlb_ref = &matched_typelibs;
                let ihits: Vec<RegistryLeftover> = inames
                    .par_chunks(512)
                    .flat_map_iter(|chunk| {
                        let r = RegKey::predef(if is_hkcu { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE });
                        let base_opt = r.open_subkey_with_flags("SOFTWARE\\Classes\\Interface", flags).ok();
                        chunk.iter().filter_map(move |iname| {
                            let base = base_opt.as_ref()?;
                            let sub = base.open_subkey_with_flags(iname, flags).ok()?;
                            let mut linked = false;
                            if let Ok(tk) = sub.open_subkey_with_flags("TypeLib", flags) {
                                if let Ok(tv) = tk.get_value::<String, _>("") {
                                    if tlb_ref.contains(&tv.trim().to_ascii_lowercase()) {
                                        linked = true;
                                    }
                                }
                            }
                            if !linked {
                                for psub in ["ProxyStubClsid32", "ProxyStubClsid"] {
                                    if let Ok(pk) = sub.open_subkey_with_flags(psub, flags) {
                                        if let Ok(pv) = pk.get_value::<String, _>("") {
                                            if cls_ref.contains(&pv.trim().to_ascii_lowercase()) {
                                                linked = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            if linked {
                                Some(RegistryLeftover {
                                    hive: hive_name.to_string(),
                                    key_path: format!("SOFTWARE\\Classes\\Interface\\{iname}"),
                                    value_name: None,
                                    value_preview: String::new(),
                                    confidence: Confidence::High,
                                    reason: "COM Interface linked to application TypeLib/CLSID"
                                        .to_string(),
                                    selected: true,
                                    wow64_32: wow32,
                                })
                            } else {
                                None
                            }
                        })
                    })
                    .collect();
                hits.extend(ihits);
            }
        }
    }

    scan_shell_extensions_and_file_exts(
        matcher,
        &matched_clsids,
        &matched_progids,
        &mut hits,
    );

    (hits, hop2)
}

fn scan_shell_extensions_and_file_exts(
    matcher: &TokenMatcher,
    matched_clsids: &HashSet<String>,
    matched_progids: &HashSet<String>,
    hits: &mut Vec<RegistryLeftover>,
) {
    for (hive_name, hkey, flags, wow32) in [
        ("HKLM", HKEY_LOCAL_MACHINE, KEY_READ | KEY_WOW64_64KEY, false),
        ("HKLM", HKEY_LOCAL_MACHINE, KEY_READ | KEY_WOW64_32KEY, true),
        ("HKCU", HKEY_CURRENT_USER, KEY_READ | KEY_WOW64_64KEY, false),
    ] {
        let root = RegKey::predef(hkey);
        let approved_path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved";
        if let Ok(app_key) = root.open_subkey_with_flags(approved_path, flags) {
            for (vn, rv) in app_key.enum_values().flatten() {
                let vstr = rv.to_string();
                let by_clsid = matched_clsids.contains(&vn.trim().to_ascii_lowercase());
                let by_tok = matches!(
                    matcher.match_text(&vn).or_else(|| matcher.match_text(&vstr)),
                    Some((Confidence::High, _))
                );
                if by_clsid || by_tok {
                    hits.push(RegistryLeftover {
                        hive: hive_name.to_string(),
                        key_path: approved_path.to_string(),
                        value_name: Some(vn),
                        value_preview: truncate_str(&vstr, 100),
                        confidence: Confidence::High,
                        reason: "Approved Shell Extension".to_string(),
                        selected: true,
                        wow64_32: wow32,
                    });
                }
            }
        }

        for sub_list in [
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ControlPanel\\NameSpace",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers",
            "SOFTWARE\\Classes\\*\\shellex\\ContextMenuHandlers",
            "SOFTWARE\\Classes\\*\\shellex\\PropertySheetHandlers",
            "SOFTWARE\\Classes\\AllFilesystemObjects\\shellex\\ContextMenuHandlers",
            "SOFTWARE\\Classes\\Directory\\shellex\\ContextMenuHandlers",
            "SOFTWARE\\Classes\\Directory\\shellex\\CopyHookHandlers",
            "SOFTWARE\\Classes\\Directory\\shellex\\DragDropHandlers",
            "SOFTWARE\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers",
            "SOFTWARE\\Classes\\Folder\\shellex\\ContextMenuHandlers",
            "SOFTWARE\\Classes\\Folder\\shellex\\DragDropHandlers",
            "SOFTWARE\\Classes\\Drive\\shellex\\ContextMenuHandlers",
        ] {
            let Ok(k) = root.open_subkey_with_flags(sub_list, flags) else {
                continue;
            };
            for handler in k.enum_keys().flatten() {
                let hlow = handler.trim().to_ascii_lowercase();
                let mut is_match = matched_clsids.contains(&hlow)
                    || matches!(matcher.match_text(&handler), Some((Confidence::High, _)));
                let mut preview = String::new();
                if let Ok(hk) = k.open_subkey_with_flags(&handler, flags) {
                    if let Ok(def_v) = hk.get_value::<String, _>("") {
                        preview = truncate_str(&def_v, 100);
                        if !is_match
                            && (matched_clsids.contains(&def_v.trim().to_ascii_lowercase())
                                || matches!(matcher.match_text(&def_v), Some((Confidence::High, _))))
                        {
                            is_match = true;
                        }
                    }
                }
                if is_match {
                    hits.push(RegistryLeftover {
                        hive: hive_name.to_string(),
                        key_path: format!("{sub_list}\\{handler}"),
                        value_name: None,
                        value_preview: preview,
                        confidence: Confidence::High,
                        reason: "Explorer Shell Extension handler".to_string(),
                        selected: true,
                        wow64_32: wow32,
                    });
                }
            }
        }
    }

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let fexts_path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts";
    if let Ok(fexts) = hkcu.open_subkey_with_flags(fexts_path, KEY_READ | KEY_WOW64_64KEY) {
        for ext in fexts.enum_keys().flatten() {
            let ext_path = format!("{fexts_path}\\{ext}");
            let Ok(ek) = hkcu.open_subkey_with_flags(&ext_path, KEY_READ | KEY_WOW64_64KEY) else {
                continue;
            };
            if let Ok(owp) = ek.open_subkey_with_flags("OpenWithProgids", KEY_READ | KEY_WOW64_64KEY)
            {
                for (vn, _) in owp.enum_values().flatten() {
                    if matched_progids.contains(&vn.trim().to_ascii_lowercase())
                        || matches!(matcher.match_text(&vn), Some((Confidence::High, _)))
                    {
                        hits.push(RegistryLeftover {
                            hive: "HKCU".to_string(),
                            key_path: format!("{ext_path}\\OpenWithProgids"),
                            value_name: Some(vn),
                            value_preview: String::new(),
                            confidence: Confidence::High,
                            reason: "Explorer FileExts ProgID association".to_string(),
                            selected: true,
                            wow64_32: false,
                        });
                    }
                }
            }
            if let Ok(owl) = ek.open_subkey_with_flags("OpenWithList", KEY_READ | KEY_WOW64_64KEY) {
                for (vn, rv) in owl.enum_values().flatten() {
                    if vn.eq_ignore_ascii_case("MRUList") {
                        continue;
                    }
                    let vs = rv.to_string();
                    if matches!(matcher.match_text(&vs), Some((Confidence::High, _))) {
                        hits.push(RegistryLeftover {
                            hive: "HKCU".to_string(),
                            key_path: format!("{ext_path}\\OpenWithList"),
                            value_name: Some(vn),
                            value_preview: truncate_str(&vs, 80),
                            confidence: Confidence::High,
                            reason: "Explorer FileExts OpenWithList entry".to_string(),
                            selected: true,
                            wow64_32: false,
                        });
                    }
                }
            }
        }
    }
}

fn is_structural_classes_key(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "*"
            | "allfilesystemobjects"
            | "appid"
            | "applications"
            | "activatableclasses"
            | "audioengine"
            | "clsid"
            | "component categories"
            | "device"
            | "devicedisplayobject"
            | "directory"
            | "directshow"
            | "drive"
            | "extensions"
            | "filetype"
            | "folder"
            | "installer"
            | "interface"
            | "libraryfolder"
            | "local settings"
            | "media type"
            | "mediafoundation"
            | "mime"
            | "network"
            | "packagedcom"
            | "proto"
            | "systemfileassociations"
            | "typelib"
            | "unknown"
            | "wow6432node"
    )
}

fn scan_task_cache_linked(
    matcher: &TokenMatcher,
    mode: ScanMode,
) -> (Vec<RegistryLeftover>, Vec<String>) {
    let mut hits = Vec::new();
    let mut hop2 = Vec::new();
    let mut task_guids: HashSet<String> = HashSet::new();
    let flags = KEY_READ | KEY_WOW64_64KEY;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let tree_base = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree";

    if let Ok(tree_key) = hklm.open_subkey_with_flags(tree_base, flags) {
        walk_task_tree(
            &tree_key,
            tree_base,
            0,
            matcher,
            mode,
            &mut hits,
            &mut task_guids,
        );
    }

    let tasks_base = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks";
    if let Ok(tasks_key) = hklm.open_subkey_with_flags(tasks_base, flags) {
        for guid in tasks_key.enum_keys().flatten() {
            let sub_path = format!("{tasks_base}\\{guid}");
            let Ok(tk) = hklm.open_subkey_with_flags(&sub_path, flags) else {
                continue;
            };
            let mut matched = task_guids.contains(&guid.to_ascii_lowercase());
            let mut preview = String::new();
            for field in ["Path", "URI", "Author", "Description"] {
                if let Ok(v) = tk.get_value::<String, _>(field) {
                    if v.to_ascii_lowercase().contains("\\microsoft\\windows\\") {
                        matched = false;
                        break;
                    }
                    if preview.is_empty() && (field == "Path" || field == "URI") {
                        preview = truncate_str(&v, 100);
                    }
                    if !matched {
                        if let Some((conf, _)) = matcher.match_text(&v) {
                            if conf == Confidence::High
                                || (conf == Confidence::Medium && mode != ScanMode::Safe)
                            {
                                matched = true;
                            }
                        }
                    }
                    if matched {
                        if let Some(d) = extract_dir_from_reg_value(&v) {
                            hop2.push(d);
                        }
                    }
                }
            }
            if matched {
                task_guids.insert(guid.to_ascii_lowercase());
                hits.push(RegistryLeftover {
                    hive: "HKLM".to_string(),
                    key_path: sub_path,
                    value_name: None,
                    value_preview: preview,
                    confidence: Confidence::High,
                    reason: "Scheduled Task cache entry".to_string(),
                    selected: true,
                    wow64_32: false,
                });
            }
        }
    }

    for bucket in ["Plain", "Logon", "Boot"] {
        let bucket_base =
            format!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\{bucket}");
        let Ok(bk) = hklm.open_subkey_with_flags(&bucket_base, flags) else {
            continue;
        };
        for guid in bk.enum_keys().flatten() {
            if task_guids.contains(&guid.to_ascii_lowercase()) {
                hits.push(RegistryLeftover {
                    hive: "HKLM".to_string(),
                    key_path: format!("{bucket_base}\\{guid}"),
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "Linked Scheduled Task trigger cache".to_string(),
                    selected: true,
                    wow64_32: false,
                });
            }
        }
    }

    (hits, hop2)
}

fn walk_task_tree(
    key: &RegKey,
    current_path: &str,
    depth: usize,
    matcher: &TokenMatcher,
    mode: ScanMode,
    hits: &mut Vec<RegistryLeftover>,
    task_guids: &mut HashSet<String>,
) {
    if depth > 3 {
        return;
    }
    let flags = KEY_READ | KEY_WOW64_64KEY;
    for sub_name in key.enum_keys().flatten() {
        if depth == 0 && sub_name.eq_ignore_ascii_case("Microsoft") {
            continue;
        }
        let next_path = format!("{current_path}\\{sub_name}");
        let Ok(sub_key) = key.open_subkey_with_flags(&sub_name, flags) else {
            continue;
        };
        if let Some((conf, reason)) = matcher.match_text(&sub_name) {
            if !(conf == Confidence::Medium && mode == ScanMode::Safe) {
                collect_task_ids_recursive(&sub_key, flags, 0, task_guids);
                hits.push(RegistryLeftover {
                    hive: "HKLM".to_string(),
                    key_path: next_path,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: conf,
                    reason: format!("Scheduled Task tree: {reason}"),
                    selected: conf == Confidence::High || mode != ScanMode::Safe,
                    wow64_32: false,
                });
                continue;
            }
        }
        walk_task_tree(
            &sub_key,
            &next_path,
            depth + 1,
            matcher,
            mode,
            hits,
            task_guids,
        );
    }
}

fn collect_task_ids_recursive(
    key: &RegKey,
    flags: u32,
    depth: usize,
    task_guids: &mut HashSet<String>,
) {
    if let Ok(id) = key.get_value::<String, _>("Id") {
        let t = id.trim().to_ascii_lowercase();
        if !t.is_empty() {
            task_guids.insert(t);
        }
    }
    if depth >= 3 {
        return;
    }
    for sub in key.enum_keys().flatten() {
        if let Ok(sk) = key.open_subkey_with_flags(&sub, flags) {
            collect_task_ids_recursive(&sk, flags, depth + 1, task_guids);
        }
    }
}

fn promote_single_child_vendor_keys(
    seeds: &AppSeeds,
    all_hits: &mut Vec<RegistryLeftover>,
    seen_keys: &mut HashSet<String>,
) {
    let mut candidate_vendors: HashSet<(String, bool, String)> = HashSet::new();
    for item in all_hits.iter() {
        if item.value_name.is_some() || !item.selected {
            continue;
        }
        let parts: Vec<&str> = item.key_path.split('\\').collect();
        if parts.len() == 3 && parts[0].eq_ignore_ascii_case("SOFTWARE") {
            let vendor = parts[1];
            if !is_protected_vendor_name(vendor) {
                candidate_vendors.insert((
                    item.hive.clone(),
                    item.wow64_32,
                    format!("{}\\{}", parts[0], vendor),
                ));
            }
        }
    }
    if let Some(pub_clean) = &seeds.publisher_clean {
        if !is_protected_vendor_name(pub_clean) {
            let vpath = format!("SOFTWARE\\{pub_clean}");
            candidate_vendors.insert(("HKCU".to_string(), false, vpath.clone()));
            candidate_vendors.insert(("HKLM".to_string(), false, vpath.clone()));
            candidate_vendors.insert(("HKLM".to_string(), true, vpath));
        }
    }

    let selected_full_keys: HashSet<String> = all_hits
        .iter()
        .filter(|h| h.value_name.is_none() && h.selected)
        .map(|h| {
            format!(
                "{}|{}|{}",
                h.hive,
                if h.wow64_32 { "32" } else { "64" },
                h.key_path.to_ascii_lowercase()
            )
        })
        .collect();

    let mut promoted_prefixes: Vec<(String, bool, String)> = Vec::new();
    for (hive, wow32, vendor_path) in candidate_vendors {
        let hkey = match hive.as_str() {
            "HKCU" => HKEY_CURRENT_USER,
            "HKU" => HKEY_USERS,
            _ => HKEY_LOCAL_MACHINE,
        };
        let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        let Ok(vk) = RegKey::predef(hkey).open_subkey_with_flags(&vendor_path, flags) else {
            continue;
        };
        if vk.enum_values().next().is_some() {
            continue;
        }
        let children: Vec<String> = vk.enum_keys().flatten().take(8).collect();
        if children.is_empty() || children.len() > 4 {
            continue;
        }
        let all_selected = children.iter().all(|c| {
            let child_key = format!(
                "{}|{}|{}\\{}",
                hive,
                if wow32 { "32" } else { "64" },
                vendor_path.to_ascii_lowercase(),
                c.to_ascii_lowercase()
            );
            selected_full_keys.contains(&child_key)
        });
        if all_selected {
            promoted_prefixes.push((
                hive.clone(),
                wow32,
                format!("{}\\", vendor_path.to_ascii_lowercase()),
            ));
            push_unique_reg(
                all_hits,
                seen_keys,
                RegistryLeftover {
                    hive,
                    key_path: vendor_path,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "Vendor registry key (only uninstalled app remained)".to_string(),
                    selected: true,
                    wow64_32: wow32,
                },
            );
        }
    }

    if !promoted_prefixes.is_empty() {
        all_hits.retain(|item| {
            let low = item.key_path.to_ascii_lowercase();
            !promoted_prefixes
                .iter()
                .any(|(h, w, pref)| item.hive == *h && item.wow64_32 == *w && low.starts_with(pref))
        });
    }
}

fn is_protected_vendor_name(vendor: &str) -> bool {
    let low = vendor.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "classes"
            | "clients"
            | "intel"
            | "microsoft"
            | "mozilla"
            | "nvidia corporation"
            | "nvidia"
            | "amd"
            | "apple inc."
            | "apple computer, inc."
            | "google"
            | "odbc"
            | "policies"
            | "registeredapplications"
            | "valve"
            | "wow6432node"
            | "khronos"
            | "adobe"
    )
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
        let mut matched = matcher.match_text(&val_name);
        let mut val_str_opt: Option<String> = None;
        if matched.is_none()
            && matches!(
                reg_val.vtype,
                RegType::REG_SZ | RegType::REG_EXPAND_SZ | RegType::REG_MULTI_SZ
            )
        {
            let s = reg_val.to_string();
            matched = matcher.match_text(&s);
            if matched.is_some() {
                val_str_opt = Some(s);
            }
        }

        if let Some((conf, reason)) = matched {
            if conf == Confidence::Medium && mode == ScanMode::Safe {
                continue;
            }
            let val_str = val_str_opt.unwrap_or_else(|| {
                if matches!(
                    reg_val.vtype,
                    RegType::REG_SZ | RegType::REG_EXPAND_SZ | RegType::REG_MULTI_SZ
                ) {
                    reg_val.to_string()
                } else {
                    String::new()
                }
            });
            if !val_str.is_empty() {
                if let Some(dir) = extract_dir_from_reg_value(&val_str) {
                    hop2.push(dir);
                }
            }
            if let Some(dir) = extract_dir_from_reg_value(&val_name) {
                hop2.push(dir);
            }
            let selected = match mode {
                ScanMode::Safe => conf == Confidence::High,
                ScanMode::Moderate | ScanMode::Advanced => conf <= Confidence::Medium,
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

    let is_software_root = current_path.eq_ignore_ascii_case("SOFTWARE")
        || current_path.to_ascii_lowercase().ends_with("\\software");

    for sub_name in key.enum_keys().flatten() {
        if is_software_root
            && (sub_name.eq_ignore_ascii_case("Classes")
                || sub_name.eq_ignore_ascii_case("WOW6432Node")
                || sub_name.eq_ignore_ascii_case("Microsoft")
                || sub_name.eq_ignore_ascii_case("Policies"))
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

fn scan_msi_database(
    seeds: &AppSeeds,
    matcher: &TokenMatcher,
) -> (Vec<RegistryLeftover>, Vec<String>) {
    let packed_opt = seeds.packed_product_guid.as_deref();
    if packed_opt.is_none() && !matcher.has_exact_paths() {
        return (Vec::new(), Vec::new());
    }

    let mut hits = Vec::new();
    let mut hop2 = Vec::new();
    let flags = KEY_READ | KEY_WOW64_64KEY;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    if let Some(packed_guid) = packed_opt {
        for key_path in [
            format!("SOFTWARE\\Classes\\Installer\\Products\\{packed_guid}"),
            format!("SOFTWARE\\Classes\\Installer\\Features\\{packed_guid}"),
            format!("SOFTWARE\\Classes\\Installer\\Patches\\{packed_guid}"),
        ] {
            if hklm.open_subkey_with_flags(&key_path, flags).is_ok() {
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
        for cu_path in [
            format!("SOFTWARE\\Microsoft\\Installer\\Products\\{packed_guid}"),
            format!("SOFTWARE\\Microsoft\\Installer\\Features\\{packed_guid}"),
        ] {
            if hkcu.open_subkey_with_flags(&cu_path, flags).is_ok() {
                hits.push(RegistryLeftover {
                    hive: "HKCU".to_string(),
                    key_path: cu_path,
                    value_name: None,
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "Per-user MSI product registration".to_string(),
                    selected: true,
                    wow64_32: false,
                });
            }
        }

        for upgrade_root_path in [
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UpgradeCodes",
            "SOFTWARE\\Classes\\Installer\\UpgradeCodes",
            "SOFTWARE\\Classes\\Installer\\Patches",
        ] {
            if let Ok(upgrade_root) = hklm.open_subkey_with_flags(upgrade_root_path, flags) {
                for code_name in upgrade_root.enum_keys().flatten() {
                    if let Ok(sub) = upgrade_root.open_subkey_with_flags(&code_name, flags) {
                        if sub.get_raw_value(packed_guid).is_ok() {
                            let val_count = sub.enum_values().take(2).count();
                            let value_name = if val_count <= 1 {
                                None
                            } else {
                                Some(packed_guid.to_string())
                            };
                            hits.push(RegistryLeftover {
                                hive: "HKLM".to_string(),
                                key_path: format!("{upgrade_root_path}\\{code_name}"),
                                value_name,
                                value_preview: String::new(),
                                confidence: Confidence::High,
                                reason: "MSI upgrade/patch mapping".to_string(),
                                selected: true,
                                wow64_32: false,
                            });
                        }
                    }
                }
            }
        }
    }

    let userdata_base = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData";
    if let Ok(ud_root) = hklm.open_subkey_with_flags(userdata_base, flags) {
        let sids: Vec<String> = ud_root.enum_keys().flatten().collect();
        for sid in sids {
            if let Some(packed_guid) = packed_opt {
                for prod_sub in [
                    format!("{userdata_base}\\{sid}\\Products\\{packed_guid}"),
                    format!("{userdata_base}\\{sid}\\Patches\\{packed_guid}"),
                ] {
                    if hklm.open_subkey_with_flags(&prod_sub, flags).is_ok() {
                        hits.push(RegistryLeftover {
                            hive: "HKLM".to_string(),
                            key_path: prod_sub,
                            value_name: None,
                            value_preview: String::new(),
                            confidence: Confidence::High,
                            reason: "MSI UserData product key".to_string(),
                            selected: true,
                            wow64_32: false,
                        });
                    }
                }
            }

            let comp_root_path = format!("{userdata_base}\\{sid}\\Components");
            let Ok(comp_root) = hklm.open_subkey_with_flags(&comp_root_path, flags) else {
                continue;
            };
            let comp_names: Vec<String> = comp_root.enum_keys().flatten().collect();
            let comp_hits: Vec<(RegistryLeftover, Option<String>)> = comp_names
                .par_chunks(512)
                .flat_map_iter(|chunk| {
                    let r = RegKey::predef(HKEY_LOCAL_MACHINE);
                    let base_opt = r.open_subkey_with_flags(&comp_root_path, flags).ok();
                    let comp_base = &comp_root_path;
                    chunk.iter().flat_map(move |comp_id| {
                        let mut local = Vec::new();
                        let Some(base) = base_opt.as_ref() else {
                            return local;
                        };
                        let Ok(sub) = base.open_subkey_with_flags(comp_id, flags) else {
                            return local;
                        };
                        let mut total_vals = 0usize;
                        let mut matched_vals: Vec<(String, String, String)> = Vec::new();
                        for (prod_id, rv) in sub.enum_values().flatten() {
                            total_vals += 1;
                            let by_guid =
                                packed_opt.is_some_and(|pg| prod_id.eq_ignore_ascii_case(pg));
                            if by_guid {
                                let raw_val = rv.to_string();
                                let norm_path = normalize_msi_component_path(&raw_val);
                                matched_vals.push((prod_id, norm_path, raw_val));
                            } else if matcher.has_exact_paths()
                                && matches!(
                                    rv.vtype,
                                    RegType::REG_SZ | RegType::REG_EXPAND_SZ
                                )
                            {
                                let raw_val = rv.to_string();
                                let norm_path = normalize_msi_component_path(&raw_val);
                                if !norm_path.is_empty() && matcher.matches_exact_path(&norm_path) {
                                    matched_vals.push((prod_id, norm_path, raw_val));
                                }
                            }
                        }
                        if matched_vals.is_empty() {
                            return local;
                        }
                        let sub_path = format!("{comp_base}\\{comp_id}");
                        if matched_vals.len() == total_vals {
                            let (_, ref norm_p, ref raw_p) = matched_vals[0];
                            let hop = resolve_msi_hop_path(norm_p);
                            local.push((
                                RegistryLeftover {
                                    hive: "HKLM".to_string(),
                                    key_path: sub_path,
                                    value_name: None,
                                    value_preview: truncate_str(raw_p, 120),
                                    confidence: Confidence::High,
                                    reason: "MSI installed component".to_string(),
                                    selected: true,
                                    wow64_32: false,
                                },
                                hop,
                            ));
                        } else {
                            for (prod_id, norm_p, raw_p) in matched_vals {
                                let hop = resolve_msi_hop_path(&norm_p);
                                local.push((
                                    RegistryLeftover {
                                        hive: "HKLM".to_string(),
                                        key_path: sub_path.clone(),
                                        value_name: Some(prod_id),
                                        value_preview: truncate_str(&raw_p, 120),
                                        confidence: Confidence::High,
                                        reason: "MSI shared component reference".to_string(),
                                        selected: true,
                                        wow64_32: false,
                                    },
                                    hop,
                                ));
                            }
                        }
                        local
                    })
                })
                .collect();

            for (item, hop_opt) in comp_hits {
                hits.push(item);
                if let Some(hp) = hop_opt {
                    hop2.push(hp);
                }
            }
        }
    }

    let asm_base = "SOFTWARE\\Classes\\Installer\\Assemblies";
    if let Ok(asm_root) = hklm.open_subkey_with_flags(asm_base, flags) {
        for asm_name in asm_root.enum_keys().flatten() {
            let decoded = asm_name.replace('|', "\\");
            if matcher.matches_exact_path(&decoded)
                || matches!(matcher.match_text(&decoded), Some((Confidence::High, _)))
            {
                hits.push(RegistryLeftover {
                    hive: "HKLM".to_string(),
                    key_path: format!("{asm_base}\\{asm_name}"),
                    value_name: None,
                    value_preview: truncate_str(&decoded, 120),
                    confidence: Confidence::High,
                    reason: "MSI assembly registration".to_string(),
                    selected: true,
                    wow64_32: false,
                });
            }
        }
    }

    let folders_path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\Folders";
    if let Ok(fk) = hklm.open_subkey_with_flags(folders_path, flags) {
        for (folder_val, _) in fk.enum_values().flatten() {
            if matcher.matches_exact_path(&folder_val)
                || matches!(matcher.match_text(&folder_val), Some((Confidence::High, _)))
            {
                if let Some(d) = extract_dir_from_reg_value(&folder_val) {
                    hop2.push(d);
                }
                hits.push(RegistryLeftover {
                    hive: "HKLM".to_string(),
                    key_path: folders_path.to_string(),
                    value_name: Some(folder_val),
                    value_preview: String::new(),
                    confidence: Confidence::High,
                    reason: "MSI tracked folder".to_string(),
                    selected: true,
                    wow64_32: false,
                });
            }
        }
    }

    (hits, hop2)
}

fn normalize_msi_component_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 4 {
        return String::new();
    }
    if bytes[0].is_ascii_alphabetic() && (bytes[1] == b':' || bytes[1] == b'?') && bytes[2] == b'\\'
    {
        let mut s = trimmed.to_string();
        if bytes[1] == b'?' {
            s.replace_range(1..2, ":");
        }
        return s;
    }
    String::new()
}

fn resolve_msi_hop_path(norm_path: &str) -> Option<String> {
    if norm_path.is_empty() {
        return None;
    }
    let p = PathBuf::from(norm_path);
    if p.exists() && !is_protected_fs_path(&p) {
        return Some(p.to_string_lossy().to_string());
    }
    let parent = p.parent()?;
    if parent.exists() && !is_protected_fs_path(parent) {
        Some(parent.to_string_lossy().to_string())
    } else {
        None
    }
}

fn scan_filesystem_core(
    seeds: &AppSeeds,
    matcher: &TokenMatcher,
    mode: ScanMode,
) -> Vec<FileLeftover> {
    let mut found: Vec<FileLeftover> = Vec::new();

    for ep in &seeds.exact_paths {
        let p = PathBuf::from(ep);
        if p.exists() && !is_protected_fs_path(&p) {
            found.push(FileLeftover {
                is_dir: p.is_dir(),
                path: p,
                size_bytes: 0,
                confidence: Confidence::High,
                reason: "Remaining install directory".to_string(),
                selected: true,
            });
        }
    }

    for p_str in &seeds.inno_paths {
        let p = PathBuf::from(p_str);
        if p.exists() && !is_protected_fs_path(&p) {
            found.push(FileLeftover {
                is_dir: p.is_dir(),
                path: p,
                size_bytes: 0,
                confidence: Confidence::High,
                reason: "Installer log manifest path".to_string(),
                selected: true,
            });
        }
    }

    let volumes = enumerate_fixed_drives(seeds.install_location.as_deref());

    let (((vs_common, shortcuts), (traces_wer, tasks)), volume_hits) = rayon::join(
        || {
            rayon::join(
                || {
                    rayon::join(
                        || scan_virtual_store_common_and_profile(seeds, matcher, mode),
                        || scan_shortcuts(matcher),
                    )
                },
                || {
                    rayon::join(
                        || scan_prefetch_crashdumps_and_wer(seeds, matcher),
                        || scan_scheduled_tasks(matcher),
                    )
                },
            )
        },
        || {
            let mft_results: Vec<Result<Vec<FileLeftover>, String>> = volumes
                .par_iter()
                .map(|&vol| scan_ntfs_mft(vol, matcher, mode))
                .collect();
            let mut used_mft = false;
            let mut hits = Vec::new();
            for res in mft_results {
                if let Ok(h) = res {
                    used_mft = true;
                    hits.extend(h);
                }
            }
            if !used_mft {
                hits.extend(scan_filesystem_walkdir(matcher, mode));
            }
            hits
        },
    );

    found.extend(vs_common);
    found.extend(shortcuts);
    found.extend(traces_wer);
    found.extend(tasks);
    found.extend(volume_hits);
    found
}

fn finalize_filesystem_hits(found: &mut Vec<FileLeftover>, hop2_paths: &[String]) {
    for hp in hop2_paths {
        let p = PathBuf::from(hp);
        if p.exists() && !is_protected_fs_path(&p) {
            found.push(FileLeftover {
                is_dir: p.is_dir(),
                path: p,
                size_bytes: 0,
                confidence: Confidence::High,
                reason: "Connected registry/MSI path reference".to_string(),
                selected: true,
            });
        }
    }

    let mut seen: HashSet<String> = HashSet::with_capacity(found.len());
    let mut deduped = Vec::with_capacity(found.len());
    for item in found.drain(..) {
        if !is_protected_fs_path(&item.path) {
            let key = item
                .path
                .to_string_lossy()
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if seen.insert(key) {
                deduped.push(item);
            }
        }
    }

    let mut collapsed = collapse_nested_paths(deduped);
    collapsed.par_iter_mut().for_each(|item| {
        if item.size_bytes == 0 {
            item.size_bytes = compute_path_size(&item.path);
        }
    });
    *found = collapsed;
}

fn scan_virtual_store_common_and_profile(
    seeds: &AppSeeds,
    matcher: &TokenMatcher,
    mode: ScanMode,
) -> Vec<FileLeftover> {
    let mut out = Vec::new();

    if let Ok(local) = env::var("LOCALAPPDATA") {
        let vs_root = PathBuf::from(&local).join("VirtualStore");
        if vs_root.is_dir() {
            if let Some(inst) = &seeds.install_location {
                let inst_str = inst.to_string_lossy();
                if inst_str.len() > 3 && inst_str.as_bytes().get(1) == Some(&b':') {
                    let rel = inst_str[3..].trim_start_matches('\\');
                    let mapped = vs_root.join(rel);
                    if mapped.exists() && !is_protected_fs_path(&mapped) {
                        out.push(FileLeftover {
                            is_dir: mapped.is_dir(),
                            path: mapped,
                            size_bytes: 0,
                            confidence: Confidence::High,
                            reason: "UAC VirtualStore mirror of install folder".to_string(),
                            selected: true,
                        });
                    }
                }
            }
            for sub in ["Program Files", "Program Files (x86)", "ProgramData", "Windows"] {
                let sub_dir = vs_root.join(sub);
                if sub_dir.is_dir() {
                    scan_shallow_dir(&sub_dir, 2, matcher, mode, "UAC VirtualStore leftover", &mut out);
                }
            }
        }
    }

    for var in ["CommonProgramFiles", "CommonProgramFiles(x86)"] {
        let Ok(cf) = env::var(var) else {
            continue;
        };
        let cf_path = PathBuf::from(cf);
        if !cf_path.is_dir() {
            continue;
        }
        if let Some(pub_clean) = &seeds.publisher_clean {
            let vendor_dir = cf_path.join(pub_clean);
            if vendor_dir.is_dir() && !is_protected_common_files_sub(&vendor_dir) {
                let children: Vec<PathBuf> = fs::read_dir(&vendor_dir)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path())
                    .collect();
                if children.len() == 1 && matcher.match_text(&children[0].to_string_lossy()).is_some()
                {
                    out.push(FileLeftover {
                        path: vendor_dir,
                        is_dir: true,
                        size_bytes: 0,
                        confidence: Confidence::High,
                        reason: "Common Files vendor directory".to_string(),
                        selected: true,
                    });
                } else {
                    for child in children {
                        if let Some(fname) = child.file_name().and_then(|s| s.to_str()) {
                            if let Some((conf, _)) = matcher.match_text(fname) {
                                if conf == Confidence::High || mode != ScanMode::Safe {
                                    out.push(FileLeftover {
                                        is_dir: child.is_dir(),
                                        path: child,
                                        size_bytes: 0,
                                        confidence: conf,
                                        reason: "Common Files shared component".to_string(),
                                        selected: conf == Confidence::High || mode != ScanMode::Safe,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        scan_shallow_dir(&cf_path, 1, matcher, mode, "Common Files directory", &mut out);
    }

    if let Ok(profile) = env::var("USERPROFILE") {
        let prof_dir = PathBuf::from(profile);
        let dot_config = prof_dir.join(".config");
        if dot_config.is_dir() {
            scan_shallow_dir(&dot_config, 2, matcher, mode, "User .config directory", &mut out);
        }
        if let Ok(entries) = fs::read_dir(&prof_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if name.starts_with('.') && !name.eq_ignore_ascii_case(".config") {
                    if let Some((conf, _)) = matcher.match_text(name) {
                        if conf == Confidence::High || mode != ScanMode::Safe {
                            out.push(FileLeftover {
                                path: p,
                                is_dir: true,
                                size_bytes: 0,
                                confidence: conf,
                                reason: "User profile dot-folder".to_string(),
                                selected: conf == Confidence::High || mode != ScanMode::Safe,
                            });
                        }
                    }
                }
            }
        }
    }

    out
}

fn is_protected_common_files_sub(p: &Path) -> bool {
    let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
        return true;
    };
    matches!(
        name.to_ascii_lowercase().as_str(),
        "microsoft shared" | "system" | "services" | " speech engines" | "ado" | "ole db"
    )
}

fn scan_shallow_dir(
    root: &Path,
    max_depth: usize,
    matcher: &TokenMatcher,
    mode: ScanMode,
    label: &str,
    out: &mut Vec<FileLeftover>,
) {
    let mut it = WalkDir::new(root).max_depth(max_depth).into_iter();
    while let Some(Ok(entry)) = it.next() {
        if entry.depth() == 0 {
            continue;
        }
        let path = entry.path();
        if is_protected_fs_path(path) || is_protected_common_files_sub(path) {
            if entry.file_type().is_dir() {
                it.skip_current_dir();
            }
            continue;
        }
        let fname = entry.file_name().to_string_lossy();
        if let Some((conf, _)) = matcher.match_text(&fname) {
            if conf == Confidence::Medium && mode == ScanMode::Safe {
                continue;
            }
            let is_dir = entry.file_type().is_dir();
            out.push(FileLeftover {
                path: path.to_path_buf(),
                is_dir,
                size_bytes: 0,
                confidence: conf,
                reason: label.to_string(),
                selected: conf == Confidence::High || mode != ScanMode::Safe,
            });
            if is_dir {
                it.skip_current_dir();
            }
        }
    }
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
        return Err("Unable to open NTFS volume".to_string());
    }

    let mut mft_data = MFT_ENUM_DATA_V0 {
        StartFileReferenceNumber: 0,
        LowUsn: 0,
        HighUsn: i64::MAX,
    };

    let mut buf = vec![0u8; 1024 * 1024];
    let mut bytes_returned: u32 = 0;

    let mut nodes: HashMap<u64, (u64, String, bool)> = HashMap::with_capacity(131_072);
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
                if u16_slice.iter().all(|&u| u < 0x80) {
                    for &u in u16_slice {
                        name_buf.push(u as u8 as char);
                    }
                } else {
                    for ch in std::char::decode_utf16(u16_slice.iter().copied()) {
                        name_buf.push(ch.unwrap_or('\u{FFFD}'));
                    }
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
        let lower = full_path.to_string_lossy().to_ascii_lowercase();
        if !is_allowed_mft_app_path(&lower, is_dir) {
            continue;
        }
        if mode != ScanMode::Advanced && is_noisy_non_app_path(&lower) {
            continue;
        }
        if is_protected_fs_path(&full_path) || !full_path.exists() {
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
    push_env(&mut roots, "LOCALAPPDATA", "Packages", 2);
    push_env(&mut roots, "USERPROFILE", "AppData\\LocalLow", 3);
    push_env(&mut roots, "LOCALAPPDATA", "VirtualStore", 4);
    push_env(&mut roots, "PROGRAMDATA", "", 3);
    push_env(&mut roots, "PROGRAMDATA", "Microsoft\\Windows\\Start Menu\\Programs", 3);
    push_env(&mut roots, "ProgramFiles", "", 2);
    push_env(&mut roots, "ProgramFiles", "Common Files", 2);
    push_env(&mut roots, "ProgramFiles(x86)", "", 2);
    push_env(&mut roots, "ProgramFiles(x86)", "Common Files", 2);
    push_env(&mut roots, "USERPROFILE", "Saved Games", 2);
    push_env(&mut roots, "USERPROFILE", ".config", 2);
    push_env(&mut roots, "PUBLIC", "", 2);
    push_env(&mut roots, "TEMP", "", 2);
    let windir = env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
    roots.push((PathBuf::from(&windir).join("Prefetch"), 1));
    roots.push((PathBuf::from(&windir).join("System32\\Tasks"), 3));
    roots.push((PathBuf::from(&windir).join("Temp"), 2));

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
        let lower = item
            .path
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let covered = kept_dirs
            .iter()
            .any(|d| lower == *d || (lower.starts_with(d) && lower.as_bytes().get(d.len()) == Some(&b'\\')));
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

fn scan_shortcuts(matcher: &TokenMatcher) -> Vec<FileLeftover> {
    let mut dirs: Vec<(PathBuf, bool)> = Vec::new();
    for (var, sub, is_start_menu) in [
        ("APPDATA", "Microsoft\\Windows\\Start Menu\\Programs", true),
        ("PROGRAMDATA", "Microsoft\\Windows\\Start Menu\\Programs", true),
        ("APPDATA", "Microsoft\\Windows\\Start Menu\\Programs\\Startup", false),
        ("PROGRAMDATA", "Microsoft\\Windows\\Start Menu\\Programs\\Startup", false),
        ("USERPROFILE", "Desktop", false),
        ("PUBLIC", "Desktop", false),
        ("APPDATA", "Microsoft\\Internet Explorer\\Quick Launch", false),
        ("APPDATA", "Microsoft\\Windows\\SendTo", false),
        ("APPDATA", "Microsoft\\Windows\\Recent", false),
    ] {
        if let Ok(base) = env::var(var) {
            let p = PathBuf::from(base).join(sub);
            if p.is_dir() {
                dirs.push((p, is_start_menu));
            }
        }
    }

    let mut candidates: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    for (dir, is_start_menu) in dirs {
        for entry in WalkDir::new(&dir).max_depth(4).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let ext_ok = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk") || e.eq_ignore_ascii_case("url"));
            if ext_ok {
                candidates.push((path.to_path_buf(), dir.clone(), is_start_menu));
            }
        }
    }

    let results: Vec<(Vec<FileLeftover>, Option<PathBuf>)> = candidates
        .into_par_iter()
        .filter_map(|(path, dir, is_start_menu)| {
            let fname = path.file_name()?.to_string_lossy();
            let mut matched = matcher
                .match_text(&fname)
                .map(|(c, r)| (c, format!("Shortcut name: {r}")));
            let mut target_dir: Option<PathBuf> = None;

            if fs::metadata(&path).map(|m| m.len() <= 65_536).unwrap_or(false) {
                if let Ok(bytes) = fs::read(&path) {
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
            }

            let (conf, reason) = matched?;
            let mut parent_opt = None;
            if is_start_menu {
                if let Some(parent) = path.parent() {
                    if parent != dir && !is_system_start_menu_folder(parent) {
                        parent_opt = Some(parent.to_path_buf());
                    }
                }
            }
            let mut local = Vec::with_capacity(2);
            local.push(FileLeftover {
                size_bytes: 0,
                path,
                is_dir: false,
                confidence: conf,
                reason,
                selected: conf == Confidence::High,
            });
            if let Some(td) = target_dir {
                local.push(FileLeftover {
                    size_bytes: 0,
                    path: td,
                    is_dir: true,
                    confidence: Confidence::High,
                    reason: "Connected shortcut target directory".to_string(),
                    selected: true,
                });
            }
            Some((local, parent_opt))
        })
        .collect();

    let mut out = Vec::new();
    let mut start_menu_parents: HashSet<PathBuf> = HashSet::new();
    for (items, parent_opt) in results {
        out.extend(items);
        if let Some(p) = parent_opt {
            start_menu_parents.insert(p);
        }
    }

    for folder in start_menu_parents {
        let matched_paths: HashSet<PathBuf> = out.iter().map(|i| i.path.clone()).collect();
        let mut all_belong = true;
        let mut has_files = false;
        for e in WalkDir::new(&folder).max_depth(2).into_iter().flatten() {
            if e.file_type().is_file() {
                has_files = true;
                if !matched_paths.contains(e.path()) {
                    all_belong = false;
                    break;
                }
            }
        }
        if has_files && all_belong && !is_protected_fs_path(&folder) {
            out.push(FileLeftover {
                path: folder,
                is_dir: true,
                size_bytes: 0,
                confidence: Confidence::High,
                reason: "Dedicated Start Menu program folder".to_string(),
                selected: true,
            });
        }
    }

    out
}

fn is_system_start_menu_folder(p: &Path) -> bool {
    let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
        return true;
    };
    matches!(
        name.to_ascii_lowercase().as_str(),
        "programs"
            | "startup"
            | "administrative tools"
            | "windows administrative tools"
            | "system tools"
            | "windows system"
            | "accessories"
            | "windows accessories"
            | "accessibility"
            | "windows ease of access"
            | "maintenance"
    )
}

fn scan_prefetch_crashdumps_and_wer(seeds: &AppSeeds, matcher: &TokenMatcher) -> Vec<FileLeftover> {
    let exe_upper: Vec<String> = seeds
        .exe_names
        .iter()
        .filter(|e| e.len() >= 5)
        .map(|e| e.to_ascii_uppercase())
        .collect();
    let mut out = Vec::new();

    if !exe_upper.is_empty() {
        let windir = env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
        let prefetch_dir = PathBuf::from(&windir).join("Prefetch");
        if let Ok(entries) = fs::read_dir(&prefetch_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_ascii_uppercase();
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
                    let fname = entry.file_name().to_string_lossy().to_ascii_uppercase();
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
    }

    for (var, sub) in [
        ("LOCALAPPDATA", "Microsoft\\Windows\\WER\\ReportArchive"),
        ("LOCALAPPDATA", "Microsoft\\Windows\\WER\\ReportQueue"),
        ("PROGRAMDATA", "Microsoft\\Windows\\WER\\ReportArchive"),
        ("PROGRAMDATA", "Microsoft\\Windows\\WER\\ReportQueue"),
    ] {
        let Ok(base) = env::var(var) else {
            continue;
        };
        let wer_dir = PathBuf::from(base).join(sub);
        let Ok(entries) = fs::read_dir(&wer_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let fname_os = entry.file_name();
            let fname = fname_os.to_string_lossy();
            let fupper = fname.to_ascii_uppercase();
            let by_exe = exe_upper.iter().any(|exe| fupper.contains(exe));
            let by_tok = matches!(matcher.match_text(&fname), Some((Confidence::High, _)));
            if by_exe || by_tok {
                out.push(FileLeftover {
                    is_dir: p.is_dir(),
                    path: p,
                    size_bytes: 0,
                    confidence: Confidence::High,
                    reason: "Windows Error Reporting crash archive".to_string(),
                    selected: true,
                });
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

    for offset in [0usize, 1usize] {
        let mut u16_cur = Vec::new();
        let mut i = offset;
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
    let mut task_files: Vec<PathBuf> = Vec::new();
    let mut it = WalkDir::new(&tasks_dir).max_depth(3).into_iter();
    while let Some(Ok(entry)) = it.next() {
        let path = entry.path();
        if entry.file_type().is_dir() {
            if entry.depth() == 2
                && entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("Windows")
                && path
                    .parent()
                    .and_then(|p| p.file_name())
                    .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Microsoft"))
            {
                it.skip_current_dir();
            }
            continue;
        }
        task_files.push(path.to_path_buf());
    }

    task_files
        .into_par_iter()
        .filter_map(|path| {
            let meta = fs::metadata(&path).ok()?;
            if meta.len() > 256 * 1024 {
                return None;
            }
            let fname = path.file_name()?.to_string_lossy();
            if let Some((Confidence::High, reason)) = matcher.match_text(&fname) {
                return Some(FileLeftover {
                    path,
                    is_dir: false,
                    size_bytes: meta.len(),
                    confidence: Confidence::High,
                    reason: format!("Scheduled task: {reason}"),
                    selected: true,
                });
            }
            let bytes = fs::read(&path).ok()?;
            let text = decode_task_xml(&bytes);
            if let Some((Confidence::High, reason)) = matcher.match_text(&text) {
                return Some(FileLeftover {
                    path,
                    is_dir: false,
                    size_bytes: meta.len(),
                    confidence: Confidence::High,
                    reason: format!("Scheduled task XML: {reason}"),
                    selected: true,
                });
            }
            None
        })
        .collect()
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

pub(crate) fn is_protected_fs_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let lower_owned;
    let lower: &str = if raw.contains('/') {
        lower_owned = raw.to_ascii_lowercase().replace('/', "\\");
        &lower_owned
    } else {
        lower_owned = raw.to_ascii_lowercase();
        &lower_owned
    };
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
                | "\\windows\\installer"
                | "\\program files"
                | "\\program files (x86)"
                | "\\program files\\common files"
                | "\\program files (x86)\\common files"
                | "\\program files\\windowsapps"
                | "\\programdata"
                | "\\programdata\\microsoft"
                | "\\programdata\\packages"
                | "\\users"
                | "\\users\\public"
        ) {
            return true;
        }
        if rest.starts_with("\\windows\\winsxs")
            || rest.starts_with("\\windows\\servicing")
            || rest.starts_with("\\windows\\assembly")
            || rest.starts_with("\\windows\\system32\\drivers")
            || rest.starts_with("\\windows\\system32\\config")
            || rest.starts_with("\\programdata\\microsoft\\crypto\\keys")
            || rest.starts_with("\\programdata\\microsoft\\crypto\\systemkeys")
            || rest.starts_with("\\programdata\\microsoft\\crypto\\pcpksp")
            || rest.starts_with("\\programdata\\microsoft\\crypto\\dss")
            || rest.starts_with("\\programdata\\microsoft\\crypto\\rsa")
        {
            return true;
        }
    }
    if let Some((_, after_users)) = trimmed.split_once("\\users\\") {
        let mut parts = after_users.split('\\');
        let user = parts.next().unwrap_or("");
        if !user.is_empty() {
            let rel = after_users[user.len()..].strip_prefix('\\').unwrap_or("");
            if is_protected_user_rel_path(rel) {
                return true;
            }
        }
    }
    let (prof_opt, env_dirs) = protected_env_paths();
    if let Some(prof_trim) = prof_opt.as_deref() {
        if trimmed == prof_trim {
            return true;
        }
        if let Some(rel) = trimmed
            .strip_prefix(prof_trim)
            .and_then(|r| r.strip_prefix('\\'))
        {
            if is_protected_user_rel_path(rel) {
                return true;
            }
        }
    }
    if env_dirs.iter().any(|d| d == trimmed) {
        return true;
    }
    if trimmed.contains("\\$recycle.bin")
        || trimmed.contains("\\system volume information")
        || trimmed.contains("\\unsnail\\backups")
        || trimmed.contains("\\unsnail_data\\backups")
        || trimmed.contains("\\revo-rs\\backups")
    {
        return true;
    }
    false
}

fn protected_env_paths() -> &'static (Option<String>, Vec<String>) {
    static ENV_PATHS: OnceLock<(Option<String>, Vec<String>)> = OnceLock::new();
    ENV_PATHS.get_or_init(|| {
        let norm = |var: &str| {
            env::var(var)
                .ok()
                .map(|v| v.to_ascii_lowercase().replace('/', "\\").trim_end_matches('\\').to_string())
        };
        let profile = norm("USERPROFILE");
        let dirs = [
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
            "PUBLIC",
            "LOCALAPPDATA",
            "APPDATA",
            "TEMP",
            "TMP",
        ]
        .into_iter()
        .filter_map(norm)
        .collect();
        (profile, dirs)
    })
}

fn is_protected_user_rel_path(rel: &str) -> bool {
    matches!(
        rel,
        "" | "downloads"
            | "desktop"
            | "documents"
            | "my documents"
            | "pictures"
            | "music"
            | "videos"
            | "saved games"
            | "favorites"
            | "contacts"
            | "links"
            | "searches"
            | "onedrive"
            | "appdata"
            | "appdata\\local"
            | "appdata\\local\\programs"
            | "appdata\\local\\packages"
            | "appdata\\local\\temp"
            | "appdata\\locallow"
            | "appdata\\roaming"
            | "appdata\\roaming\\microsoft"
            | "appdata\\roaming\\microsoft\\windows"
            | "appdata\\roaming\\microsoft\\windows\\start menu"
            | "appdata\\roaming\\microsoft\\windows\\start menu\\programs"
            | "appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup"
            | "appdata\\roaming\\microsoft\\windows\\recent"
            | "appdata\\roaming\\microsoft\\windows\\sendto"
            | ".config"
    )
}

#[cfg(test)]
mod tests {
    use super::is_protected_fs_path;
    use std::path::Path;

    #[test]
    fn protects_user_shell_folders_and_allows_app_subdirs() {
        for p in [
            r"C:\Users\Alice",
            r"C:\Users\Alice\Downloads",
            r"C:\Users\Alice\Downloads\",
            r"C:\Users\Alice\Desktop",
            r"C:\Users\Alice\Documents",
            r"C:\Users\Alice\Pictures",
            r"C:\Users\Alice\Music",
            r"C:\Users\Alice\Videos",
            r"C:\Users\Alice\AppData\Local",
            r"C:\Users\Alice\AppData\Roaming",
            r"C:\Users\Alice\AppData\Local\Programs",
            r"D:\Users\Alice\Downloads",
            r"C:\Users\Alice\OneDrive",
        ] {
            assert!(is_protected_fs_path(Path::new(p)), "expected protected: {p}");
        }
        assert!(!is_protected_fs_path(Path::new(r"C:\Users\Alice\Downloads\SomeApp")));
        assert!(!is_protected_fs_path(Path::new(r"C:\Users\Alice\AppData\Local\SomeApp")));
        assert!(!is_protected_fs_path(Path::new(r"C:\Program Files\SomeApp")));
    }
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
            .to_ascii_lowercase()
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
        || rest.starts_with("\\users\\public\\")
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
        || lower.contains("\\.config\\")
    {
        return true;
    }
    if is_dir && rest.starts_with("\\users\\") {
        let segs: Vec<&str> = rest.trim_start_matches('\\').split('\\').collect();
        if segs.len() == 3 && segs[2].starts_with('.') {
            return true;
        }
    }
    if !is_dir
        && (lower.ends_with(".lnk") || lower.ends_with(".url"))
        && (lower.contains("\\desktop\\") || lower.contains("\\sendto\\") || lower.contains("\\recent\\"))
    {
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
    if !path.as_bytes().windows(9).any(|w| w.eq_ignore_ascii_case(b"microsoft"))
        && !path.as_bytes().windows(8).any(|w| w.eq_ignore_ascii_case(b"policies"))
    {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    let rel = if lower.starts_with("s-1-5-") {
        lower.split_once('\\').map(|(_, r)| r).unwrap_or(&lower)
    } else {
        lower.as_str()
    };
    rel.starts_with("software\\microsoft\\windows\\currentversion\\component based servicing")
        || rel.starts_with("software\\microsoft\\windows\\currentversion\\sidebyside")
        || rel.starts_with("software\\microsoft\\net framework setup")
        || rel.starts_with("software\\microsoft\\.netframework")
        || rel.starts_with("software\\microsoft\\fusion")
        || rel.starts_with("software\\microsoft\\windowsselfhost")
        || rel.starts_with("software\\microsoft\\windows defender")
        || rel.starts_with("software\\microsoft\\windowsruntime")
        || rel.starts_with("software\\microsoft\\systemcertificates")
        || rel.starts_with("software\\policies\\microsoft")
}
