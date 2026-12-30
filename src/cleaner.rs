use crate::scanner::{FileLeftover, RegistryLeftover, ScanMode};
use chrono::Local;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, RM_PROCESS_INFO,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
    SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP, SERVICE_STATUS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    KEY_WRITE,
};
use winreg::RegKey;

#[derive(Clone, Debug)]
pub struct CleanupResult {
    pub files_deleted: usize,
    pub files_scheduled_reboot: usize,
    pub reg_deleted: usize,
    pub backup_dir: PathBuf,
    pub errors: Vec<String>,
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        Err("Elevation request was cancelled or denied".to_string())
    } else {
        Ok(())
    }
}

pub fn is_portable_mode() -> bool {
    if env::args().any(|a| a.eq_ignore_ascii_case("--portable")) {
        return true;
    }
    let Ok(exe) = env::current_exe() else {
        return false;
    };
    if exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_lowercase().contains("portable"))
    {
        return true;
    }
    if let Some(dir) = exe.parent() {
        return dir.join("portable.flag").exists() || dir.join("unsnail.portable").exists();
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppSettings {
    pub scan_mode: ScanMode,
    pub use_quarantine: bool,
    pub create_restore_point: bool,
    pub kill_running_processes: bool,
    pub quiet_uninstall: bool,
    pub show_inspector: bool,
    pub minimize_to_tray: bool,
    pub view_details: bool,
    pub portable_store_tab: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            scan_mode: ScanMode::Moderate,
            use_quarantine: true,
            create_restore_point: false,
            kill_running_processes: true,
            quiet_uninstall: false,
            show_inspector: false,
            minimize_to_tray: true,
            view_details: true,
            portable_store_tab: false,
        }
    }
}

pub fn app_data_root_dir() -> PathBuf {
    if is_portable_mode() {
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                return dir.join("unsnail_data");
            }
        }
    }
    env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::temp_dir())
        .join("unsnail")
}

pub fn backups_root_dir() -> PathBuf {
    app_data_root_dir().join("backups")
}

pub fn settings_file_path() -> PathBuf {
    app_data_root_dir().join("settings.json")
}

pub fn load_settings() -> AppSettings {
    let mut out = AppSettings::default();
    let path = settings_file_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return out;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return out;
    };
    if let Some(m) = v.get("scan_mode").and_then(|x| x.as_str()) {
        out.scan_mode = match m {
            "safe" => ScanMode::Safe,
            "advanced" => ScanMode::Advanced,
            _ => ScanMode::Moderate,
        };
    }
    if let Some(b) = v.get("use_quarantine").and_then(|x| x.as_bool()) {
        out.use_quarantine = b;
    }
    if let Some(b) = v.get("create_restore_point").and_then(|x| x.as_bool()) {
        out.create_restore_point = b;
    }
    if let Some(b) = v.get("kill_running_processes").and_then(|x| x.as_bool()) {
        out.kill_running_processes = b;
    }
    if let Some(b) = v.get("quiet_uninstall").and_then(|x| x.as_bool()) {
        out.quiet_uninstall = b;
    }
    if let Some(b) = v.get("show_inspector").and_then(|x| x.as_bool()) {
        out.show_inspector = b;
    }
    if let Some(b) = v.get("minimize_to_tray").and_then(|x| x.as_bool()) {
        out.minimize_to_tray = b;
    }
    if let Some(b) = v.get("view_details").and_then(|x| x.as_bool()) {
        out.view_details = b;
    }
    if let Some(b) = v.get("portable_store_tab").and_then(|x| x.as_bool()) {
        out.portable_store_tab = b;
    }
    out
}

pub fn save_settings(s: &AppSettings) {
    let path = settings_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let scan_str = match s.scan_mode {
        ScanMode::Safe => "safe",
        ScanMode::Moderate => "moderate",
        ScanMode::Advanced => "advanced",
    };
    let payload = serde_json::json!({
        "scan_mode": scan_str,
        "use_quarantine": s.use_quarantine,
        "create_restore_point": s.create_restore_point,
        "kill_running_processes": s.kill_running_processes,
        "quiet_uninstall": s.quiet_uninstall,
        "show_inspector": s.show_inspector,
        "minimize_to_tray": s.minimize_to_tray,
        "view_details": s.view_details,
        "portable_store_tab": s.portable_store_tab,
    });
    if let Ok(json_str) = serde_json::to_string_pretty(&payload) {
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, &json_str).is_ok() {
            if fs::rename(&tmp, &path).is_err() {
                let _ = fs::write(&path, json_str);
                let _ = fs::remove_file(&tmp);
            }
        } else {
            let _ = fs::write(&path, json_str);
        }
    }
}

pub fn execute_cleanup(
    app_name: &str,
    files: &[FileLeftover],
    registry: &[RegistryLeftover],
    use_quarantine: bool,
) -> CleanupResult {
    let safe_name: String = app_name
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .take(40)
        .collect();
    let stamp = Local::now().format("%Y%m%d_%H%M%S");
    let base_backup = backups_root_dir().join(format!("{stamp}_{safe_name}"));
    let _ = fs::create_dir_all(&base_backup);

    let mut errors = Vec::new();
    let mut log_lines = vec![
        format!("UnSnail Removal Log - {app_name}"),
        format!("Timestamp: {stamp}"),
        String::new(),
    ];
    let mut reg_deleted = 0usize;
    let mut files_deleted = 0usize;
    let mut files_scheduled_reboot = 0usize;

    let selected_reg: Vec<&RegistryLeftover> = registry.iter().filter(|r| r.selected).collect();
    if !selected_reg.is_empty() {
        let reg_backup_path = base_backup.join("registry_backup.reg");
        if let Err(e) = write_registry_backup(&reg_backup_path, &selected_reg) {
            errors.push(format!("Registry backup warning: {e}"));
        }
        for item in selected_reg {
            if item.value_name.is_none() {
                let lower = item.key_path.to_lowercase();
                if let Some(svc_name) = lower.strip_prefix("system\\currentcontrolset\\services\\") {
                    if !svc_name.contains('\\') {
                        let orig_name = item
                            .key_path
                            .rsplit('\\')
                            .next()
                            .unwrap_or(svc_name);
                        let _ = stop_and_delete_service(orig_name);
                    }
                }
            }
            match delete_registry_item(item) {
                Ok(()) => {
                    reg_deleted += 1;
                    match &item.value_name {
                        Some(v) => log_lines.push(format!("[REG] {}\\{} [{}]", item.hive, item.key_path, v)),
                        None => log_lines.push(format!("[REG] {}\\{}", item.hive, item.key_path)),
                    }
                }
                Err(e) => errors.push(format!("Reg {} \\ {}: {e}", item.hive, item.key_path)),
            }
        }
    }

    let quarantine_dir = base_backup.join("quarantine");
    if use_quarantine {
        let _ = fs::create_dir_all(&quarantine_dir);
    }

    for (idx, item) in files.iter().filter(|f| f.selected).enumerate() {
        if crate::scanner::is_protected_fs_path(&item.path) {
            errors.push(format!("Skipped protected path: {}", item.path.display()));
            continue;
        }
        if !item.path.exists() {
            continue;
        }
        let res = if use_quarantine {
            move_to_quarantine(&item.path, &quarantine_dir, idx)
        } else if item.is_dir {
            fs::remove_dir_all(&item.path)
        } else {
            fs::remove_file(&item.path)
        };

        match res {
            Ok(()) => {
                files_deleted += 1;
                log_lines.push(format!("[FS] {}", item.path.display()));
            }
            Err(e) => {
                let lockers = find_locking_processes(&item.path);
                if schedule_delete_on_reboot(&item.path) {
                    files_scheduled_reboot += 1;
                    log_lines.push(format!("[REBOOT] {}", item.path.display()));
                    if !lockers.is_empty() {
                        errors.push(format!(
                            "Locked by [{}], scheduled for reboot: {}",
                            lockers.join(", "),
                            item.path.display()
                        ));
                    }
                } else {
                    let lock_note = if lockers.is_empty() {
                        String::new()
                    } else {
                        format!(" (locked by: {})", lockers.join(", "))
                    };
                    errors.push(format!("{}: {e}{lock_note}", item.path.display()));
                }
            }
        }
    }

    if !log_lines.is_empty() {
        let _ = fs::write(base_backup.join("removal_log.txt"), log_lines.join("\r\n"));
    }

    CleanupResult {
        files_deleted,
        files_scheduled_reboot,
        reg_deleted,
        backup_dir: base_backup,
        errors,
    }
}

fn move_to_quarantine(src: &Path, quarantine_dir: &Path, idx: usize) -> std::io::Result<()> {
    let leaf = src
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| format!("item_{idx}"));
    let dest = quarantine_dir.join(format!("{idx}_{leaf}"));
    match fs::rename(src, &dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            if src.is_dir() {
                fs::remove_dir_all(src)
            } else {
                fs::remove_file(src)
            }
        }
    }
}

fn schedule_delete_on_reboot(path: &Path) -> bool {
    let wide = to_wide(&path.to_string_lossy());
    unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 }
}

fn find_locking_processes(path: &Path) -> Vec<String> {
    if !path.is_file() {
        return Vec::new();
    }
    let mut session = 0u32;
    let mut key_buf = [0u16; 64];
    unsafe {
        if RmStartSession(&mut session, 0, key_buf.as_mut_ptr()) != 0 {
            return Vec::new();
        }
        let wide_path = to_wide(&path.to_string_lossy());
        let ptrs = [wide_path.as_ptr()];
        let mut names = Vec::new();
        if RmRegisterResources(session, 1, ptrs.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null())
            == 0
        {
            let mut needed = 0u32;
            let mut count = 0u32;
            let mut reason = 0u32;
            let status = RmGetList(
                session,
                &mut needed,
                &mut count,
                std::ptr::null_mut(),
                &mut reason,
            );
            if status == ERROR_MORE_DATA && needed > 0 {
                let mut procs: Vec<RM_PROCESS_INFO> = vec![std::mem::zeroed(); needed as usize];
                count = needed;
                if RmGetList(session, &mut needed, &mut count, procs.as_mut_ptr(), &mut reason) == 0
                {
                    for p in procs.iter().take(count as usize) {
                        let end = p.strAppName.iter().position(|&c| c == 0).unwrap_or(p.strAppName.len());
                        let app_name = String::from_utf16_lossy(&p.strAppName[..end]);
                        if !app_name.is_empty() {
                            names.push(format!("{app_name} (PID {})", p.Process.dwProcessId));
                        }
                    }
                }
            }
        }
        RmEndSession(session);
        names
    }
}

fn delete_registry_item(item: &RegistryLeftover) -> Result<(), String> {
    let hkey = match item.hive.as_str() {
        "HKCU" => HKEY_CURRENT_USER,
        "HKU" => HKEY_USERS,
        _ => HKEY_LOCAL_MACHINE,
    };
    let wow = if item.wow64_32 {
        KEY_WOW64_32KEY
    } else {
        KEY_WOW64_64KEY
    };
    let root = RegKey::predef(hkey);

    if let Some(val_name) = &item.value_name {
        let key = root
            .open_subkey_with_flags(&item.key_path, KEY_WRITE | wow)
            .map_err(|e| e.to_string())?;
        key.delete_value(val_name).map_err(|e| e.to_string())
    } else {
        if let Some((parent_path, leaf)) = item.key_path.rsplit_once('\\') {
            let parent = root
                .open_subkey_with_flags(parent_path, KEY_WRITE | wow)
                .map_err(|e| e.to_string())?;
            parent.delete_subkey_all(leaf).map_err(|e| e.to_string())
        } else {
            Err("Refusing to delete root hive key".to_string())
        }
    }
}

fn write_registry_backup(path: &Path, items: &[&RegistryLeftover]) -> Result<(), String> {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    for item in items {
        let full_hive = match item.hive.as_str() {
            "HKCU" => "HKEY_CURRENT_USER",
            "HKU" => "HKEY_USERS",
            _ => "HKEY_LOCAL_MACHINE",
        };
        let hkey = match item.hive.as_str() {
            "HKCU" => HKEY_CURRENT_USER,
            "HKU" => HKEY_USERS,
            _ => HKEY_LOCAL_MACHINE,
        };
        let wow = if item.wow64_32 {
            KEY_WOW64_32KEY
        } else {
            KEY_WOW64_64KEY
        };
        let Ok(key) = RegKey::predef(hkey).open_subkey_with_flags(&item.key_path, KEY_READ | wow)
        else {
            continue;
        };
        out.push_str(&format!("[{full_hive}\\{}]\r\n", item.key_path));
        if let Some(vn) = &item.value_name {
            if let Ok(rv) = key.get_raw_value(vn) {
                let escaped = escape_reg_str(&rv.to_string());
                out.push_str(&format!("\"{}\"=\"{escaped}\"\r\n", escape_reg_str(vn)));
            }
        } else {
            for (vn, rv) in key.enum_values().flatten() {
                let escaped = escape_reg_str(&rv.to_string());
                out.push_str(&format!("\"{}\"=\"{escaped}\"\r\n", escape_reg_str(&vn)));
            }
        }
        out.push_str("\r\n");
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn escape_reg_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn remove_uninstall_entry(app: &crate::apps::InstalledApp) -> Result<PathBuf, String> {
    let Some((hive_str, sub)) = app.registry_key_path.split_once('\\') else {
        return Err("Invalid registry key path".to_string());
    };
    let wow32 = !app.is_64bit && hive_str == "HKLM";
    let key_path = if wow32 {
        sub.replace("WOW6432Node\\", "")
    } else {
        sub.to_string()
    };
    let item = RegistryLeftover {
        hive: hive_str.to_string(),
        key_path,
        value_name: None,
        value_preview: String::new(),
        confidence: crate::scanner::Confidence::High,
        reason: "Uninstall registration entry".to_string(),
        selected: true,
        wow64_32: wow32,
    };

    let safe_name: String = app
        .name
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .take(40)
        .collect();
    let stamp = Local::now().format("%Y%m%d_%H%M%S");
    let backup_dir = backups_root_dir().join(format!("{stamp}_entry_{safe_name}"));
    let _ = fs::create_dir_all(&backup_dir);
    let reg_backup = backup_dir.join("registry_backup.reg");
    let _ = write_registry_backup(&reg_backup, &[&item]);
    delete_registry_item(&item)?;
    Ok(backup_dir)
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn stop_and_delete_service(service_name: &str) -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err("Unable to open Service Control Manager".to_string());
        }
        let wide_name = to_wide(service_name);
        let svc = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_ALL_ACCESS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Err("Unable to open service".to_string());
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        let ok = DeleteService(svc);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok != 0 {
            Ok(())
        } else {
            Err("DeleteService failed".to_string())
        }
    }
}

pub fn terminate_app_processes(install_dir: Option<&Path>, exe_names: &[String]) -> usize {
    let dir_lower = install_dir
        .map(|p| p.to_string_lossy().to_lowercase())
        .filter(|s| s.len() > 4);
    let my_pid = std::process::id();
    let mut killed = 0usize;

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 && pid != my_pid {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_lowercase();
                    let mut should_kill = exe_names.iter().any(|e| e == &exe_name);

                    if !should_kill {
                        if let Some(target_dir) = &dir_lower {
                            let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                            if !hproc.is_null() {
                                let mut path_buf = [0u16; 1024];
                                let mut size = path_buf.len() as u32;
                                if QueryFullProcessImageNameW(hproc, 0, path_buf.as_mut_ptr(), &mut size) != 0 {
                                    let img_path = String::from_utf16_lossy(&path_buf[..size as usize]).to_lowercase();
                                    if img_path.starts_with(target_dir) {
                                        should_kill = true;
                                    }
                                }
                                CloseHandle(hproc);
                            }
                        }
                    }

                    if should_kill {
                        let hkill = OpenProcess(PROCESS_TERMINATE, 0, pid);
                        if !hkill.is_null() {
                            if TerminateProcess(hkill, 1) != 0 {
                                killed += 1;
                            }
                            CloseHandle(hkill);
                        }
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    killed
}

pub fn create_system_restore_point(description: &str) -> Result<(), String> {
    let safe_desc: String = description
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_' || *c == ':')
        .take(64)
        .collect();
    let script = format!(
        "Checkpoint-Computer -Description '{safe_desc}' -RestorePointType 'APPLICATION_UNINSTALL' -ErrorAction Stop"
    );
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x08000000)
        .status()
        .map_err(|e| format!("Restore point command failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("Windows System Restore is disabled or throttled (24h frequency limit)".to_string())
    }
}
