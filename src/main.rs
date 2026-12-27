#![windows_subsystem = "windows"]

mod apps;
mod cleaner;
mod icons;
mod scanner;
mod seeds;
mod theme;
mod tray;

use apps::{
    enumerate_installed_apps, enumerate_windows_apps, run_modify_command, run_native_uninstaller,
    uninstall_windows_app, InstalledApp, WindowsStoreApp,
};
use cleaner::{
    backups_root_dir, create_system_restore_point, execute_cleanup, is_elevated, is_portable_mode,
    load_settings, relaunch_as_admin, remove_uninstall_entry, save_settings, terminate_app_processes,
    AppSettings, CleanupResult,
};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Key, Layout, Margin, Pos2,
    Rect, RichText, Sense, Stroke, Vec2,
};
use icons::{load_app_icon_image, load_windows_app_icon_image};
use scanner::{run_deep_scan, Confidence, ScanMode, ScanReport};
use seeds::{build_app_seeds, build_custom_seeds, build_windows_app_seeds, AppSeeds};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use tray::TrayHandle;
use theme::{
    anim_time, apply_enterprise_dark_theme, danger_button, default_wgpu_options, ease_in_out_cubic,
    ease_out_cubic, ensure_smooth_drag_hook, fluent_checkbox, group_frame, http_get_https,
    lerp_color, load_logo_texture, load_window_icon, open_external_url, prefers_reduced_motion,
    primary_button, segmented_control, setting_toggle_row, settings_action_row,
    settings_card_frame, settings_hairline, settings_section_header, show_fatal_error,
    toolbar_button, paint_glow_scrollbar, play_startup_logo_splash, ACCENT_BLUE, ACCENT_SUCCESS,
    ACCENT_WARNING, ANIM_FAST, ANIM_MED, ANIM_SLOW, ANIM_VIEW, BG_CHROME, BG_GRID, BG_HEADER,
    BG_HOVER, BG_ROW_ALT, BG_SELECTED, BORDER_CONTROL, BORDER_GRID, SETTINGS_COL_MAX_W, SPACE_LG,
    SPACE_MD, SPACE_SM, SPACE_XL, SPACE_2XL, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};

enum WorkerMsg {
    Progress(String),
    ScanDone {
        app_name: String,
        seeds: AppSeeds,
        report: ScanReport,
        uninstaller_note: Option<String>,
    },
    CleanupDone {
        result: CleanupResult,
        refreshed_apps: Vec<InstalledApp>,
        refreshed_win_apps: Vec<WindowsStoreApp>,
        refreshed_backups: Vec<BackupEntry>,
    },
    BackupDeleted {
        name: String,
        refreshed_backups: Vec<BackupEntry>,
    },
    UpdateReadyToRestart,
    Error(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveModule {
    Uninstaller,
    WindowsApps,
    Leftovers,
    Backups,
    Options,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppViewMode {
    Details,
    Icons,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Name,
    Size,
    Version,
    Arch,
    InstallDate,
    Publisher,
    Location,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftoverView {
    Files,
    Registry,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfidenceFilter {
    All,
    HighOnly,
    HighAndMedium,
}

#[derive(Clone)]
enum ConfirmAction {
    Uninstall(InstalledApp),
    UninstallWindowsApp(WindowsStoreApp),
    ForcedUninstallPrompt,
    RemoveEntry(InstalledApp),
    DeleteLeftovers,
    DeleteBackup(PathBuf, String),
}

struct BackupEntry {
    name: String,
    path: PathBuf,
    has_reg_backup: bool,
    quarantine_count: usize,
    total_bytes: u64,
}

enum UpdateState {
    Checking,
    UpToDate,
    Available {
        version: String,
        url: String,
        asset_url: Option<String>,
    },
    Unavailable,
}

struct RevoApp {
    logo: Option<egui::TextureHandle>,
    app_icons: HashMap<String, egui::TextureHandle>,
    icon_rx: Option<Receiver<(String, egui::ColorImage)>>,
    win_icon_rx: Option<Receiver<(String, egui::ColorImage)>>,
    size_rx: Option<Receiver<(String, u64)>>,
    win_apps_rx: Option<Receiver<Vec<WindowsStoreApp>>>,
    update_rx: Option<Receiver<UpdateState>>,
    update_state: UpdateState,
    update_check_started: Option<std::time::Instant>,
    update_banner_dismissed: bool,
    apps: Vec<InstalledApp>,
    win_apps: Vec<WindowsStoreApp>,
    win_apps_search: String,
    selected_win_app: Option<String>,
    forced_name: String,
    forced_folder: String,
    backups: Vec<BackupEntry>,
    search: String,
    leftover_search: String,
    selected_app_id: Option<String>,
    view_mode: AppViewMode,
    sort_col: SortColumn,
    sort_asc: bool,
    show_inspector: bool,
    scan_mode: ScanMode,
    use_quarantine: bool,
    quiet_uninstall: bool,
    kill_running_processes: bool,
    create_restore_point: bool,
    elevated: bool,
    portable: bool,
    module: ActiveModule,
    last_module_change: f64,
    leftover_view: LeftoverView,
    confidence_filter: ConfidenceFilter,
    busy_label: Option<String>,
    status_line: String,
    rx: Option<Receiver<WorkerMsg>>,
    active_app_name: Option<String>,
    active_seeds: Option<AppSeeds>,
    report: Option<ScanReport>,
    last_cleanup: Option<CleanupResult>,
    confirm_action: Option<ConfirmAction>,
    closing_confirm: Option<ConfirmAction>,
    focus_search_requested: bool,
    minimize_to_tray: bool,
    last_saved_settings: AppSettings,
    force_quit: Arc<AtomicBool>,
    _tray: TrayHandle,
    snail_x: Option<f32>,
    snail_boost: f32,
    snail_last_t: Option<f64>,
}

impl RevoApp {
    fn new(cc: &eframe::CreationContext<'_>, apps: Vec<InstalledApp>) -> Self {
        apply_enterprise_dark_theme(&cc.egui_ctx);
        let logo = load_logo_texture(&cc.egui_ctx);
        let backups = scan_backups();
        let elevated = is_elevated();
        let portable = is_portable_mode();
        let saved = load_settings();
        let status_line = if portable {
            "Ready (Portable mode)".to_string()
        } else {
            "Ready".to_string()
        };
        let force_quit = Arc::new(AtomicBool::new(false));
        let tray = TrayHandle::spawn(cc.egui_ctx.clone(), Arc::clone(&force_quit));
        let mut app = Self {
            logo,
            app_icons: HashMap::new(),
            icon_rx: None,
            win_icon_rx: None,
            size_rx: None,
            win_apps_rx: None,
            update_rx: None,
            update_state: UpdateState::Checking,
            update_check_started: None,
            update_banner_dismissed: false,
            apps,
            win_apps: Vec::new(),
            win_apps_search: String::new(),
            selected_win_app: None,
            forced_name: String::new(),
            forced_folder: String::new(),
            backups,
            search: String::new(),
            leftover_search: String::new(),
            selected_app_id: None,
            view_mode: if saved.view_details {
                AppViewMode::Details
            } else {
                AppViewMode::Icons
            },
            sort_col: SortColumn::Name,
            sort_asc: true,
            show_inspector: saved.show_inspector,
            scan_mode: saved.scan_mode,
            use_quarantine: saved.use_quarantine,
            quiet_uninstall: saved.quiet_uninstall,
            kill_running_processes: saved.kill_running_processes,
            create_restore_point: saved.create_restore_point,
            elevated,
            portable,
            module: ActiveModule::Uninstaller,
            last_module_change: -10.0,
            leftover_view: LeftoverView::Files,
            confidence_filter: ConfidenceFilter::All,
            busy_label: None,
            status_line,
            rx: None,
            active_app_name: None,
            active_seeds: None,
            report: None,
            last_cleanup: None,
            confirm_action: None,
            closing_confirm: None,
            focus_search_requested: false,
            minimize_to_tray: saved.minimize_to_tray,
            last_saved_settings: saved,
            force_quit,
            _tray: tray,
            snail_x: None,
            snail_boost: 0.0,
            snail_last_t: None,
        };
        app.spawn_icon_loader();
        app.spawn_size_loader();
        app.spawn_win_apps_loader();
        app.spawn_update_check();
        app
    }

    fn spawn_win_apps_loader(&mut self) {
        let (tx, rx) = mpsc::channel();
        self.win_apps_rx = Some(rx);
        thread::spawn(move || {
            let list = enumerate_windows_apps();
            let _ = tx.send(list);
        });
    }

    fn poll_win_apps(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.win_apps_rx {
            if let Ok(list) = rx.try_recv() {
                self.win_apps = list;
                self.win_apps_rx = None;
                self.spawn_win_icon_loader();
                ctx.request_repaint();
            }
        }
    }

    fn spawn_win_icon_loader(&mut self) {
        let win_apps = self.win_apps.clone();
        if win_apps.is_empty() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.win_icon_rx = Some(rx);
        thread::spawn(move || {
            for wa in win_apps {
                if let Some(img) = load_windows_app_icon_image(&wa) {
                    if tx.send((format!("winapp:{}", wa.full_name), img)).is_err() {
                        return;
                    }
                }
            }
        });
    }

    fn spawn_size_loader(&mut self) {
        let apps = self.apps.clone();
        if apps.is_empty() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.size_rx = Some(rx);
        thread::spawn(move || {
            use rayon::prelude::*;
            let index = apps::AppDataIndex::scan();
            if let Ok(pool) = rayon::ThreadPoolBuilder::new().num_threads(2).build() {
                pool.install(|| {
                    apps.into_par_iter().for_each(|app| {
                        let kb = apps::calculate_app_disk_size_kb(&app, &index);
                        if kb > app.estimated_size_kb {
                            let _ = tx.send((app.id, kb));
                        }
                    });
                });
            }
        });
    }

    fn poll_sizes(&mut self, ctx: &egui::Context) {
        let mut disconnected = false;
        let mut updated = false;
        if let Some(rx) = &self.size_rx {
            loop {
                match rx.try_recv() {
                    Ok((id, kb)) => {
                        if let Some(app) = self.apps.iter_mut().find(|a| a.id == id) {
                            if kb > app.estimated_size_kb {
                                app.estimated_size_kb = kb;
                                updated = true;
                            }
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.size_rx = None;
        }
        if updated {
            ctx.request_repaint();
        }
    }

    fn spawn_update_check(&mut self) {
        let (tx, rx) = mpsc::channel();
        self.update_rx = Some(rx);
        self.update_state = UpdateState::Checking;
        self.update_check_started = Some(std::time::Instant::now());
        self.update_banner_dismissed = false;
        thread::spawn(move || {
            let state = check_github_latest_release();
            let _ = tx.send(state);
        });
    }

    fn start_delete_backup(&mut self, path: PathBuf, name: String) {
        if self.busy_label.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.busy_label = Some(format!("Deleting backup {name}..."));
        self.status_line = self.busy_label.clone().unwrap_or_default();

        thread::spawn(move || {
            let _ = fs::remove_dir_all(&path);
            let refreshed_backups = scan_backups();
            let _ = tx.send(WorkerMsg::BackupDeleted {
                name,
                refreshed_backups,
            });
        });
    }

    fn start_self_update(&mut self, version: String, asset_url: String) {
        if self.busy_label.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.busy_label = Some(format!("Downloading UnSnail v{version} from GitHub..."));
        self.status_line = self.busy_label.clone().unwrap_or_default();

        thread::spawn(move || match download_and_apply_update(&asset_url) {
            Ok(()) => {
                let _ = tx.send(WorkerMsg::UpdateReadyToRestart);
            }
            Err(e) => {
                let _ = tx.send(WorkerMsg::Error(e));
            }
        });
    }

    fn poll_update_check(&mut self, ctx: &egui::Context) {
        let mut expired = false;
        if let Some(rx) = &self.update_rx {
            match rx.try_recv() {
                Ok(state) => {
                    self.update_state = state;
                    self.update_rx = None;
                    self.update_check_started = None;
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    if matches!(self.update_state, UpdateState::Checking) {
                        self.update_state = UpdateState::Unavailable;
                    }
                    self.update_rx = None;
                    self.update_check_started = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    if let Some(started) = self.update_check_started {
                        if started.elapsed() >= std::time::Duration::from_secs(10) {
                            expired = true;
                        } else {
                            ctx.request_repaint_after(std::time::Duration::from_millis(250));
                        }
                    }
                }
            }
        }
        if expired {
            if matches!(self.update_state, UpdateState::Checking) {
                self.update_state = UpdateState::Unavailable;
            }
            self.update_rx = None;
            self.update_check_started = None;
            ctx.request_repaint();
        }
    }

    fn selected_app(&self) -> Option<&InstalledApp> {
        let id = self.selected_app_id.as_ref()?;
        self.apps.iter().find(|a| &a.id == id)
    }

    fn switch_module(&mut self, ctx: &egui::Context, next: ActiveModule) {
        if self.module != next {
            self.module = next;
            self.last_module_change = ctx.input(|i| i.time);
            ctx.request_repaint();
        }
    }

    fn spawn_icon_loader(&mut self) {
        let apps = self.apps.clone();
        let (tx, rx) = mpsc::channel();
        self.icon_rx = Some(rx);
        thread::spawn(move || {
            for app in apps {
                if let Some(img) = load_app_icon_image(&app) {
                    if tx.send((app.id, img)).is_err() {
                        return;
                    }
                }
            }
        });
    }

    fn poll_icons(&mut self, ctx: &egui::Context) {
        let mut disconnected = false;
        let mut loaded = 0usize;
        if let Some(rx) = &self.icon_rx {
            while loaded < 6 {
                match rx.try_recv() {
                    Ok((id, img)) => {
                        let tex = ctx.load_texture(
                            format!("app_icon_{id}"),
                            img,
                            egui::TextureOptions::LINEAR,
                        );
                        self.app_icons.insert(id, tex);
                        loaded += 1;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.icon_rx = None;
        }
        let mut win_disc = false;
        if let Some(rx) = &self.win_icon_rx {
            while loaded < 10 {
                match rx.try_recv() {
                    Ok((id, img)) => {
                        let tex = ctx.load_texture(
                            format!("app_icon_{id}"),
                            img,
                            egui::TextureOptions::LINEAR,
                        );
                        self.app_icons.insert(id, tex);
                        loaded += 1;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        win_disc = true;
                        break;
                    }
                }
            }
        }
        if win_disc {
            self.win_icon_rx = None;
        }
        if loaded > 0 {
            ctx.request_repaint();
        }
    }

    fn refresh_apps(&mut self) {
        self.apps = enumerate_installed_apps();
        self.win_apps = enumerate_windows_apps();
        self.app_icons.clear();
        self.spawn_icon_loader();
        self.spawn_win_icon_loader();
        self.spawn_size_loader();
        self.status_line = format!("Refreshed {} desktop apps and {} Windows apps", self.apps.len(), self.win_apps.len());
    }

    fn selected_win_app_ref(&self) -> Option<&WindowsStoreApp> {
        let id = self.selected_win_app.as_ref()?;
        self.win_apps.iter().find(|a| &a.full_name == id)
    }

    fn current_settings(&self) -> AppSettings {
        AppSettings {
            scan_mode: self.scan_mode,
            use_quarantine: self.use_quarantine,
            create_restore_point: self.create_restore_point,
            kill_running_processes: self.kill_running_processes,
            quiet_uninstall: self.quiet_uninstall,
            show_inspector: self.show_inspector,
            minimize_to_tray: self.minimize_to_tray,
            view_details: self.view_mode == AppViewMode::Details,
            portable_store_tab: self.last_saved_settings.portable_store_tab,
        }
    }

    fn sync_settings(&mut self) {
        let cur = self.current_settings();
        if cur != self.last_saved_settings {
            save_settings(&cur);
            self.last_saved_settings = cur;
        }
    }

    fn start_custom_scan(&mut self, name: String, folder: String) {
        let mode = self.scan_mode;
        let kill_procs = self.kill_running_processes;
        let label = if !name.trim().is_empty() {
            name.trim().to_string()
        } else {
            folder.trim().to_string()
        };
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.last_cleanup = None;
        self.busy_label = Some(format!("Forced scanning leftovers for {label}..."));
        self.status_line = self.busy_label.clone().unwrap_or_default();

        thread::spawn(move || {
            let seeds = build_custom_seeds(&name, &folder);
            if kill_procs {
                let _ = terminate_app_processes(seeds.install_location.as_deref(), &seeds.exe_names);
            }
            let report = run_deep_scan(&seeds, mode);
            let _ = tx.send(WorkerMsg::ScanDone {
                app_name: label,
                seeds,
                report,
                uninstaller_note: None,
            });
        });
    }

    fn start_win_app_scan(&mut self, app: WindowsStoreApp, run_uninstall: bool) {
        let mode = self.scan_mode;
        let kill_procs = self.kill_running_processes;
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.last_cleanup = None;
        self.busy_label = Some(if run_uninstall {
            format!("Removing Windows App {}...", app.display_name)
        } else {
            format!("Scanning leftovers for {}...", app.display_name)
        });
        self.status_line = self.busy_label.clone().unwrap_or_default();

        thread::spawn(move || {
            let seeds = build_windows_app_seeds(&app);
            if kill_procs {
                let _ = terminate_app_processes(seeds.install_location.as_deref(), &seeds.exe_names);
            }
            let mut note = None;
            if run_uninstall {
                let _ = tx.send(WorkerMsg::Progress(format!(
                    "Removing AppX package {}...",
                    app.display_name
                )));
                match uninstall_windows_app(&app) {
                    Ok(code) => note = Some(format!("Remove-AppxPackage exited ({code})")),
                    Err(e) => {
                        let _ = tx.send(WorkerMsg::Error(e));
                        return;
                    }
                }
            }
            let _ = tx.send(WorkerMsg::Progress(format!(
                "Scanning leftovers for {}...",
                app.display_name
            )));
            let report = run_deep_scan(&seeds, mode);
            let _ = tx.send(WorkerMsg::ScanDone {
                app_name: app.display_name,
                seeds,
                report,
                uninstaller_note: note,
            });
        });
    }

    fn refresh_backups(&mut self) {
        self.backups = scan_backups();
    }

    fn start_scan(&mut self, app: InstalledApp, run_uninstaller: bool) {
        let mode = self.scan_mode;
        let quiet = self.quiet_uninstall;
        let kill_procs = self.kill_running_processes;
        let make_srp = self.create_restore_point && run_uninstaller;
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.last_cleanup = None;
        self.busy_label = Some(if run_uninstaller {
            format!("Uninstalling and scanning leftovers for {}...", app.name)
        } else {
            format!("Scanning filesystem and registry leftovers for {}...", app.name)
        });
        self.status_line = self.busy_label.clone().unwrap_or_default();

        thread::spawn(move || {
            let app_seeds = build_app_seeds(&app);
            let mut notes = Vec::new();
            if make_srp {
                let _ = tx.send(WorkerMsg::Progress(format!(
                    "Creating System Restore Point before uninstalling {}...",
                    app.name
                )));
                match create_system_restore_point(&format!("UnSnail: {}", app.name)) {
                    Ok(()) => notes.push("Restore point created".to_string()),
                    Err(_) => notes.push("Restore point skipped".to_string()),
                }
            }
            if kill_procs {
                let _ = terminate_app_processes(
                    app_seeds.install_location.as_deref(),
                    &app_seeds.exe_names,
                );
            }
            if run_uninstaller {
                let _ = tx.send(WorkerMsg::Progress(format!(
                    "Running built-in uninstaller for {}...",
                    app.name
                )));
                match run_native_uninstaller(&app, quiet) {
                    Ok(code) => {
                        notes.push(format!("Uninstaller exited ({code})"));
                    }
                    Err(e) => {
                        let _ = tx.send(WorkerMsg::Error(e));
                        return;
                    }
                }
            }
            let _ = tx.send(WorkerMsg::Progress(format!(
                "Scanning registry and filesystem leftovers for {}...",
                app.name
            )));
            let report = run_deep_scan(&app_seeds, mode);
            let uninstaller_note = if notes.is_empty() {
                None
            } else {
                Some(notes.join(" · "))
            };
            let _ = tx.send(WorkerMsg::ScanDone {
                app_name: app.name,
                seeds: app_seeds,
                report,
                uninstaller_note,
            });
        });
    }

    fn start_cleanup(&mut self) {
        let Some(report) = &self.report else {
            return;
        };
        let app_name = self
            .active_app_name
            .clone()
            .unwrap_or_else(|| "application".to_string());
        let files = report.files.clone();
        let registry = report.registry.clone();
        let quarantine = self.use_quarantine;
        let kill_procs = self.kill_running_processes;
        let seeds_for_worker = self.active_seeds.clone();
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.busy_label = Some(format!("Removing selected leftovers for {app_name}..."));
        self.status_line = self.busy_label.clone().unwrap_or_default();

        thread::spawn(move || {
            if kill_procs {
                if let Some(seeds) = &seeds_for_worker {
                    let _ = terminate_app_processes(
                        seeds.install_location.as_deref(),
                        &seeds.exe_names,
                    );
                }
            }
            let result = execute_cleanup(&app_name, &files, &registry, quarantine);
            let refreshed_apps = enumerate_installed_apps();
            let refreshed_win_apps = enumerate_windows_apps();
            let refreshed_backups = scan_backups();
            let _ = tx.send(WorkerMsg::CleanupDone {
                result,
                refreshed_apps,
                refreshed_win_apps,
                refreshed_backups,
            });
        });
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        let mut finished = false;
        let mut switch_to_leftovers = false;
        if let Some(rx) = &self.rx {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    WorkerMsg::Progress(label) => {
                        self.busy_label = Some(label.clone());
                        self.status_line = label;
                    }
                    WorkerMsg::ScanDone {
                        app_name,
                        seeds,
                        report,
                        uninstaller_note,
                    } => {
                        finished = true;
                        let note = uninstaller_note
                            .map(|n| format!("{n}  ·  "))
                            .unwrap_or_default();
                        self.status_line = format!(
                            "{note}{} files and {} registry items found",
                            report.files.len(),
                            report.registry.len(),
                        );
                        self.active_app_name = Some(app_name);
                        self.active_seeds = Some(seeds);
                        self.report = Some(report);
                        switch_to_leftovers = true;
                    }
                    WorkerMsg::CleanupDone {
                        result,
                        refreshed_apps,
                        refreshed_win_apps,
                        refreshed_backups,
                    } => {
                        finished = true;
                        self.status_line = format!(
                            "Removed {} files ({} scheduled on reboot) and {} registry entries",
                            result.files_deleted, result.files_scheduled_reboot, result.reg_deleted
                        );
                        self.last_cleanup = Some(result);
                        self.apps = refreshed_apps;
                        self.win_apps = refreshed_win_apps;
                        self.backups = refreshed_backups;
                        self.report = None;
                        self.active_app_name = None;
                        self.active_seeds = None;
                        self.module = ActiveModule::Uninstaller;
                        self.last_module_change = ctx.input(|i| i.time);
                        ctx.request_repaint();
                    }
                    WorkerMsg::BackupDeleted {
                        name,
                        refreshed_backups,
                    } => {
                        finished = true;
                        self.backups = refreshed_backups;
                        self.status_line = format!("Deleted backup {name}");
                    }
                    WorkerMsg::UpdateReadyToRestart => {
                        std::process::exit(0);
                    }
                    WorkerMsg::Error(err) => {
                        finished = true;
                        self.status_line = format!("Error: {err}");
                    }
                }
            }
            if finished {
                self.rx = None;
                self.busy_label = None;
            } else {
                ctx.request_repaint();
            }
        }
        if switch_to_leftovers {
            self.switch_module(ctx, ActiveModule::Leftovers);
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        ctx.input(|i| {
            if i.modifiers.ctrl && i.key_pressed(Key::F) {
                self.focus_search_requested = true;
            }
            if i.key_pressed(Key::F5) && self.busy_label.is_none() {
                self.refresh_apps();
                self.refresh_backups();
            }
            if i.key_pressed(Key::Escape) {
                if self.confirm_action.is_some() {
                    self.confirm_action = None;
                } else if !self.search.is_empty() && self.module == ActiveModule::Uninstaller {
                    self.search.clear();
                }
            }
        });
    }
}

impl eframe::App for RevoApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ensure_smooth_drag_hook();
        if ctx.input(|i| i.viewport().close_requested())
            && self.minimize_to_tray
            && !self.force_quit.load(Ordering::SeqCst)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        self.poll_worker(ctx);
        self.poll_icons(ctx);
        self.poll_sizes(ctx);
        self.poll_win_apps(ctx);
        self.poll_update_check(ctx);
        self.handle_shortcuts(ctx);

        egui::TopBottomPanel::top("command_toolbar")
            .exact_height(48.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_CHROME)
                    .stroke(Stroke::new(1.0_f32, BORDER_GRID))
                    .inner_margin(Margin::symmetric(14, 8)),
            )
            .show(ctx, |ui| {
                self.render_command_toolbar(ui);
            });

        if !self.update_banner_dismissed {
            if let UpdateState::Available { version, url, asset_url } = &self.update_state {
                let ver_text = version.clone();
                let open_url = url.clone();
                let dl_asset = asset_url.clone();
                let mut dismiss = false;
                let mut trigger_install = false;
                egui::TopBottomPanel::top("update_banner")
                    .exact_height(34.0)
                    .show_separator_line(false)
                    .frame(
                        egui::Frame::new()
                            .fill(Color32::from_rgb(36, 24, 62))
                            .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
                            .inner_margin(Margin::symmetric(14, 0)),
                    )
                    .show(ctx, |ui| {
                        ui.horizontal_centered(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Update available: UnSnail v{ver_text} is out (current: v{}).",
                                    env!("CARGO_PKG_VERSION")
                                ))
                                .size(12.0)
                                .color(TEXT_PRIMARY),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(toolbar_button("Dismiss"))
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    dismiss = true;
                                }
                                if ui
                                    .add(toolbar_button("Release Notes"))
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    open_external_url(&open_url);
                                }
                                let btn_label = if dl_asset.is_some() {
                                    "Install Update"
                                } else {
                                    "Download Update"
                                };
                                if ui
                                    .add_enabled(self.busy_label.is_none(), primary_button(btn_label))
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    if dl_asset.is_some() {
                                        trigger_install = true;
                                    } else {
                                        open_external_url(&open_url);
                                    }
                                }
                            });
                        });
                    });
                if dismiss {
                    self.update_banner_dismissed = true;
                }
                if trigger_install {
                    if let Some(asset) = dl_asset {
                        self.start_self_update(ver_text, asset);
                    }
                }
            }
        }

        egui::TopBottomPanel::bottom("status_bar")
            .exact_height(30.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(BG_CHROME)
                    .stroke(Stroke::NONE)
                    .inner_margin(Margin::symmetric(14, 0)),
            )
            .show(ctx, |ui| {
                self.render_status_bar(ui);
            });

        let inspector_open = self.module == ActiveModule::Uninstaller && self.show_inspector;
        let inspector_t = ctx.animate_bool_with_time(
            egui::Id::new("inspector_drawer_anim"),
            inspector_open,
            anim_time(ANIM_MED),
        );
        if inspector_t > 0.02 {
            let eased_insp = if inspector_open {
                ease_out_cubic(inspector_t)
            } else {
                ease_in_out_cubic(inspector_t)
            };
            let drawer_w = (300.0 * eased_insp).max(1.0);
            egui::SidePanel::right("details_inspector")
                .exact_width(drawer_w)
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(BG_CHROME)
                        .stroke(Stroke::new(1.0_f32, BORDER_GRID))
                        .inner_margin(Margin::same(12)),
                )
                .show(ctx, |ui| {
                    ui.set_opacity(eased_insp);
                    if inspector_t > 0.25 {
                        self.render_inspector(ui);
                    }
                });
        }

        let eased_view = if prefers_reduced_motion() {
            1.0
        } else {
            let now = ctx.input(|i| i.time);
            let view_t = ((now - self.last_module_change) / ANIM_VIEW).clamp(0.0, 1.0) as f32;
            if view_t < 1.0 {
                ctx.request_repaint();
            }
            ease_out_cubic(view_t)
        };

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_GRID).inner_margin(Margin::ZERO))
            .show(ctx, |ui| {
                ui.set_opacity(eased_view);
                if eased_view < 0.999 {
                    ui.add_space((1.0 - eased_view) * 6.0);
                }
                match self.module {
                    ActiveModule::Uninstaller => self.render_uninstaller(ui),
                    ActiveModule::WindowsApps => self.render_windows_apps(ui),
                    ActiveModule::Leftovers => self.render_leftovers(ui),
                    ActiveModule::Backups => self.render_backups(ui),
                    ActiveModule::Options => self.render_options(ui),
                }
            });

        self.render_confirm_modal(ctx);
        self.sync_settings();
    }
}

impl RevoApp {
    fn render_command_toolbar(&mut self, ui: &mut egui::Ui) {
        let selected_app = self.selected_app().cloned();
        let can_act = selected_app.is_some() && self.busy_label.is_none();

        ui.horizontal_centered(|ui| {
            if let Some(tex) = &self.logo {
                let img = egui::Image::new(tex)
                    .fit_to_exact_size(Vec2::splat(28.0))
                    .corner_radius(CornerRadius::same(4));
                ui.add(img);
            }
            ui.label(RichText::new("UnSnail").size(14.5).strong().color(TEXT_PRIMARY));
            ui.add_space(6.0);
            toolbar_divider(ui);
            ui.add_space(4.0);

            let leftover_count = self
                .report
                .as_ref()
                .map(|r| r.files.len() + r.registry.len())
                .unwrap_or(0);
            let leftover_title = if leftover_count > 0 {
                format!("Leftovers ({leftover_count})")
            } else {
                "Leftovers".to_string()
            };

            let mut active_tab_rect: Option<Rect> = None;

            let r1 = ribbon_tab(ui, "Uninstaller", self.module == ActiveModule::Uninstaller);
            if self.module == ActiveModule::Uninstaller {
                active_tab_rect = Some(r1.rect);
            }
            if r1.clicked() {
                self.switch_module(ui.ctx(), ActiveModule::Uninstaller);
            }

            let rw = ribbon_tab(ui, "Windows Apps", self.module == ActiveModule::WindowsApps);
            if self.module == ActiveModule::WindowsApps {
                active_tab_rect = Some(rw.rect);
            }
            if rw.clicked() {
                self.switch_module(ui.ctx(), ActiveModule::WindowsApps);
            }

            let r2 = ribbon_tab(ui, &leftover_title, self.module == ActiveModule::Leftovers);
            if self.module == ActiveModule::Leftovers {
                active_tab_rect = Some(r2.rect);
            }
            if r2.clicked() {
                self.switch_module(ui.ctx(), ActiveModule::Leftovers);
            }

            let r3 = ribbon_tab(ui, "Backup Manager", self.module == ActiveModule::Backups);
            if self.module == ActiveModule::Backups {
                active_tab_rect = Some(r3.rect);
            }
            if r3.clicked() {
                self.refresh_backups();
                self.switch_module(ui.ctx(), ActiveModule::Backups);
            }

            let r5 = ribbon_tab(ui, "Options", self.module == ActiveModule::Options);
            if self.module == ActiveModule::Options {
                active_tab_rect = Some(r5.rect);
            }
            if r5.clicked() {
                self.switch_module(ui.ctx(), ActiveModule::Options);
            }

            if let Some(target_rect) = active_tab_rect {
                let anim_x = ui.ctx().animate_value_with_time(
                    egui::Id::new("ribbon_ind_x"),
                    target_rect.left() + 4.0,
                    anim_time(ANIM_MED),
                );
                let anim_w = ui.ctx().animate_value_with_time(
                    egui::Id::new("ribbon_ind_w"),
                    (target_rect.width() - 8.0).max(8.0),
                    anim_time(ANIM_MED),
                );
                let underline = Rect::from_min_size(
                    Pos2::new(anim_x, target_rect.bottom() - 2.0),
                    Vec2::new(anim_w, 2.0),
                );
                ui.painter().rect_filled(underline, CornerRadius::same(1), ACCENT_BLUE);
            }

            if self.module == ActiveModule::Uninstaller {
                ui.add_space(6.0);
                toolbar_divider(ui);
                ui.add_space(4.0);

                if ui
                    .add_enabled(can_act, primary_button("Uninstall"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    if let Some(app) = selected_app.clone() {
                        self.confirm_action = Some(ConfirmAction::Uninstall(app));
                    }
                }
                if ui
                    .add_enabled(can_act, toolbar_button("Forced Scan"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    if let Some(app) = selected_app {
                        self.start_scan(app, false);
                    }
                }
                if ui
                    .add_enabled(self.busy_label.is_none(), toolbar_button("Forced Uninstall"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    self.confirm_action = Some(ConfirmAction::ForcedUninstallPrompt);
                }
                if ui
                    .add_enabled(self.busy_label.is_none(), toolbar_button("Refresh"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    self.refresh_apps();
                }
            } else if self.module == ActiveModule::WindowsApps {
                let sel_win = self.selected_win_app_ref().cloned();
                let can_win = sel_win.is_some() && self.busy_label.is_none();
                ui.add_space(6.0);
                toolbar_divider(ui);
                ui.add_space(4.0);
                if ui
                    .add_enabled(can_win, primary_button("Uninstall"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    if let Some(wa) = sel_win.clone() {
                        self.confirm_action = Some(ConfirmAction::UninstallWindowsApp(wa));
                    }
                }
                if ui
                    .add_enabled(can_win, toolbar_button("Forced Scan"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    if let Some(wa) = sel_win {
                        self.start_win_app_scan(wa, false);
                    }
                }
                if ui
                    .add_enabled(self.busy_label.is_none(), toolbar_button("Refresh"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    self.refresh_apps();
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !self.elevated {
                    if ui
                        .add(toolbar_button("Run as Administrator"))
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        match relaunch_as_admin() {
                            Ok(()) => std::process::exit(0),
                            Err(e) => self.status_line = e,
                        }
                    }
                }
                if self.module == ActiveModule::Uninstaller {
                    if ui
                        .add(toolbar_button("Properties").active(self.show_inspector))
                        .clicked()
                    {
                        self.show_inspector = !self.show_inspector;
                    }
                }
            });
        });
    }

    fn render_status_bar(&mut self, ui: &mut egui::Ui) {
        let full_rect = ui.max_rect();
        let top_y = full_rect.top();
        ui.painter().hline(
            (full_rect.left() - 14.0)..=(full_rect.right() + 14.0),
            top_y,
            Stroke::new(1.0_f32, BORDER_GRID),
        );

        if self.busy_label.is_some() {
            let t = (ui.ctx().input(|i| i.time) * 0.85).fract() as f32;
            let bar_total = full_rect.width() + 28.0;
            let bar_w = (bar_total * 0.24).clamp(110.0, 260.0);
            let start_x = (full_rect.left() - 14.0) - bar_w + (bar_total + bar_w) * t;
            let beam = Rect::from_min_size(Pos2::new(start_x, top_y), Vec2::new(bar_w, 2.0));
            ui.painter().rect_filled(beam, CornerRadius::ZERO, ACCENT_BLUE);
            ui.ctx().request_repaint();
        }

        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            let total_kb: u64 = self.apps.iter().map(|a| a.estimated_size_kb).sum();
            let mode_str = match self.scan_mode {
                ScanMode::Safe => "Safe",
                ScanMode::Moderate => "Moderate",
                ScanMode::Advanced => "Advanced",
            };

            ui.label(
                RichText::new(format!("{} apps", self.apps.len()))
                    .size(11.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            status_divider(ui);
            ui.label(
                RichText::new(format_kb(total_kb))
                    .monospace()
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
            status_divider(ui);
            ui.label(
                RichText::new(format!("Mode: {mode_str}"))
                    .size(11.5)
                    .color(TEXT_MUTED),
            );
            status_divider(ui);

            let status_col = if self.busy_label.is_some() {
                TEXT_PRIMARY
            } else {
                TEXT_SECONDARY
            };
            ui.label(RichText::new(&self.status_line).size(11.5).color(status_col));

            let show_checking = matches!(self.update_state, UpdateState::Checking)
                && self
                    .update_check_started
                    .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(10));
            let avail_upd = match &self.update_state {
                UpdateState::Available { version, url, asset_url } => {
                    Some((version.clone(), url.clone(), asset_url.clone()))
                }
                _ => None,
            };
            let right_reserve = if show_checking {
                148.0
            } else if avail_upd.is_some() {
                138.0
            } else {
                54.0
            } + if self.portable { 62.0 } else { 0.0 };
            let lane_w = (ui.available_width() - right_reserve - 8.0).max(0.0);
            if lane_w > 64.0 {
                let (lane_rect, _) = ui.allocate_exact_size(Vec2::new(lane_w, 24.0), Sense::hover());
                self.render_footer_snail(ui, full_rect, lane_rect);
            }

            let mut footer_open_url: Option<String> = None;
            let mut footer_install: Option<(String, String)> = None;
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                if show_checking {
                    ui.label(
                        RichText::new("Checking for updates...")
                            .size(11.0)
                            .color(TEXT_SECONDARY),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .monospace()
                            .size(11.0)
                            .color(TEXT_MUTED),
                    );
                    if let Some((ver, url, asset)) = avail_upd {
                        if ui
                            .link(
                                RichText::new(format!("Update v{ver}"))
                                    .size(11.0)
                                    .color(ACCENT_BLUE),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            if let Some(a) = asset {
                                footer_install = Some((ver, a));
                            } else {
                                footer_open_url = Some(url);
                            }
                        }
                    }
                }
                if self.portable {
                    ui.label(RichText::new("Portable").monospace().size(11.0).color(ACCENT_BLUE));
                }
            });
            if let Some((ver, asset)) = footer_install {
                self.start_self_update(ver, asset);
            } else if let Some(url) = footer_open_url {
                open_external_url(&url);
            }
        });
    }

    fn render_footer_snail(&mut self, ui: &mut egui::Ui, full_rect: Rect, lane_rect: Rect) {
        let now = ui.ctx().input(|i| i.time);
        let dt = match self.snail_last_t {
            Some(prev) => ((now - prev) as f32).clamp(0.0, 0.05),
            None => 0.0,
        };
        self.snail_last_t = Some(now);

        let snail_w = 34.0_f32;
        let snail_h = 20.0_f32;
        let lane_start = lane_rect.left() - full_rect.left();
        let lane_end = lane_rect.right() - full_rect.left();

        let sx_cur = *self.snail_x.get_or_insert(lane_start + 16.0);
        let sx_preview = if prefers_reduced_motion() {
            lane_rect.center().x - snail_w * 0.5
        } else {
            full_rect.left() + sx_cur
        };

        let sy = lane_rect.bottom() - snail_h - 1.0;
        let snail_hit = Rect::from_min_size(Pos2::new(sx_preview, sy), Vec2::new(snail_w, snail_h))
            .intersect(lane_rect);
        let hovered = if snail_hit.is_positive() {
            let snail_resp = ui
                .interact(snail_hit, ui.id().with("footer_snail"), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            if snail_resp.clicked() {
                self.snail_boost = 140.0;
            }
            snail_resp.hovered()
        } else {
            false
        };
        let paused = hovered || prefers_reduced_motion();

        let mut next_x = sx_cur;
        if !paused {
            self.snail_boost = (self.snail_boost - 180.0 * dt).max(0.0);
            next_x += (28.0 + self.snail_boost) * dt;
            if next_x > lane_end + 8.0 {
                next_x = lane_start - snail_w;
            }
            self.snail_x = Some(next_x);
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(16));
        }

        let sx = if prefers_reduced_motion() {
            lane_rect.center().x - snail_w * 0.5
        } else {
            full_rect.left() + next_x
        };
        let p = ui.painter().with_clip_rect(lane_rect);

        let trail_end = (sx + 10.0).min(lane_rect.right());
        let trail_start = (trail_end - 110.0).max(lane_rect.left());
        if trail_end > trail_start + 1.0 {
            let steps = 8usize;
            for i in 0..steps {
                let f0 = i as f32 / steps as f32;
                let f1 = (i + 1) as f32 / steps as f32;
                let x0 = egui::lerp(trail_start..=trail_end, f0);
                let x1 = egui::lerp(trail_start..=trail_end, f1);
                let a = (140.0 * f1 * f1).round() as u8;
                p.line_segment(
                    [Pos2::new(x0, lane_rect.bottom() - 2.0), Pos2::new(x1, lane_rect.bottom() - 2.0)],
                    Stroke::new(2.0_f32, Color32::from_rgba_unmultiplied(124, 58, 237, a)),
                );
            }
        }

        let phase = if prefers_reduced_motion() {
            0.0_f32
        } else {
            (now * std::f64::consts::TAU / 1.15) as f32
        };
        let ant_phase = if prefers_reduced_motion() {
            0.0_f32
        } else {
            (now * std::f64::consts::TAU / 1.6) as f32
        };
        let shell_bob = -0.7 * (0.5 - 0.5 * phase.cos());
        let foot_stretch = 1.0 + 0.05 * (0.5 - 0.5 * phase.cos());
        let ant_sway = 1.1 * ant_phase.sin();

        let body_col = Color32::from_rgb(167, 139, 250);
        let tip_col = Color32::from_rgb(196, 181, 253);
        let shell_col = ACCENT_BLUE;
        let spiral_col = Color32::from_rgb(237, 233, 254);

        let pt = |u: f32, v: f32| -> Pos2 {
            Pos2::new(sx + (u / 64.0) * snail_w, sy + (v / 36.0) * snail_h)
        };
        let pt_body = |u: f32, v: f32| -> Pos2 {
            let cu = 28.0 + (u - 28.0) * foot_stretch;
            Pos2::new(sx + (cu / 64.0) * snail_w, sy + (v / 36.0) * snail_h)
        };

        let foot_rect = Rect::from_min_max(pt_body(8.0, 26.0), pt_body(50.5, 31.5));
        p.rect_filled(foot_rect, CornerRadius::same(4), body_col);
        p.line_segment(
            [pt_body(35.0, 28.0), pt_body(49.5, 24.8)],
            Stroke::new(4.2_f32, body_col),
        );

        let head = pt_body(50.0, 24.6);
        p.circle_filled(head, 3.0, body_col);
        p.circle_filled(pt_body(51.0, 24.0), 0.85, Color32::from_rgb(20, 20, 22));

        let ant1_a = pt_body(49.0, 22.0);
        let ant1_b = Pos2::new(pt(53.5, 14.0).x + ant_sway, pt(53.5, 14.0).y);
        p.line_segment([ant1_a, ant1_b], Stroke::new(1.2_f32, body_col));
        p.circle_filled(ant1_b, 1.1, tip_col);

        let ant2_a = pt_body(51.5, 22.8);
        let ant2_b = Pos2::new(pt(57.2, 17.2).x + ant_sway * 0.85, pt(57.2, 17.2).y);
        p.line_segment([ant2_a, ant2_b], Stroke::new(1.1_f32, body_col));
        p.circle_filled(ant2_b, 0.95, tip_col);

        let shell_center = Pos2::new(pt(27.0, 18.0).x, pt(27.0, 18.0).y + shell_bob);
        let shell_r = 6.7_f32;
        p.circle(
            shell_center,
            shell_r,
            shell_col,
            Stroke::new(1.1_f32, tip_col),
        );

        let mut spiral_pts = Vec::with_capacity(20);
        for step in 0..=18 {
            let t = step as f32 / 18.0;
            let ang = t * 3.1 * std::f32::consts::PI;
            let r = 0.6 + 4.0 * t;
            spiral_pts.push(Pos2::new(
                shell_center.x + ang.cos() * r,
                shell_center.y + ang.sin() * r,
            ));
        }
        p.add(egui::Shape::line(spiral_pts, Stroke::new(1.1_f32, spiral_col)));
    }

    fn render_uninstaller(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing.y = 0.0;
        let query = self.search.trim().to_lowercase();
        let mut filtered: Vec<usize> = self
            .apps
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                query.is_empty()
                    || a.name.to_lowercase().contains(&query)
                    || a.publisher.to_lowercase().contains(&query)
                    || a.install_location.to_lowercase().contains(&query)
            })
            .map(|(i, _)| i)
            .collect();

        let asc = self.sort_asc;
        let sort_col = self.sort_col;
        let apps_ref = &self.apps;
        filtered.sort_by(|&ai, &bi| {
            let a = &apps_ref[ai];
            let b = &apps_ref[bi];
            let ord = match sort_col {
                SortColumn::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                SortColumn::Size => a.estimated_size_kb.cmp(&b.estimated_size_kb),
                SortColumn::Version => a.version.to_lowercase().cmp(&b.version.to_lowercase()),
                SortColumn::Arch => a.is_64bit.cmp(&b.is_64bit),
                SortColumn::InstallDate => a.install_date.cmp(&b.install_date),
                SortColumn::Publisher => a.publisher.to_lowercase().cmp(&b.publisher.to_lowercase()),
                SortColumn::Location => a.install_location.to_lowercase().cmp(&b.install_location.to_lowercase()),
            };
            if asc { ord } else { ord.reverse() }
        });

        if self.confirm_action.is_none() && !ui.ctx().wants_keyboard_input() && !filtered.is_empty() {
            let nav_delta: i32 = ui.ctx().input(|i| {
                if i.key_pressed(Key::ArrowDown) {
                    1
                } else if i.key_pressed(Key::ArrowUp) {
                    -1
                } else {
                    0
                }
            });
            if nav_delta != 0 {
                let cur_idx = self
                    .selected_app_id
                    .as_deref()
                    .and_then(|id| filtered.iter().position(|&ai| self.apps[ai].id == id));
                let next_idx = match cur_idx {
                    Some(i) => (i as i32 + nav_delta).clamp(0, filtered.len() as i32 - 1) as usize,
                    None => 0,
                };
                self.selected_app_id = Some(self.apps[filtered[next_idx]].id.clone());
            }
            if ui.ctx().input(|i| i.key_pressed(Key::Delete)) && self.busy_label.is_none() {
                if let Some(app) = self.selected_app().cloned() {
                    self.confirm_action = Some(ConfirmAction::Uninstall(app));
                }
            }
        }

        egui::Frame::new()
            .fill(BG_HEADER)
            .stroke(Stroke::new(1.0_f32, BORDER_GRID))
            .inner_margin(Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Search:").size(12.0).color(TEXT_SECONDARY));
                    let search_edit = egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Filter by application, company, or location (Ctrl+F)")
                        .desired_width(300.0)
                        .margin(Margin::symmetric(6, 3));
                    let search_resp = ui.add(search_edit);
                    if self.focus_search_requested {
                        search_resp.request_focus();
                        self.focus_search_requested = false;
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        segmented_control(
                            ui,
                            "view_mode_seg",
                            &mut self.view_mode,
                            &[(AppViewMode::Details, "Details"), (AppViewMode::Icons, "Icons")],
                            26.0,
                            124.0,
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!("Found: {}", filtered.len()))
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });

        let mut context_uninstall: Option<InstalledApp> = None;
        let mut context_forced_scan: Option<InstalledApp> = None;
        let mut context_remove_entry: Option<InstalledApp> = None;
        let mut next_selection = self.selected_app_id.clone();

        match self.view_mode {
            AppViewMode::Details => {
                let total_w = ui.available_width();
                let col_size = 86.0;
                let col_ver = 112.0;
                let col_arch = 58.0;
                let col_date = 92.0;
                let col_pub = (total_w * 0.17).clamp(130.0, 220.0);
                let col_name = (total_w * 0.28).clamp(220.0, 380.0);
                let col_loc = (total_w - col_name - col_size - col_ver - col_arch - col_date - col_pub - 12.0).max(120.0);
                let col_widths = [col_name, col_size, col_ver, col_arch, col_date, col_pub, col_loc];

                let header_h = 26.0;
                let (hrect, _) = ui.allocate_exact_size(Vec2::new(total_w, header_h), Sense::hover());
                ui.painter().rect_filled(hrect, CornerRadius::ZERO, BG_HEADER);
                ui.painter().hline(hrect.x_range(), hrect.bottom(), Stroke::new(1.0_f32, BORDER_CONTROL));

                let headers = [
                    ("Application", SortColumn::Name, false),
                    ("Size", SortColumn::Size, true),
                    ("Version", SortColumn::Version, false),
                    ("Type", SortColumn::Arch, false),
                    ("Install Date", SortColumn::InstallDate, false),
                    ("Company", SortColumn::Publisher, false),
                    ("Install Location", SortColumn::Location, false),
                ];

                let mut x = hrect.left();
                for (i, (label, col, right_align)) in headers.iter().enumerate() {
                    let w = col_widths[i];
                    let cell = Rect::from_min_size(Pos2::new(x, hrect.top()), Vec2::new(w, header_h));
                    let resp = ui
                        .interact(cell, ui.id().with(("hdr", i)), Sense::click())
                        .on_hover_cursor(CursorIcon::PointingHand);
                    if resp.hovered() {
                        ui.painter().rect_filled(cell, CornerRadius::ZERO, BG_HOVER);
                    }
                    if resp.clicked() {
                        if self.sort_col == *col {
                            self.sort_asc = !self.sort_asc;
                        } else {
                            self.sort_col = *col;
                            self.sort_asc = true;
                        }
                    }
                    let arrow = if self.sort_col == *col {
                        if self.sort_asc { " ▲" } else { " ▼" }
                    } else {
                        ""
                    };
                    let text = format!("{label}{arrow}");
                    let color = if self.sort_col == *col { TEXT_PRIMARY } else { TEXT_SECONDARY };
                    paint_cell_text(
                        ui.painter(),
                        cell,
                        &text,
                        FontId::proportional(12.0),
                        color,
                        *right_align,
                    );
                    if i + 1 < headers.len() {
                        ui.painter().vline(
                            cell.right(),
                            cell.y_range(),
                            Stroke::new(1.0_f32, BORDER_CONTROL),
                        );
                    }
                    x += w;
                }

                let row_h = 28.0;
                let scroll_out = egui::ScrollArea::vertical()
                    .id_salt("apps_details_scroll")
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .show_rows(ui, row_h, filtered.len(), |ui, range| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (offset, &app_idx) in filtered[range.clone()].iter().enumerate() {
                            let app = &self.apps[app_idx];
                            let idx = range.start + offset;
                            let is_sel = next_selection.as_deref() == Some(app.id.as_str());
                            let icon_tex = self.app_icons.get(&app.id).cloned();

                            let (rect, resp) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), row_h),
                                Sense::click(),
                            );
                            let resp = resp.on_hover_cursor(CursorIcon::PointingHand);

                            let base_bg = if idx % 2 == 1 { BG_ROW_ALT } else { BG_GRID };
                            let hover_t = ui.ctx().animate_bool_with_time(
                                ui.id().with(("row_hover", &app.id)),
                                resp.hovered() && !is_sel,
                                anim_time(ANIM_FAST),
                            );
                            let sel_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
                                ui.id().with(("row_sel", &app.id)),
                                is_sel,
                                anim_time(ANIM_FAST),
                            ));
                            let bg = lerp_color(lerp_color(base_bg, BG_HOVER, hover_t), BG_SELECTED, sel_t);
                            ui.painter().rect_filled(rect, CornerRadius::ZERO, bg);
                            if sel_t > 0.02 {
                                let bar_h = (rect.height() - 6.0) * sel_t;
                                let bar = Rect::from_min_size(
                                    Pos2::new(rect.left(), rect.center().y - bar_h * 0.5),
                                    Vec2::new(3.0, bar_h),
                                );
                                ui.painter().rect_filled(bar, CornerRadius::same(1), ACCENT_BLUE);
                            }
                            ui.painter().hline(
                                rect.x_range(),
                                rect.bottom(),
                                Stroke::new(1.0_f32, Color32::from_rgb(34, 34, 37)),
                            );

                            let mut cx = rect.left();
                            let name_cell = Rect::from_min_size(Pos2::new(cx, rect.top()), Vec2::new(col_widths[0], row_h));
                            let icon_rect = Rect::from_min_size(
                                Pos2::new((name_cell.left() + 8.0).round(), (name_cell.center().y - 9.0).round()),
                                Vec2::splat(18.0),
                            );
                            if let Some(tex) = &icon_tex {
                                ui.painter().image(
                                    tex.id(),
                                    icon_rect,
                                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                                    Color32::WHITE,
                                );
                            } else {
                                ui.painter().rect_stroke(
                                    icon_rect.shrink(2.0),
                                    CornerRadius::same(2),
                                    Stroke::new(1.0_f32, BORDER_CONTROL),
                                    egui::StrokeKind::Inside,
                                );
                            }
                            let name_text_rect = Rect::from_min_max(
                                Pos2::new(icon_rect.right() + 6.0, name_cell.top()),
                                name_cell.max,
                            );
                            paint_cell_text(
                                ui.painter(),
                                name_text_rect,
                                &app.name,
                                FontId::proportional(12.5),
                                TEXT_PRIMARY,
                                false,
                            );
                            ui.painter().vline(name_cell.right(), rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));
                            cx += col_widths[0];

                            let size_cell = Rect::from_min_size(Pos2::new(cx, rect.top()), Vec2::new(col_widths[1], row_h));
                            paint_cell_text(
                                ui.painter(),
                                size_cell,
                                &format_kb(app.estimated_size_kb),
                                FontId::monospace(11.5),
                                TEXT_PRIMARY,
                                true,
                            );
                            ui.painter().vline(size_cell.right(), rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));
                            cx += col_widths[1];

                            let ver_cell = Rect::from_min_size(Pos2::new(cx, rect.top()), Vec2::new(col_widths[2], row_h));
                            paint_cell_text(
                                ui.painter(),
                                ver_cell,
                                if app.version.is_empty() { "" } else { &app.version },
                                FontId::monospace(11.5),
                                TEXT_SECONDARY,
                                false,
                            );
                            ui.painter().vline(ver_cell.right(), rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));
                            cx += col_widths[2];

                            let arch_cell = Rect::from_min_size(Pos2::new(cx, rect.top()), Vec2::new(col_widths[3], row_h));
                            paint_cell_text(
                                ui.painter(),
                                arch_cell,
                                if app.is_64bit { "64-bit" } else { "32-bit" },
                                FontId::proportional(11.5),
                                TEXT_SECONDARY,
                                false,
                            );
                            ui.painter().vline(arch_cell.right(), rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));
                            cx += col_widths[3];

                            let date_cell = Rect::from_min_size(Pos2::new(cx, rect.top()), Vec2::new(col_widths[4], row_h));
                            paint_cell_text(
                                ui.painter(),
                                date_cell,
                                &format_install_date(&app.install_date),
                                FontId::monospace(11.5),
                                TEXT_SECONDARY,
                                false,
                            );
                            ui.painter().vline(date_cell.right(), rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));
                            cx += col_widths[4];

                            let pub_cell = Rect::from_min_size(Pos2::new(cx, rect.top()), Vec2::new(col_widths[5], row_h));
                            paint_cell_text(
                                ui.painter(),
                                pub_cell,
                                &app.publisher,
                                FontId::proportional(12.0),
                                TEXT_SECONDARY,
                                false,
                            );
                            ui.painter().vline(pub_cell.right(), rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));
                            cx += col_widths[5];

                            let loc_cell = Rect::from_min_size(Pos2::new(cx, rect.top()), Vec2::new(col_widths[6], row_h));
                            paint_cell_text(
                                ui.painter(),
                                loc_cell,
                                &app.install_location,
                                FontId::monospace(11.5),
                                TEXT_MUTED,
                                false,
                            );

                            if resp.clicked() {
                                next_selection = Some(app.id.clone());
                            }
                            if resp.double_clicked() && self.busy_label.is_none() {
                                next_selection = Some(app.id.clone());
                                context_uninstall = Some(app.clone());
                            }

                            resp.context_menu(|ui| {
                                if ui.button("Uninstall").clicked() && self.busy_label.is_none() {
                                    context_uninstall = Some(app.clone());
                                    ui.close_menu();
                                }
                                if ui.button("Forced Scan (Leftovers)").clicked() && self.busy_label.is_none() {
                                    context_forced_scan = Some(app.clone());
                                    ui.close_menu();
                                }
                                if !app.modify_path.is_empty()
                                    && ui.button("Modify").clicked()
                                    && self.busy_label.is_none()
                                {
                                    let app_clone = app.clone();
                                    thread::spawn(move || {
                                        let _ = run_modify_command(&app_clone);
                                    });
                                    ui.close_menu();
                                }
                                if !app.url_info_about.is_empty()
                                    && ui.button("Program Website").clicked()
                                {
                                    open_external_url(&app.url_info_about);
                                    ui.close_menu();
                                }
                                if ui.button("Remove Entry").clicked() && self.busy_label.is_none() {
                                    context_remove_entry = Some(app.clone());
                                    ui.close_menu();
                                }
                                ui.separator();
                                if ui.button("Properties").clicked() {
                                    next_selection = Some(app.id.clone());
                                    self.show_inspector = true;
                                    ui.close_menu();
                                }
                                if !app.install_location.is_empty()
                                    && Path::new(&app.install_location).exists()
                                    && ui.button("Open Install Folder").clicked()
                                {
                                    let _ = Command::new("explorer").arg(&app.install_location).spawn();
                                    ui.close_menu();
                                }
                                if !app.install_location.is_empty()
                                    && ui.button("Copy Install Path").clicked()
                                {
                                    ui.ctx().copy_text(app.install_location.clone());
                                    ui.close_menu();
                                }
                                if ui.button("Copy Registry Key").clicked() {
                                    ui.ctx().copy_text(app.registry_key_path.clone());
                                    ui.close_menu();
                                }
                                if !app.uninstall_string.is_empty()
                                    && ui.button("Copy Uninstall Command").clicked()
                                {
                                    ui.ctx().copy_text(app.uninstall_string.clone());
                                    ui.close_menu();
                                }
                            });
                        }
                    });
                paint_glow_scrollbar(ui, &scroll_out, true);
            }
            AppViewMode::Icons => {
                egui::Frame::new()
                    .fill(BG_GRID)
                    .inner_margin(Margin::symmetric(16, 16))
                    .show(ui, |ui| {
                        let gap = 12.0_f32;
                        let min_card_w = 256.0_f32;
                        let card_h = 72.0_f32;
                        let scroll_reserve = 14.0_f32;
                        let content_w = (ui.available_width() - scroll_reserve).max(min_card_w);
                        let cols = ((content_w + gap) / (min_card_w + gap)).floor().max(1.0) as usize;
                        let card_w = ((content_w - gap * (cols.saturating_sub(1)) as f32) / cols as f32)
                            .floor()
                            .max(200.0);
                        let row_count = filtered.len().div_ceil(cols);

                        let scroll_out = egui::ScrollArea::vertical()
                            .id_salt("apps_icons_scroll")
                            .auto_shrink([false, false])
                            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                            .show_rows(ui, card_h + gap, row_count, |ui, range| {
                                ui.spacing_mut().item_spacing = Vec2::new(gap, gap);
                                for row_idx in range {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = gap;
                                        for c in 0..cols {
                                            let idx = row_idx * cols + c;
                                            let Some(&app_idx) = filtered.get(idx) else {
                                                break;
                                            };
                                            let app = &self.apps[app_idx];
                                            let is_sel = next_selection.as_deref() == Some(app.id.as_str());
                                            let icon_tex = self.app_icons.get(&app.id).cloned();
                                            let (slot_rect, resp) = ui.allocate_exact_size(
                                                Vec2::new(card_w, card_h),
                                                Sense::click(),
                                            );
                                            let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                                            let pressed = resp.is_pointer_button_down_on();
                                            let hover_t = ui.ctx().animate_bool_with_time(
                                                ui.id().with(("tile_h", &app.id)),
                                                resp.hovered() && !pressed,
                                                anim_time(ANIM_FAST),
                                            );
                                            let sel_t = ui.ctx().animate_bool_with_time(
                                                ui.id().with(("tile_s", &app.id)),
                                                is_sel,
                                                anim_time(ANIM_FAST),
                                            );
                                            let lift_y = -1.5 * ease_out_cubic(hover_t);
                                            let rect = slot_rect.translate(Vec2::new(0.0, lift_y));

                                            let base_fill = lerp_color(BG_CHROME, BG_HOVER, hover_t);
                                            let fill = lerp_color(base_fill, BG_SELECTED, sel_t);
                                            let hover_border = Color32::from_rgb(84, 72, 118);
                                            let border_col = lerp_color(
                                                lerp_color(BORDER_GRID, hover_border, hover_t),
                                                ACCENT_BLUE,
                                                sel_t,
                                            );
                                            let stroke_w = if sel_t > 0.5 { 1.25_f32 } else { 1.0_f32 };
                                            ui.painter().rect(
                                                rect,
                                                CornerRadius::same(8),
                                                fill,
                                                Stroke::new(stroke_w, border_col),
                                                egui::StrokeKind::Inside,
                                            );

                                            if sel_t > 0.01 {
                                                let bar_h = (rect.height() - 18.0) * ease_out_cubic(sel_t);
                                                let bar_rect = Rect::from_center_size(
                                                    Pos2::new(rect.left() + 2.0, rect.center().y),
                                                    Vec2::new(3.0, bar_h),
                                                );
                                                ui.painter().rect_filled(
                                                    bar_rect,
                                                    CornerRadius::same(2),
                                                    ACCENT_BLUE,
                                                );
                                            }

                                            let well_size = 42.0_f32;
                                            let well_rect = Rect::from_min_size(
                                                Pos2::new(
                                                    (rect.left() + 14.0).round(),
                                                    (rect.center().y - well_size * 0.5).round(),
                                                ),
                                                Vec2::splat(well_size),
                                            );
                                            let well_fill = lerp_color(
                                                Color32::from_rgb(24, 24, 28),
                                                Color32::from_rgb(32, 28, 44),
                                                sel_t.max(hover_t * 0.5),
                                            );
                                            ui.painter().rect(
                                                well_rect,
                                                CornerRadius::same(8),
                                                well_fill,
                                                Stroke::new(1.0_f32, Color32::from_rgb(44, 44, 52)),
                                                egui::StrokeKind::Inside,
                                            );

                                            let icon_size = 28.0_f32;
                                            let icon_rect = Rect::from_min_size(
                                                Pos2::new(
                                                    (well_rect.center().x - icon_size * 0.5).round(),
                                                    (well_rect.center().y - icon_size * 0.5).round(),
                                                ),
                                                Vec2::splat(icon_size),
                                            );
                                            if let Some(tex) = &icon_tex {
                                                ui.painter().image(
                                                    tex.id(),
                                                    icon_rect,
                                                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                                                    Color32::WHITE,
                                                );
                                            } else {
                                                let initial = app
                                                    .name
                                                    .chars()
                                                    .find(|ch| ch.is_alphanumeric())
                                                    .map(|ch| ch.to_uppercase().to_string())
                                                    .unwrap_or_else(|| "A".to_string());
                                                ui.painter().text(
                                                    well_rect.center(),
                                                    Align2::CENTER_CENTER,
                                                    initial,
                                                    FontId::proportional(15.0),
                                                    TEXT_MUTED,
                                                );
                                            }

                                            let text_left = well_rect.right() + 12.0;
                                            let text_right = rect.right() - 12.0;
                                            let text_area = Rect::from_min_max(
                                                Pos2::new(text_left, rect.top() + 15.0),
                                                Pos2::new(text_right, rect.top() + 35.0),
                                            );
                                            paint_cell_text(
                                                ui.painter(),
                                                text_area,
                                                &app.name,
                                                FontId::proportional(13.0),
                                                TEXT_PRIMARY,
                                                false,
                                            );
                                            let sub_area = Rect::from_min_max(
                                                Pos2::new(text_left, rect.top() + 37.0),
                                                Pos2::new(text_right, rect.bottom() - 13.0),
                                            );
                                            let sub = if app.publisher.is_empty() {
                                                format_kb(app.estimated_size_kb)
                                            } else if app.estimated_size_kb == 0 {
                                                app.publisher.clone()
                                            } else {
                                                format!("{}  ·  {}", app.publisher, format_kb(app.estimated_size_kb))
                                            };
                                            paint_cell_text(
                                                ui.painter(),
                                                sub_area,
                                                &sub,
                                                FontId::proportional(11.5),
                                                TEXT_SECONDARY,
                                                false,
                                            );

                                            if resp.clicked() {
                                                next_selection = Some(app.id.clone());
                                            }
                                            if resp.double_clicked() && self.busy_label.is_none() {
                                                next_selection = Some(app.id.clone());
                                                context_uninstall = Some(app.clone());
                                            }
                                        }
                                    });
                                }
                            });
                        paint_glow_scrollbar(ui, &scroll_out, true);
                    });
            }
        }

        self.selected_app_id = next_selection;

        if let Some(app) = context_uninstall {
            self.confirm_action = Some(ConfirmAction::Uninstall(app));
        }
        if let Some(app) = context_forced_scan {
            self.start_scan(app, false);
        }
        if let Some(app) = context_remove_entry {
            self.confirm_action = Some(ConfirmAction::RemoveEntry(app));
        }
    }

    fn render_windows_apps(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing.y = 0.0;
        let q = self.win_apps_search.trim().to_lowercase();
        let filtered: Vec<WindowsStoreApp> = self
            .win_apps
            .iter()
            .filter(|a| {
                q.is_empty()
                    || a.display_name.to_lowercase().contains(&q)
                    || a.family_name.to_lowercase().contains(&q)
                    || a.install_folder.to_lowercase().contains(&q)
            })
            .cloned()
            .collect();

        egui::Frame::new()
            .fill(BG_HEADER)
            .stroke(Stroke::new(1.0_f32, BORDER_GRID))
            .inner_margin(Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Search:").size(12.0).color(TEXT_SECONDARY));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.win_apps_search)
                            .hint_text("Filter Microsoft Store / UWP apps (Ctrl+F)")
                            .desired_width(280.0)
                            .margin(Margin::symmetric(6, 3)),
                    );
                    if self.focus_search_requested {
                        resp.request_focus();
                        self.focus_search_requested = false;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("Apps: {}", filtered.len()))
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });

        let total_w = ui.available_width();
        let col_icon = 36.0;
        let col_name = (total_w * 0.28).clamp(200.0, 340.0);
        let col_ver = 130.0;
        let col_fam = (total_w * 0.26).clamp(180.0, 320.0);
        let col_loc = (total_w - col_icon - col_name - col_ver - col_fam - 10.0).max(140.0);
        let widths = [col_name, col_ver, col_fam, col_loc];

        let header_h = 26.0;
        let (hrect, _) = ui.allocate_exact_size(Vec2::new(total_w, header_h), Sense::hover());
        ui.painter().rect_filled(hrect, CornerRadius::ZERO, BG_HEADER);
        ui.painter().hline(hrect.x_range(), hrect.bottom(), Stroke::new(1.0_f32, BORDER_CONTROL));
        ui.painter().vline(hrect.left() + col_icon, hrect.y_range(), Stroke::new(1.0_f32, BORDER_CONTROL));
        let mut x = hrect.left() + col_icon;
        for (i, label) in ["Windows App", "Version", "Package Family", "Install Folder"].iter().enumerate() {
            let cell = Rect::from_min_size(Pos2::new(x, hrect.top()), Vec2::new(widths[i], header_h));
            paint_cell_text(ui.painter(), cell, label, FontId::proportional(12.0), TEXT_SECONDARY, false);
            if i + 1 < widths.len() {
                ui.painter().vline(cell.right(), cell.y_range(), Stroke::new(1.0_f32, BORDER_CONTROL));
            }
            x += widths[i];
        }

        let mut next_sel = self.selected_win_app.clone();
        let mut ctx_uninst: Option<WindowsStoreApp> = None;
        let mut ctx_scan: Option<WindowsStoreApp> = None;

        let scroll_out = egui::ScrollArea::vertical()
            .id_salt("win_apps_scroll")
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show_rows(ui, 28.0, filtered.len(), |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for (offset, app) in filtered[range.clone()].iter().enumerate() {
                    let idx = range.start + offset;
                    let is_sel = next_sel.as_deref() == Some(app.full_name.as_str());
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::click());
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                    let base_bg = if idx % 2 == 1 { BG_ROW_ALT } else { BG_GRID };
                    let hover_t = ui.ctx().animate_bool_with_time(
                        ui.id().with(("wrow_h", idx)),
                        resp.hovered() && !is_sel,
                        ANIM_FAST,
                    );
                    let sel_t = ui.ctx().animate_bool_with_time(
                        ui.id().with(("wrow_s", &app.full_name)),
                        is_sel,
                        ANIM_FAST,
                    );
                    let bg = lerp_color(lerp_color(base_bg, BG_HOVER, hover_t), BG_SELECTED, sel_t);
                    ui.painter().rect_filled(rect, CornerRadius::ZERO, bg);
                    if sel_t > 0.01 {
                        let bar_h = (rect.height() - 6.0) * ease_out_cubic(sel_t);
                        let bar_rect = Rect::from_center_size(
                            Pos2::new(rect.left() + 1.5, rect.center().y),
                            Vec2::new(3.0, bar_h),
                        );
                        ui.painter().rect_filled(bar_rect, CornerRadius::same(1), ACCENT_BLUE);
                    }
                    ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, Color32::from_rgb(34, 34, 37)));

                    let icon_rect = Rect::from_min_size(
                        Pos2::new((rect.left() + 9.0).round(), (rect.center().y - 9.0).round()),
                        Vec2::splat(18.0),
                    );
                    let icon_key = format!("winapp:{}", app.full_name);
                    if let Some(tex) = self.app_icons.get(&icon_key) {
                        ui.painter().image(
                            tex.id(),
                            icon_rect,
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    } else {
                        ui.painter().rect_stroke(
                            icon_rect.shrink(2.0),
                            CornerRadius::same(3),
                            Stroke::new(1.0_f32, BORDER_CONTROL),
                            egui::StrokeKind::Inside,
                        );
                    }
                    ui.painter().vline(rect.left() + col_icon, rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));

                    let mut cx = rect.left() + col_icon;
                    let vals: [(&str, FontId, Color32); 4] = [
                        (&app.display_name, FontId::proportional(12.5), TEXT_PRIMARY),
                        (&app.version, FontId::monospace(11.5), TEXT_SECONDARY),
                        (&app.family_name, FontId::monospace(11.5), TEXT_SECONDARY),
                        (&app.install_folder, FontId::monospace(11.5), TEXT_MUTED),
                    ];
                    for (i, (text, font, col)) in vals.into_iter().enumerate() {
                        let cell = Rect::from_min_size(Pos2::new(cx, rect.top()), Vec2::new(widths[i], 28.0));
                        paint_cell_text(ui.painter(), cell, text, font, col, false);
                        if i + 1 < widths.len() {
                            ui.painter().vline(cell.right(), rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));
                        }
                        cx += widths[i];
                    }

                    if resp.clicked() {
                        next_sel = Some(app.full_name.clone());
                    }
                    if resp.double_clicked() && self.busy_label.is_none() {
                        next_sel = Some(app.full_name.clone());
                        ctx_uninst = Some(app.clone());
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Uninstall").clicked() && self.busy_label.is_none() {
                            ctx_uninst = Some(app.clone());
                            ui.close_menu();
                        }
                        if ui.button("Forced Scan (Leftovers)").clicked() && self.busy_label.is_none() {
                            ctx_scan = Some(app.clone());
                            ui.close_menu();
                        }
                        if !app.install_folder.is_empty()
                            && Path::new(&app.install_folder).exists()
                            && ui.button("Open Install Folder").clicked()
                        {
                            let _ = Command::new("explorer").arg(&app.install_folder).spawn();
                            ui.close_menu();
                        }
                    });
                }
            });
        paint_glow_scrollbar(ui, &scroll_out, true);

        self.selected_win_app = next_sel;
        if let Some(wa) = ctx_uninst {
            self.confirm_action = Some(ConfirmAction::UninstallWindowsApp(wa));
        }
        if let Some(wa) = ctx_scan {
            self.start_win_app_scan(wa, false);
        }
    }

    fn render_inspector(&mut self, ui: &mut egui::Ui) {
        let Some(app) = self.selected_app().cloned() else {
            ui.label(RichText::new("Select an application to inspect properties.").color(TEXT_MUTED));
            return;
        };

        let insp_out = egui::ScrollArea::vertical()
            .id_salt("inspector_scroll")
            .show(ui, |ui| {
            ui.label(RichText::new(&app.name).size(14.5).strong().color(TEXT_PRIMARY));
            if !app.publisher.is_empty() {
                ui.label(RichText::new(&app.publisher).size(12.0).color(TEXT_SECONDARY));
            }
            ui.add_space(10.0);

            let can_act = self.busy_label.is_none();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(can_act, primary_button("Uninstall"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    self.confirm_action = Some(ConfirmAction::Uninstall(app.clone()));
                }
                if ui
                    .add_enabled(can_act, toolbar_button("Forced Scan"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    self.start_scan(app.clone(), false);
                }
            });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            inspector_field(ui, "Version", if app.version.is_empty() { "N/A" } else { &app.version }, true);
            inspector_field(ui, "Architecture", if app.is_64bit { "64-bit" } else { "32-bit" }, false);
            inspector_field(ui, "Estimated Size", &format_kb(app.estimated_size_kb), true);
            inspector_field(ui, "Install Date", &format_install_date(&app.install_date), true);
            inspector_field(ui, "Registry Hive", &app.hive_name, true);
            if let Some(guid) = &app.product_guid {
                inspector_field(ui, "Product GUID", guid, true);
            }
            inspector_field(
                ui,
                "Install Location",
                if app.install_location.is_empty() { "N/A" } else { &app.install_location },
                true,
            );
            if !app.install_location.is_empty() && Path::new(&app.install_location).exists() {
                if ui
                    .add(toolbar_button("Open Install Folder"))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    let _ = Command::new("explorer").arg(&app.install_location).spawn();
                }
                ui.add_space(8.0);
            }
            inspector_field(ui, "Registry Key", &app.registry_key_path, true);
            if !app.uninstall_string.is_empty() {
                inspector_field(ui, "Uninstall Command", &app.uninstall_string, true);
            }
        });
        paint_glow_scrollbar(ui, &insp_out, false);
    }

    fn render_leftovers(&mut self, ui: &mut egui::Ui) {
        let Some(report) = &mut self.report else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("No leftover scan results. Select an application in Uninstaller and run Uninstall or Forced Scan.")
                        .color(TEXT_SECONDARY),
                );
            });
            return;
        };

        let mut trigger_delete_confirm = false;
        let mut open_backup: Option<String> = None;

        let total_files = report.files.len();
        let total_reg = report.registry.len();
        let selected_files = report.files.iter().filter(|f| f.selected).count();
        let selected_reg = report.registry.iter().filter(|r| r.selected).count();
        let total_selected = selected_files + selected_reg;
        let reclaimable_bytes: u64 = report
            .files
            .iter()
            .filter(|f| f.selected)
            .map(|f| f.size_bytes)
            .sum();

        egui::Frame::new()
            .fill(BG_HEADER)
            .stroke(Stroke::new(1.0_f32, BORDER_GRID))
            .inner_margin(Margin::symmetric(16, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if let Some(name) = &self.active_app_name {
                        ui.label(RichText::new(name).size(13.5).strong().color(TEXT_PRIMARY));
                        toolbar_divider(ui);
                    }
                    let tabs = [
                        (LeftoverView::Files, format!("Files & Folders ({total_files})")),
                        (LeftoverView::Registry, format!("Registry ({total_reg})")),
                    ];
                    for (tab_kind, label) in tabs {
                        let active = self.leftover_view == tab_kind;
                        let galley = ui.painter().layout_no_wrap(
                            label,
                            FontId::proportional(12.5),
                            TEXT_PRIMARY,
                        );
                        let tab_size = Vec2::new(galley.size().x + 20.0, 28.0);
                        let (rect, resp) = ui.allocate_exact_size(tab_size, Sense::click());
                        let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                        let hover_t = ui.ctx().animate_bool_with_time(
                            ui.id().with(("lo_tab_h", tab_kind as u8)),
                            resp.hovered() && !active,
                            ANIM_FAST,
                        );
                        let active_t = ui.ctx().animate_bool_with_time(
                            ui.id().with(("lo_tab_a", tab_kind as u8)),
                            active,
                            ANIM_FAST,
                        );
                        let fill = lerp_color(
                            lerp_color(Color32::TRANSPARENT, BG_HOVER, hover_t),
                            Color32::from_rgb(36, 32, 48),
                            active_t,
                        );
                        if fill != Color32::TRANSPARENT {
                            ui.painter().rect_filled(rect, CornerRadius::same(4), fill);
                        }
                        let text_col = lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, active_t.max(hover_t * 0.7));
                        let text_pos = Pos2::new(
                            rect.left() + 10.0,
                            rect.center().y - galley.size().y * 0.5,
                        );
                        ui.painter().galley(text_pos, galley, text_col);
                        if active_t > 0.01 {
                            let line_w = (rect.width() - 14.0) * ease_out_cubic(active_t);
                            let line_rect = Rect::from_center_size(
                                Pos2::new(rect.center().x, rect.bottom() - 1.5),
                                Vec2::new(line_w, 2.0),
                            );
                            ui.painter().rect_filled(line_rect, CornerRadius::same(1), ACCENT_BLUE);
                        }
                        if resp.clicked() {
                            self.leftover_view = tab_kind;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        if ui
                            .add_enabled(
                                total_selected > 0 && self.busy_label.is_none(),
                                danger_button(&format!("Delete Selected ({total_selected})")),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            trigger_delete_confirm = true;
                        }
                        fluent_checkbox(ui, "m_quarantine", &mut self.use_quarantine, "Quarantine backup");
                    });
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let filter_edit = egui::TextEdit::singleline(&mut self.leftover_search)
                        .hint_text("Filter leftovers...")
                        .desired_width(240.0)
                        .margin(Margin::symmetric(8, 4));
                    let filter_resp = ui.add(filter_edit);
                    if self.focus_search_requested {
                        filter_resp.request_focus();
                        self.focus_search_requested = false;
                    }

                    segmented_control(
                        ui,
                        "conf_filter_seg",
                        &mut self.confidence_filter,
                        &[
                            (ConfidenceFilter::All, "All"),
                            (ConfidenceFilter::HighOnly, "High"),
                            (ConfidenceFilter::HighAndMedium, "High + Med"),
                        ],
                        26.0,
                        240.0,
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui
                            .add(toolbar_button("Clear"))
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            match self.leftover_view {
                                LeftoverView::Files => {
                                    for f in &mut report.files {
                                        f.selected = false;
                                    }
                                }
                                LeftoverView::Registry => {
                                    for r in &mut report.registry {
                                        r.selected = false;
                                    }
                                }
                            }
                        }
                        if ui
                            .add(toolbar_button("Select All"))
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            match self.leftover_view {
                                LeftoverView::Files => {
                                    for f in &mut report.files {
                                        f.selected = true;
                                    }
                                }
                                LeftoverView::Registry => {
                                    for r in &mut report.registry {
                                        r.selected = true;
                                    }
                                }
                            }
                        }
                        if ui
                            .add(toolbar_button("Select High"))
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            match self.leftover_view {
                                LeftoverView::Files => {
                                    for f in &mut report.files {
                                        f.selected = f.confidence == Confidence::High;
                                    }
                                }
                                LeftoverView::Registry => {
                                    for r in &mut report.registry {
                                        r.selected = r.confidence == Confidence::High;
                                    }
                                }
                            }
                        }
                    });
                });
            });

        egui::Frame::new()
            .fill(BG_CHROME)
            .stroke(Stroke::new(1.0_f32, BORDER_GRID))
            .inner_margin(Margin::symmetric(16, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let summary = if total_selected == 0 {
                        "No items selected".to_string()
                    } else if reclaimable_bytes > 0 {
                        format!("{total_selected} selected  ·  {}", format_bytes(reclaimable_bytes))
                    } else {
                        format!("{total_selected} selected")
                    };
                    ui.label(
                        RichText::new(summary)
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    );
                    if let Some(res) = &self.last_cleanup {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            if ui
                                .add(toolbar_button("Open Backup"))
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .clicked()
                            {
                                open_backup = Some(res.backup_dir.to_string_lossy().to_string());
                            }
                            let cleanup_msg = if res.files_scheduled_reboot > 0 {
                                format!(
                                    "Removed {} files ({} on reboot) and {} registry entries",
                                    res.files_deleted, res.files_scheduled_reboot, res.reg_deleted
                                )
                            } else {
                                format!(
                                    "Removed {} files and {} registry entries",
                                    res.files_deleted, res.reg_deleted
                                )
                            };
                            ui.label(
                                RichText::new(cleanup_msg)
                                    .size(12.0)
                                    .color(ACCENT_SUCCESS),
                            );
                        });
                    }
                });
                if let Some(res) = &self.last_cleanup {
                    if !res.errors.is_empty() {
                        ui.add_space(4.0);
                        egui::CollapsingHeader::new(
                            RichText::new(format!("Warnings / locked items ({})", res.errors.len()))
                                .size(11.5)
                                .color(ACCENT_WARNING),
                        )
                        .show(ui, |ui| {
                            for err in &res.errors {
                                ui.label(RichText::new(err).monospace().size(11.0).color(TEXT_SECONDARY));
                            }
                        });
                    }
                }
            });

        let q = self.leftover_search.trim().to_lowercase();
        let conf_filter = self.confidence_filter;

        match self.leftover_view {
            LeftoverView::Files => {
                let indices: Vec<usize> = report
                    .files
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| {
                        confidence_matches(item.confidence, conf_filter)
                            && (q.is_empty()
                                || item.path.to_string_lossy().to_lowercase().contains(&q)
                                || item.reason.to_lowercase().contains(&q))
                    })
                    .map(|(i, _)| i)
                    .collect();

                let lo_files_out = egui::ScrollArea::vertical()
                    .id_salt("lo_files_scroll")
                    .auto_shrink([false, false])
                    .show_rows(ui, 26.0, indices.len(), |ui, range| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for row_i in range {
                            let idx = indices[row_i];
                            let item = &mut report.files[idx];
                            let path_str = item.path.to_string_lossy().to_string();
                            let row_bg = if row_i % 2 == 1 { BG_ROW_ALT } else { BG_GRID };
                            let resp = egui::Frame::new()
                                .fill(row_bg)
                                .inner_margin(Margin::symmetric(10, 3))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        fluent_checkbox(ui, ("mf", &path_str), &mut item.selected, "");
                                        let (c_str, c_col) = confidence_style(item.confidence);
                                        ui.label(RichText::new(format!("{c_str:<6}")).monospace().size(11.5).color(c_col));
                                        let kind = if item.is_dir { "DIR " } else { "FILE" };
                                        ui.label(RichText::new(kind).monospace().size(11.5).color(TEXT_MUTED));
                                        ui.label(
                                            RichText::new(format!("{:>10}", format_bytes(item.size_bytes)))
                                                .monospace()
                                                .size(11.5)
                                                .color(TEXT_SECONDARY),
                                        );
                                        ui.label(RichText::new(&path_str).monospace().size(11.5).color(TEXT_PRIMARY));
                                        ui.label(
                                            RichText::new(format!("  [{}]", item.reason))
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );
                                    });
                                })
                                .response;

                            resp.context_menu(|ui| {
                                if ui.button("Copy Path").clicked() {
                                    ui.ctx().copy_text(path_str.clone());
                                    ui.close_menu();
                                }
                                if let Some(parent) = item.path.parent() {
                                    if parent.exists() && ui.button("Open Containing Folder").clicked() {
                                        let _ = Command::new("explorer").arg(parent).spawn();
                                        ui.close_menu();
                                    }
                                }
                            });
                        }
                    });
                paint_glow_scrollbar(ui, &lo_files_out, false);
            }
            LeftoverView::Registry => {
                let indices: Vec<usize> = report
                    .registry
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| {
                        confidence_matches(item.confidence, conf_filter)
                            && (q.is_empty()
                                || item.key_path.to_lowercase().contains(&q)
                                || item.reason.to_lowercase().contains(&q)
                                || item
                                    .value_name
                                    .as_deref()
                                    .unwrap_or("")
                                    .to_lowercase()
                                    .contains(&q))
                    })
                    .map(|(i, _)| i)
                    .collect();

                let lo_reg_out = egui::ScrollArea::vertical()
                    .id_salt("lo_reg_scroll")
                    .auto_shrink([false, false])
                    .show_rows(ui, 26.0, indices.len(), |ui, range| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for row_i in range {
                            let idx = indices[row_i];
                            let item = &mut report.registry[idx];
                            let full_reg = match &item.value_name {
                                Some(v) => format!("{}\\{} [{} = {}]", item.hive, item.key_path, v, item.value_preview),
                                None => format!("{}\\{}", item.hive, item.key_path),
                            };
                            let row_bg = if row_i % 2 == 1 { BG_ROW_ALT } else { BG_GRID };
                            let resp = egui::Frame::new()
                                .fill(row_bg)
                                .inner_margin(Margin::symmetric(10, 3))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        fluent_checkbox(ui, ("mr", &full_reg), &mut item.selected, "");
                                        let (c_str, c_col) = confidence_style(item.confidence);
                                        ui.label(RichText::new(format!("{c_str:<6}")).monospace().size(11.5).color(c_col));
                                        ui.label(RichText::new(&full_reg).monospace().size(11.5).color(TEXT_PRIMARY));
                                        ui.label(
                                            RichText::new(format!("  [{}]", item.reason))
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );
                                    });
                                })
                                .response;

                            resp.context_menu(|ui| {
                                if ui.button("Copy Registry Path").clicked() {
                                    ui.ctx().copy_text(format!("{}\\{}", item.hive, item.key_path));
                                    ui.close_menu();
                                }
                            });
                        }
                    });
                paint_glow_scrollbar(ui, &lo_reg_out, false);
            }
        }

        if let Some(dir) = open_backup {
            let _ = Command::new("explorer").arg(dir).spawn();
        }
        if trigger_delete_confirm {
            self.confirm_action = Some(ConfirmAction::DeleteLeftovers);
        }
    }

    fn render_backups(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(BG_HEADER)
            .stroke(Stroke::new(1.0_f32, BORDER_GRID))
            .inner_margin(Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Backup Restore Points").strong().color(TEXT_PRIMARY));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(toolbar_button("Refresh")).clicked() {
                            self.refresh_backups();
                        }
                        if ui.add(toolbar_button("Open Backups Directory")).clicked() {
                            let dir = backups_root_dir();
                            let _ = fs::create_dir_all(&dir);
                            let _ = Command::new("explorer").arg(dir).spawn();
                        }
                    });
                });
            });

        let mut pending_delete: Option<(PathBuf, String)> = None;

        egui::Frame::new()
            .fill(BG_GRID)
            .show(ui, |ui| {
                let backups_out = egui::ScrollArea::vertical()
                    .id_salt("backups_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let avail_w = ui.available_width();
                        let list_w = (avail_w - SPACE_2XL).clamp(320.0, 960.0);
                        let side_pad = ((avail_w - list_w) * 0.5).max(SPACE_LG);
                        let inner_w = (list_w - SPACE_LG * 2.0 - 2.0).max(260.0);

                        ui.add_space(SPACE_XL);
                        ui.horizontal(|ui| {
                            ui.add_space(side_pad);
                            ui.allocate_ui_with_layout(
                                Vec2::new(list_w, 0.0),
                                Layout::top_down(Align::LEFT),
                                |ui| {
                                    ui.set_max_width(list_w);
                                    if self.backups.is_empty() {
                                        ui.label(RichText::new("No backups stored yet.").color(TEXT_SECONDARY));
                                        return;
                                    }
                                    for entry in &self.backups {
                                        group_frame().inner_margin(Margin::symmetric(SPACE_LG as i8, SPACE_MD as i8)).show(ui, |ui| {
                                            ui.set_min_width(inner_w);
                                            ui.set_max_width(inner_w);
                                            ui.horizontal(|ui| {
                                                let actions_w = if entry.has_reg_backup { 320.0 } else { 190.0 };
                                                let text_w = (inner_w - actions_w - SPACE_LG).max(120.0);
                                                ui.allocate_ui_with_layout(
                                                    Vec2::new(text_w, 0.0),
                                                    Layout::top_down(Align::LEFT),
                                                    |ui| {
                                                        ui.set_max_width(text_w);
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&entry.name).strong().color(TEXT_PRIMARY),
                                                            )
                                                            .wrap(),
                                                        );
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(format!(
                                                                    "{} quarantined items  |  {}  |  Registry backup: {}",
                                                                    entry.quarantine_count,
                                                                    format_bytes(entry.total_bytes),
                                                                    if entry.has_reg_backup { "Available" } else { "None" }
                                                                ))
                                                                .size(11.5)
                                                                .color(TEXT_SECONDARY),
                                                            )
                                                            .wrap(),
                                                        );
                                                    },
                                                );
                                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                    if ui
                                                        .add_enabled(self.busy_label.is_none(), danger_button("Delete"))
                                                        .on_hover_cursor(CursorIcon::PointingHand)
                                                        .clicked()
                                                    {
                                                        pending_delete = Some((entry.path.clone(), entry.name.clone()));
                                                    }
                                                    if ui.add(toolbar_button("Open Folder")).clicked() {
                                                        let _ = Command::new("explorer").arg(&entry.path).spawn();
                                                    }
                                                    if entry.has_reg_backup && ui.add(primary_button("Restore Registry")).clicked() {
                                                        let reg_file = entry.path.join("registry_backup.reg");
                                                        let _ = Command::new("regedit.exe").arg(reg_file).spawn();
                                                    }
                                                });
                                            });
                                        });
                                        ui.add_space(SPACE_MD);
                                    }
                                },
                            );
                        });
                        ui.add_space(SPACE_MD);
                    });
                paint_glow_scrollbar(ui, &backups_out, false);
            });

        if let Some((path, name)) = pending_delete {
            self.confirm_action = Some(ConfirmAction::DeleteBackup(path, name));
        }
    }

    fn render_options(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(BG_GRID)
            .show(ui, |ui| {
                let opts_out = egui::ScrollArea::vertical()
                    .id_salt("options_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let avail_w = ui.available_width();
                        let col_w = (avail_w - SPACE_2XL).clamp(300.0, SETTINGS_COL_MAX_W);
                        let side_pad = ((avail_w - col_w) * 0.5).max(SPACE_LG);
                        let card_inner_w = (col_w - 2.0).max(298.0);
                        let padded_inner_w = (card_inner_w - SPACE_LG * 2.0).max(266.0);

                        ui.add_space(SPACE_XL);
                        ui.horizontal(|ui| {
                            ui.add_space(side_pad);
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_w, 0.0),
                                Layout::top_down(Align::LEFT),
                                |ui| {
                                    ui.set_max_width(col_w);
                                    ui.spacing_mut().item_spacing.y = 0.0;

                                    settings_section_header(ui, "Scanning Engine");

                                    settings_card_frame().show(ui, |ui| {
                                        egui::Frame::new()
                                            .inner_margin(Margin::same(SPACE_LG as i8))
                                            .show(ui, |ui| {
                                                ui.set_min_width(padded_inner_w);
                                                ui.set_max_width(padded_inner_w);
                                                ui.spacing_mut().item_spacing.y = SPACE_SM;

                                                ui.label(
                                                    RichText::new("Default Scan Depth")
                                                        .size(13.0)
                                                        .color(TEXT_PRIMARY),
                                                );

                                                segmented_control(
                                                    ui,
                                                    "scan_mode_opt_seg",
                                                    &mut self.scan_mode,
                                                    &[
                                                        (ScanMode::Safe, "Safe"),
                                                        (ScanMode::Moderate, "Moderate"),
                                                        (ScanMode::Advanced, "Advanced"),
                                                    ],
                                                    36.0,
                                                    padded_inner_w,
                                                );

                                                let desc = match self.scan_mode {
                                                    ScanMode::Safe => "Core Uninstall keys, primary install directories, and high-confidence tokens only.",
                                                    ScanMode::Moderate => "Includes extended registry classes, MSI components, shortcuts, scheduled tasks, and AppData.",
                                                    ScanMode::Advanced => "Full NTFS Master File Table and deep COM/CLSID/TypeLib registry sweep across all tokens.",
                                                };
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(desc).size(12.0).color(TEXT_SECONDARY),
                                                    )
                                                    .wrap(),
                                                );
                                            });
                                    });

                                    ui.add_space(SPACE_XL);
                                    settings_section_header(ui, "Uninstall & Cleanup");

                                    settings_card_frame().show(ui, |ui| {
                                        ui.set_min_width(card_inner_w);
                                        ui.set_max_width(card_inner_w);
                                        ui.spacing_mut().item_spacing.y = 0.0;

                                        setting_toggle_row(
                                            ui,
                                            "opt_quarantine",
                                            "Quarantine backup",
                                            "Move deleted leftover files to a restore folder and export a .reg backup before removal.",
                                            &mut self.use_quarantine,
                                            card_inner_w,
                                        );
                                        settings_hairline(ui);
                                        setting_toggle_row(
                                            ui,
                                            "opt_restore_point",
                                            "System Restore Point",
                                            "Create a Windows System Restore Point before running the built-in uninstaller.",
                                            &mut self.create_restore_point,
                                            card_inner_w,
                                        );
                                        settings_hairline(ui);
                                        setting_toggle_row(
                                            ui,
                                            "opt_kill_procs",
                                            "Stop running processes",
                                            "Terminate active processes belonging to the target application prior to uninstall and cleanup.",
                                            &mut self.kill_running_processes,
                                            card_inner_w,
                                        );
                                        settings_hairline(ui);
                                        setting_toggle_row(
                                            ui,
                                            "opt_quiet",
                                            "Silent uninstaller",
                                            "Prefer registered silent or unattended uninstall commands automatically when available.",
                                            &mut self.quiet_uninstall,
                                            card_inner_w,
                                        );
                                        settings_hairline(ui);
                                        setting_toggle_row(
                                            ui,
                                            "opt_inspector",
                                            "Properties inspector",
                                            "Show the right-hand application metadata drawer in Uninstaller view.",
                                            &mut self.show_inspector,
                                            card_inner_w,
                                        );
                                        settings_hairline(ui);
                                        setting_toggle_row(
                                            ui,
                                            "opt_tray",
                                            "Minimize to system tray",
                                            "Keep UnSnail running in the Windows notification area when closing the window.",
                                            &mut self.minimize_to_tray,
                                            card_inner_w,
                                        );
                                    });

                                    ui.add_space(SPACE_XL);
                                    settings_section_header(ui, "Storage & Privileges");

                                    settings_card_frame().show(ui, |ui| {
                                        ui.set_min_width(card_inner_w);
                                        ui.set_max_width(card_inner_w);
                                        ui.spacing_mut().item_spacing.y = 0.0;

                                        let backup_dir = backups_root_dir();
                                        settings_action_row(
                                            ui,
                                            card_inner_w,
                                            "Backup directory",
                                            backup_dir.to_string_lossy().as_ref(),
                                            TEXT_SECONDARY,
                                            true,
                                            112.0,
                                            |ui| {
                                                if ui
                                                    .add(toolbar_button("Open Folder"))
                                                    .on_hover_cursor(CursorIcon::PointingHand)
                                                    .clicked()
                                                {
                                                    let _ = fs::create_dir_all(&backup_dir);
                                                    let _ = Command::new("explorer").arg(&backup_dir).spawn();
                                                }
                                            },
                                        );

                                        settings_hairline(ui);

                                        let (priv_text, priv_col, priv_reserve) = if self.elevated {
                                            (
                                                "Administrator: Direct NTFS Master File Table scanning and HKLM cleanup active.",
                                                ACCENT_SUCCESS,
                                                0.0,
                                            )
                                        } else {
                                            (
                                                "Standard User: Elevate to Administrator for NTFS MFT scanning.",
                                                ACCENT_WARNING,
                                                184.0,
                                            )
                                        };
                                        settings_action_row(
                                            ui,
                                            card_inner_w,
                                            "Execution privilege",
                                            priv_text,
                                            priv_col,
                                            false,
                                            priv_reserve,
                                            |ui| {
                                                if ui
                                                    .add(primary_button("Restart as Administrator"))
                                                    .on_hover_cursor(CursorIcon::PointingHand)
                                                    .clicked()
                                                {
                                                    match relaunch_as_admin() {
                                                        Ok(()) => std::process::exit(0),
                                                        Err(e) => self.status_line = e,
                                                    }
                                                }
                                            },
                                        );

                                        settings_hairline(ui);

                                        let mut trigger_check = false;
                                        let mut open_rel: Option<String> = None;
                                        let mut trigger_self_update: Option<(String, String)> = None;
                                        let (upd_msg, upd_col, upd_reserve) = match &self.update_state {
                                            UpdateState::Checking => (
                                                "Checking GitHub Releases...".to_string(),
                                                TEXT_SECONDARY,
                                                148.0,
                                            ),
                                            UpdateState::UpToDate => (
                                                "You are running the latest official release.".to_string(),
                                                ACCENT_SUCCESS,
                                                148.0,
                                            ),
                                            UpdateState::Available { version, .. } => (
                                                format!("Newer release v{version} is available on GitHub."),
                                                ACCENT_WARNING,
                                                268.0,
                                            ),
                                            UpdateState::Unavailable => (
                                                "Unable to reach GitHub Releases (offline or no release published yet).".to_string(),
                                                TEXT_MUTED,
                                                148.0,
                                            ),
                                        };
                                        let version_title = format!("UnSnail v{}", env!("CARGO_PKG_VERSION"));
                                        settings_action_row(
                                            ui,
                                            card_inner_w,
                                            &version_title,
                                            &upd_msg,
                                            upd_col,
                                            false,
                                            upd_reserve,
                                            |ui| {
                                                if ui
                                                    .add(toolbar_button("Check for Updates"))
                                                    .on_hover_cursor(CursorIcon::PointingHand)
                                                    .clicked()
                                                {
                                                    trigger_check = true;
                                                }
                                                if let UpdateState::Available { version, url, asset_url } = &self.update_state {
                                                    let label = if asset_url.is_some() {
                                                        "Install Update"
                                                    } else {
                                                        "Download"
                                                    };
                                                    if ui
                                                        .add_enabled(self.busy_label.is_none(), primary_button(label))
                                                        .on_hover_cursor(CursorIcon::PointingHand)
                                                        .clicked()
                                                    {
                                                        if let Some(asset) = asset_url {
                                                            trigger_self_update = Some((version.clone(), asset.clone()));
                                                        } else {
                                                            open_rel = Some(url.clone());
                                                        }
                                                    }
                                                }
                                            },
                                        );
                                        if trigger_check {
                                            self.spawn_update_check();
                                        }
                                        if let Some((ver, asset)) = trigger_self_update {
                                            self.start_self_update(ver, asset);
                                        }
                                        if let Some(u) = open_rel {
                                            open_external_url(&u);
                                        }
                                    });
                                },
                            );
                        });
                        ui.add_space(SPACE_XL);
                    });
                paint_glow_scrollbar(ui, &opts_out, false);
            });
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context) {
        let modal_open = self.confirm_action.is_some();
        if let Some(act) = &self.confirm_action {
            self.closing_confirm = Some(act.clone());
        }
        let scrim_t = ctx.animate_bool_with_time(
            egui::Id::new("modal_scrim_anim"),
            modal_open,
            anim_time(ANIM_SLOW),
        );
        if scrim_t <= 0.005 {
            if !modal_open {
                self.closing_confirm = None;
            }
            return;
        }
        let eased = if modal_open {
            ease_out_cubic(scrim_t)
        } else {
            ease_in_out_cubic(scrim_t)
        };
        let screen = ctx.screen_rect();
        let alpha = (125.0 * eased).round() as u8;
        ctx.layer_painter(egui::LayerId::new(
            egui::Order::Middle,
            egui::Id::new("modal_scrim_layer"),
        ))
        .rect_filled(screen, CornerRadius::ZERO, Color32::from_black_alpha(alpha));

        let active_modal = self.confirm_action.clone().or_else(|| self.closing_confirm.clone());
        let Some(shown_action) = active_modal else {
            return;
        };

        let mut close_modal = false;
        let mut execute_uninstall: Option<InstalledApp> = None;
        let mut execute_win_uninstall: Option<WindowsStoreApp> = None;
        let mut execute_forced_custom: Option<(String, String)> = None;
        let mut execute_remove_entry: Option<InstalledApp> = None;
        let mut execute_delete_leftovers = false;
        let mut execute_delete_backup: Option<(PathBuf, String)> = None;

        let modal_offset_y = if prefers_reduced_motion() {
            0.0
        } else {
            (1.0 - eased) * 10.0
        };
        egui::Window::new("Confirm")
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .interactable(modal_open)
            .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, modal_offset_y))
            .fixed_size(Vec2::new(430.0, 185.0))
            .show(ctx, |ui| {
                ui.set_opacity(eased);
                match &shown_action {
                ConfirmAction::Uninstall(app) => {
                    ui.label(RichText::new(format!("Uninstall {}?", app.name)).size(14.0).strong().color(TEXT_PRIMARY));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("UnSnail will run the built-in uninstaller and then scan for leftovers.")
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Scan Mode:").color(TEXT_SECONDARY));
                        ui.radio_value(&mut self.scan_mode, ScanMode::Safe, "Safe");
                        ui.radio_value(&mut self.scan_mode, ScanMode::Moderate, "Moderate");
                        ui.radio_value(&mut self.scan_mode, ScanMode::Advanced, "Advanced");
                    });
                    fluent_checkbox(ui, "m_quiet", &mut self.quiet_uninstall, "Silent uninstall (if supported)");
                    fluent_checkbox(ui, "m_kill", &mut self.kill_running_processes, "Stop running application processes first");
                    fluent_checkbox(ui, "m_rp", &mut self.create_restore_point, "Create Windows System Restore Point before uninstall");
                    ui.add_space(12.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(primary_button("Continue")).clicked() {
                            execute_uninstall = Some(app.clone());
                            close_modal = true;
                        }
                        if ui.add(toolbar_button("Cancel")).clicked() {
                            close_modal = true;
                        }
                    });
                }
                ConfirmAction::UninstallWindowsApp(wa) => {
                    ui.label(RichText::new(format!("Remove {}?", wa.display_name)).size(14.0).strong().color(TEXT_PRIMARY));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("UnSnail will remove the AppX package and scan for leftover package data and registry keys.")
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(16.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(primary_button("Uninstall")).clicked() {
                            execute_win_uninstall = Some(wa.clone());
                            close_modal = true;
                        }
                        if ui.add(toolbar_button("Cancel")).clicked() {
                            close_modal = true;
                        }
                    });
                }
                ConfirmAction::ForcedUninstallPrompt => {
                    ui.label(RichText::new("Forced Uninstall").size(14.0).strong().color(TEXT_PRIMARY));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Search leftovers for an already-uninstalled or broken program by name and/or folder path.")
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new("Program Name:").size(11.5).color(TEXT_SECONDARY));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.forced_name)
                            .hint_text("e.g. Roblox, Discord, Spotify")
                            .desired_width(ui.available_width()),
                    );
                    ui.add_space(6.0);
                    ui.label(RichText::new("Folder Path (optional):").size(11.5).color(TEXT_SECONDARY));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.forced_folder)
                            .hint_text("e.g. C:\\Program Files\\ExampleApp")
                            .desired_width(ui.available_width()),
                    );
                    ui.add_space(12.0);
                    let can_go = !self.forced_name.trim().is_empty() || !self.forced_folder.trim().is_empty();
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add_enabled(can_go, primary_button("Scan Leftovers")).clicked() {
                            execute_forced_custom = Some((self.forced_name.clone(), self.forced_folder.clone()));
                            close_modal = true;
                        }
                        if ui.add(toolbar_button("Cancel")).clicked() {
                            close_modal = true;
                        }
                    });
                }
                ConfirmAction::RemoveEntry(app) => {
                    ui.label(RichText::new(format!("Remove entry for {}?", app.name)).size(14.0).strong().color(TEXT_PRIMARY));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Removes only the Windows Uninstall registry entry after saving a .reg backup. Application files are not deleted.")
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(16.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(danger_button("Remove Entry")).clicked() {
                            execute_remove_entry = Some(app.clone());
                            close_modal = true;
                        }
                        if ui.add(toolbar_button("Cancel")).clicked() {
                            close_modal = true;
                        }
                    });
                }
                ConfirmAction::DeleteLeftovers => {
                    let (files_n, reg_n) = self
                        .report
                        .as_ref()
                        .map(|r| {
                            (
                                r.files.iter().filter(|f| f.selected).count(),
                                r.registry.iter().filter(|e| e.selected).count(),
                            )
                        })
                        .unwrap_or((0, 0));

                    ui.label(RichText::new("Delete Selected Leftovers?").size(14.0).strong().color(TEXT_PRIMARY));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Remove {files_n} file/folder items and {reg_n} registry entries."))
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(if self.use_quarantine {
                            "Quarantine backup and .reg export will be saved before removal."
                        } else {
                            "Quarantine backup is disabled. Files will be permanently deleted."
                        })
                        .size(11.5)
                        .color(if self.use_quarantine { ACCENT_SUCCESS } else { ACCENT_WARNING }),
                    );
                    ui.add_space(14.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(danger_button("Delete")).clicked() {
                            execute_delete_leftovers = true;
                            close_modal = true;
                        }
                        if ui.add(toolbar_button("Cancel")).clicked() {
                            close_modal = true;
                        }
                    });
                }
                ConfirmAction::DeleteBackup(path, name) => {
                    ui.label(RichText::new(format!("Delete backup {name}?")).size(14.0).strong().color(TEXT_PRIMARY));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("All quarantined files and registry backup data in this folder will be deleted.")
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(16.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(danger_button("Delete")).clicked() {
                            execute_delete_backup = Some((path.clone(), name.clone()));
                            close_modal = true;
                        }
                        if ui.add(toolbar_button("Cancel")).clicked() {
                            close_modal = true;
                        }
                    });
                }
            }
            });

        if close_modal {
            self.confirm_action = None;
        }
        if let Some(app) = execute_uninstall {
            self.start_scan(app, true);
        }
        if let Some(wa) = execute_win_uninstall {
            self.start_win_app_scan(wa, true);
        }
        if let Some((name, folder)) = execute_forced_custom {
            self.start_custom_scan(name, folder);
        }
        if let Some(app) = execute_remove_entry {
            match remove_uninstall_entry(&app) {
                Ok(backup_dir) => {
                    self.status_line = format!(
                        "Removed entry for {} (backup: {})",
                        app.name,
                        backup_dir.display()
                    );
                    self.selected_app_id = None;
                    self.refresh_apps();
                    self.refresh_backups();
                }
                Err(e) => {
                    self.status_line = format!("Failed to remove entry: {e}");
                }
            }
        }
        if execute_delete_leftovers {
            self.start_cleanup();
        }
        if let Some((path, name)) = execute_delete_backup {
            self.start_delete_backup(path, name);
        }
    }
}

fn ribbon_tab(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let text = RichText::new(label)
        .size(12.5)
        .color(if active { TEXT_PRIMARY } else { TEXT_SECONDARY });
    let galley = ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(12.5), TEXT_PRIMARY);
    let desired = Vec2::new(galley.size().x + 18.0, 30.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);

    if active {
        ui.painter().rect_filled(rect, CornerRadius::same(3), BG_HOVER);
    } else {
        let hover_t = ui.ctx().animate_bool_with_time(
            ui.id().with(("tab_hover", label)),
            resp.hovered(),
            anim_time(ANIM_FAST),
        );
        if hover_t > 0.01 {
            ui.painter().rect_filled(
                rect,
                CornerRadius::same(3),
                lerp_color(BG_CHROME, Color32::from_rgb(44, 44, 48), hover_t),
            );
        }
    }

    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::centered_and_justified(egui::Direction::LeftToRight)),
    );
    child.add(egui::Label::new(text).selectable(false));
    resp
}

fn toolbar_divider(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(1.0, 18.0), Sense::hover());
    ui.painter().vline(rect.center().x, rect.y_range(), Stroke::new(1.0_f32, BORDER_CONTROL));
}

fn status_divider(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(1.0, 12.0), Sense::hover());
    ui.painter().vline(rect.center().x, rect.y_range(), Stroke::new(1.0_f32, BORDER_GRID));
}

fn paint_cell_text(
    painter: &egui::Painter,
    cell: Rect,
    text: &str,
    font: FontId,
    color: Color32,
    right_align: bool,
) {
    if text.is_empty() {
        return;
    }
    let clip = cell.shrink2(Vec2::new(8.0, 0.0));
    if clip.width() <= 6.0 {
        return;
    }
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(clip.width());
    let galley = painter.layout_job(job);
    let pos = if right_align {
        Pos2::new(
            (clip.right() - galley.size().x).max(clip.left()),
            clip.center().y - galley.size().y * 0.5,
        )
    } else {
        Pos2::new(clip.left(), clip.center().y - galley.size().y * 0.5)
    };
    painter.with_clip_rect(clip).galley(pos, galley, color);
}

fn inspector_field(ui: &mut egui::Ui, label: &str, value: &str, mono: bool) {
    ui.label(RichText::new(label).size(11.0).color(TEXT_MUTED));
    let rt = if mono {
        RichText::new(value).monospace().size(11.5).color(TEXT_PRIMARY)
    } else {
        RichText::new(value).size(12.0).color(TEXT_PRIMARY)
    };
    ui.add(egui::Label::new(rt).wrap());
    ui.add_space(6.0);
}

fn confidence_matches(c: Confidence, filter: ConfidenceFilter) -> bool {
    match filter {
        ConfidenceFilter::All => true,
        ConfidenceFilter::HighOnly => c == Confidence::High,
        ConfidenceFilter::HighAndMedium => c == Confidence::High || c == Confidence::Medium,
    }
}

fn confidence_style(c: Confidence) -> (&'static str, Color32) {
    match c {
        Confidence::High => ("HIGH", ACCENT_SUCCESS),
        Confidence::Medium => ("MED", ACCENT_WARNING),
        Confidence::Low => ("LOW", TEXT_MUTED),
    }
}

fn scan_backups() -> Vec<BackupEntry> {
    let root = backups_root_dir();
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let has_reg_backup = path.join("registry_backup.reg").is_file();
        let quarantine_dir = path.join("quarantine");
        let quarantine_count = fs::read_dir(&quarantine_dir)
            .map(|rd| rd.flatten().count())
            .unwrap_or(0);
        let total_bytes = dir_size(&path);
        out.push(BackupEntry {
            name,
            path,
            has_reg_backup,
            quarantine_count,
            total_bytes,
        });
    }
    out.sort_by(|a, b| b.name.cmp(&a.name));
    out
}

fn dir_size(path: &Path) -> u64 {
    walkdir::WalkDir::new(path)
        .into_iter()
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

fn format_install_date(raw: &str) -> String {
    let clean = raw.trim();
    if clean.len() == 8 && clean.chars().all(|c| c.is_ascii_digit()) {
        format!("{}-{}-{}", &clean[0..4], &clean[4..6], &clean[6..8])
    } else {
        clean.to_string()
    }
}

fn format_kb(kb: u64) -> String {
    if kb == 0 {
        String::new()
    } else if kb >= 1024 * 1024 {
        format!("{:.2} GB", kb as f64 / (1024.0 * 1024.0))
    } else if kb >= 1024 {
        format!("{:.1} MB", kb as f64 / 1024.0)
    } else {
        format!("{kb} KB")
    }
}

fn check_github_latest_release() -> UpdateState {
    let Some(bytes) = http_get_https("api.github.com", "/repos/futurist4/unsnail/releases/latest")
    else {
        return UpdateState::Unavailable;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return UpdateState::Unavailable;
    };
    let Some(tag) = val.get("tag_name").and_then(|v| v.as_str()) else {
        return UpdateState::Unavailable;
    };
    let url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/futurist4/unsnail/releases/latest")
        .to_string();
    let asset_url = val
        .get("assets")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter().find_map(|a| {
                let name = a.get("name").and_then(|n| n.as_str())?;
                if name.eq_ignore_ascii_case("unsnail.exe") {
                    a.get("browser_download_url")
                        .and_then(|u| u.as_str())
                        .map(|s| s.to_string())
                } else {
                    None
                }
            })
        });
    let latest_clean = tag.trim().trim_start_matches(['v', 'V']);
    if is_newer_version(latest_clean, env!("CARGO_PKG_VERSION")) {
        UpdateState::Available {
            version: latest_clean.to_string(),
            url,
            asset_url,
        }
    } else {
        UpdateState::UpToDate
    }
}

fn download_and_apply_update(asset_url: &str) -> Result<(), String> {
    let current_exe = env::current_exe().map_err(|e| format!("Cannot locate current executable: {e}"))?;
    let staged_exe = current_exe.with_extension("exe.update");
    let _ = fs::remove_file(&staged_exe);

    let status = Command::new("curl.exe")
        .args([
            "-fsSL",
            "--max-time",
            "120",
            "-H",
            "User-Agent: UnSnail",
            "-o",
            &staged_exe.to_string_lossy(),
            asset_url,
        ])
        .creation_flags(0x08000000)
        .status()
        .map_err(|e| format!("Failed to start update download: {e}"))?;

    if !status.success() {
        let _ = fs::remove_file(&staged_exe);
        return Err("Failed to download update from GitHub Releases".to_string());
    }

    let meta = fs::metadata(&staged_exe).map_err(|e| format!("Downloaded file unreadable: {e}"))?;
    if meta.len() < 1_000_000 {
        let _ = fs::remove_file(&staged_exe);
        return Err("Downloaded update failed size validation".to_string());
    }
    let header = fs::read(&staged_exe)
        .map_err(|e| format!("Failed to validate downloaded binary: {e}"))?;
    if header.get(0..2) != Some(b"MZ") {
        let _ = fs::remove_file(&staged_exe);
        return Err("Downloaded file is not a valid Windows executable".to_string());
    }

    let swap_bat = env::temp_dir().join("unsnail_swap.bat");
    let cur_str = current_exe.to_string_lossy();
    let stg_str = staged_exe.to_string_lossy();
    let script = format!(
        "@echo off\r\ntimeout /t 1 /nobreak >nul\r\nmove /Y \"{stg_str}\" \"{cur_str}\" >nul\r\nstart \"\" \"{cur_str}\"\r\ndel \"%~f0\"\r\n"
    );
    fs::write(&swap_bat, script).map_err(|e| format!("Failed to prepare updater script: {e}"))?;

    Command::new("cmd")
        .args(["/C", &swap_bat.to_string_lossy()])
        .creation_flags(0x08000000)
        .spawn()
        .map_err(|e| format!("Failed to launch updater script: {e}"))?;

    Ok(())
}

fn is_newer_version(latest: &str, current: &str) -> bool {
    let parse = |s: &str| -> (u32, u32, u32) {
        let mut parts = s.split('.').map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .unwrap_or(0)
        });
        (
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        )
    };
    parse(latest) > parse(current)
}

fn format_bytes(b: u64) -> String {
    if b >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", b as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if b >= 1024 * 1024 {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    } else if b >= 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

fn main() -> eframe::Result<()> {
    let preload = thread::spawn(enumerate_installed_apps);
    play_startup_logo_splash();
    let preloaded_apps = preload.join().unwrap_or_else(|_| enumerate_installed_apps());

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1360.0, 820.0])
        .with_min_inner_size([920.0, 560.0]);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        vsync: false,
        wgpu_options: default_wgpu_options(),
        ..Default::default()
    };
    if let Err(e) = eframe::run_native(
        &format!("UnSnail {}", env!("CARGO_PKG_VERSION")),
        options,
        Box::new(move |cc| Ok(Box::new(RevoApp::new(cc, preloaded_apps)))),
    ) {
        show_fatal_error(&format!("Failed to start UnSnail: {e}"));
        return Err(e);
    }
    Ok(())
}
