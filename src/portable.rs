#![windows_subsystem = "windows"]

#[allow(dead_code)]
mod apps;
#[allow(dead_code)]
mod cleaner;
#[allow(dead_code)]
mod icons;
#[allow(dead_code)]
mod scanner;
#[allow(dead_code)]
mod seeds;
#[allow(dead_code)]
mod theme;

use apps::{
    enumerate_installed_apps, enumerate_windows_apps, run_modify_command, run_native_uninstaller,
    uninstall_windows_app, InstalledApp, WindowsStoreApp,
};
use cleaner::{
    backups_root_dir, execute_cleanup, load_settings, remove_uninstall_entry, save_settings,
    terminate_app_processes, AppSettings, CleanupResult,
};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Key, Layout, Margin, Pos2,
    Rect, RichText, Sense, Stroke, Vec2,
};
use icons::{load_app_icon_image, load_windows_app_icon_image};
use scanner::{run_deep_scan, ScanMode, ScanReport};
use seeds::{build_app_seeds, build_windows_app_seeds, AppSeeds};
use std::collections::HashMap;
use std::env;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use theme::{
    anim_time, apply_enterprise_dark_theme, danger_button, default_wgpu_options, ease_in_out_cubic,
    ease_out_cubic, ensure_smooth_drag_hook, fluent_checkbox, http_get_https, lerp_color,
    load_logo_texture, load_window_icon, open_external_url, prefers_reduced_motion, primary_button,
    segmented_control, show_fatal_error, toolbar_button, paint_glow_scrollbar,
    play_startup_logo_splash, ACCENT_BLUE, ACCENT_SUCCESS, ANIM_FAST, ANIM_MED, ANIM_SLOW,
    ANIM_VIEW, BG_CHROME, BG_GRID, BG_HEADER, BG_HOVER, BG_INPUT, BG_ROW_ALT, BG_SELECTED,
    BORDER_CONTROL, BORDER_GRID, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};

const BG_RECENT: Color32 = Color32::from_rgb(38, 28, 56);

#[derive(Clone, Copy, PartialEq, Eq)]
enum PortableTab {
    Desktop,
    StoreApps,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortCol {
    Name,
    Size,
    Date,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftoverTab {
    Files,
    Registry,
}

enum ConfirmKind {
    UninstallDesktop(InstalledApp),
    ForceDesktop(InstalledApp),
    RemoveEntry(InstalledApp),
    UninstallStore(WindowsStoreApp),
    DeleteLeftovers,
}

enum WorkerEvent {
    Progress(String),
    ScanDone {
        app_name: String,
        report: ScanReport,
        note: Option<String>,
    },
    CleanupDone(CleanupResult),
    Error(String),
}

enum UpdateStatus {
    Idle,
    Available { version: String, url: String },
}

struct PortableApp {
    logo: Option<egui::TextureHandle>,
    icons: HashMap<String, egui::TextureHandle>,
    icon_rx: Option<Receiver<(String, egui::ColorImage)>>,
    store_icon_rx: Option<Receiver<(String, egui::ColorImage)>>,
    size_rx: Option<Receiver<(String, u64)>>,
    store_rx: Option<Receiver<Vec<WindowsStoreApp>>>,
    update_rx: Option<Receiver<UpdateStatus>>,
    update_status: UpdateStatus,
    checking_updates: bool,
    update_check_started: Option<std::time::Instant>,
    apps: Vec<InstalledApp>,
    row_cache: Vec<RowCache>,
    filtered_indices: Vec<usize>,
    cache_dirty: bool,
    total_kb: u64,
    store_apps: Vec<WindowsStoreApp>,
    filtered_store_indices: Vec<usize>,
    store_cache_dirty: bool,
    tab: PortableTab,
    last_view_change: f64,
    sort_col: SortCol,
    sort_asc: bool,
    search: String,
    search_open: bool,
    focus_search: bool,
    selected_id: Option<String>,
    selected_store: Option<String>,
    use_quarantine: bool,
    busy_label: Option<String>,
    status_line: String,
    worker_rx: Option<Receiver<WorkerEvent>>,
    active_app: Option<String>,
    report: Option<ScanReport>,
    leftover_tab: LeftoverTab,
    last_cleanup: Option<CleanupResult>,
    confirm: Option<ConfirmKind>,
    closing_modal: Option<(String, String, &'static str, bool)>,
    show_about: bool,
    saved_settings: AppSettings,
}

struct RowCache {
    name_lower: String,
    pub_lower: String,
    display_name: String,
    size_text: String,
    date_text: String,
    is_recent: bool,
}

impl PortableApp {
    fn new(cc: &eframe::CreationContext<'_>, apps: Vec<InstalledApp>) -> Self {
        apply_enterprise_dark_theme(&cc.egui_ctx);
        let logo = load_logo_texture(&cc.egui_ctx);
        let saved = load_settings();
        let tab = if saved.portable_store_tab {
            PortableTab::StoreApps
        } else {
            PortableTab::Desktop
        };
        let mut app = Self {
            logo,
            icons: HashMap::new(),
            icon_rx: None,
            store_icon_rx: None,
            size_rx: None,
            store_rx: None,
            update_rx: None,
            update_status: UpdateStatus::Idle,
            checking_updates: false,
            update_check_started: None,
            apps,
            row_cache: Vec::new(),
            filtered_indices: Vec::new(),
            cache_dirty: true,
            total_kb: 0,
            store_apps: Vec::new(),
            filtered_store_indices: Vec::new(),
            store_cache_dirty: true,
            tab,
            last_view_change: -10.0,
            sort_col: SortCol::Name,
            sort_asc: true,
            search: String::new(),
            search_open: false,
            focus_search: false,
            selected_id: None,
            selected_store: None,
            use_quarantine: saved.use_quarantine,
            busy_label: None,
            status_line: String::new(),
            worker_rx: None,
            active_app: None,
            report: None,
            leftover_tab: LeftoverTab::Files,
            last_cleanup: None,
            confirm: None,
            closing_modal: None,
            show_about: false,
            saved_settings: saved,
        };
        app.rebuild_row_cache();
        app.spawn_icon_loader();
        app.spawn_size_loader();
        app.spawn_store_loader();
        app.spawn_update_check();
        app
    }

    fn rebuild_row_cache(&mut self) {
        let today = chrono::Local::now().date_naive();
        self.total_kb = self.apps.iter().map(|a| a.estimated_size_kb).sum();
        self.row_cache = self
            .apps
            .iter()
            .map(|a| RowCache {
                name_lower: a.name.to_lowercase(),
                pub_lower: a.publisher.to_lowercase(),
                display_name: if a.is_64bit {
                    a.name.clone()
                } else {
                    format!("{} (32-bit)", a.name)
                },
                size_text: format_kb(a.estimated_size_kb),
                date_text: format_date(&a.install_date),
                is_recent: is_recently_installed(&a.install_date, today),
            })
            .collect();
        self.cache_dirty = true;
    }

    fn ensure_filtered(&mut self) {
        if !self.cache_dirty {
            return;
        }
        let q = self.search.trim().to_lowercase();
        let mut indices: Vec<usize> = self
            .row_cache
            .iter()
            .enumerate()
            .filter(|(_, c)| q.is_empty() || c.name_lower.contains(&q) || c.pub_lower.contains(&q))
            .map(|(i, _)| i)
            .collect();

        let apps = &self.apps;
        let cache = &self.row_cache;
        let sort_col = self.sort_col;
        let sort_asc = self.sort_asc;
        indices.sort_by(|&a, &b| {
            let ord = match sort_col {
                SortCol::Name => cache[a].name_lower.cmp(&cache[b].name_lower),
                SortCol::Size => apps[a].estimated_size_kb.cmp(&apps[b].estimated_size_kb),
                SortCol::Date => apps[a].install_date.cmp(&apps[b].install_date),
            };
            if sort_asc { ord } else { ord.reverse() }
        });
        self.filtered_indices = indices;
        self.cache_dirty = false;
    }

    fn selected_desktop_app(&self) -> Option<InstalledApp> {
        let id = self.selected_id.as_deref()?;
        self.apps.iter().find(|a| a.id == id).cloned()
    }

    fn spawn_icon_loader(&mut self) {
        let apps = self.apps.clone();
        let store_apps = self.store_apps.clone();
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
            for wa in store_apps {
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

    fn spawn_store_loader(&mut self) {
        let (tx, rx) = mpsc::channel();
        self.store_rx = Some(rx);
        thread::spawn(move || {
            let list = enumerate_windows_apps();
            let _ = tx.send(list);
        });
    }

    fn spawn_update_check(&mut self) {
        let (tx, rx) = mpsc::channel();
        self.update_rx = Some(rx);
        self.checking_updates = true;
        self.update_check_started = Some(std::time::Instant::now());
        thread::spawn(move || {
            let status = check_latest_release();
            let _ = tx.send(status);
        });
    }

    fn refresh(&mut self) {
        self.apps = enumerate_installed_apps();
        self.icons.clear();
        self.rebuild_row_cache();
        self.spawn_icon_loader();
        self.spawn_size_loader();
        self.spawn_store_loader();
        self.status_line.clear();
    }

    fn start_desktop_uninstall(&mut self, app: InstalledApp, run_native: bool) {
        if self.busy_label.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        self.busy_label = Some(if run_native {
            format!("Uninstalling {}...", app.name)
        } else {
            format!("Scanning leftovers for {}...", app.name)
        });
        self.status_line = self.busy_label.clone().unwrap_or_default();
        self.last_cleanup = None;

        thread::spawn(move || {
            let seeds: AppSeeds = build_app_seeds(&app);
            let _ = terminate_app_processes(seeds.install_location.as_deref(), &seeds.exe_names);
            let mut note = None;
            if run_native {
                match run_native_uninstaller(&app, false) {
                    Ok(code) => note = Some(format!("Uninstaller exited ({code})")),
                    Err(e) => {
                        let _ = tx.send(WorkerEvent::Error(e));
                        return;
                    }
                }
            }
            let _ = tx.send(WorkerEvent::Progress(format!(
                "Scanning leftovers for {}...",
                app.name
            )));
            let report = run_deep_scan(&seeds, ScanMode::Moderate);
            let _ = tx.send(WorkerEvent::ScanDone {
                app_name: app.name,
                report,
                note,
            });
        });
    }

    fn start_store_uninstall(&mut self, wa: WindowsStoreApp, run_remove: bool) {
        if self.busy_label.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        self.busy_label = Some(format!("Removing {}...", wa.display_name));
        self.status_line = self.busy_label.clone().unwrap_or_default();
        self.last_cleanup = None;

        thread::spawn(move || {
            let seeds = build_windows_app_seeds(&wa);
            if run_remove {
                if let Err(e) = uninstall_windows_app(&wa) {
                    let _ = tx.send(WorkerEvent::Error(e));
                    return;
                }
            }
            let _ = tx.send(WorkerEvent::Progress(format!(
                "Scanning leftovers for {}...",
                wa.display_name
            )));
            let report = run_deep_scan(&seeds, ScanMode::Moderate);
            let _ = tx.send(WorkerEvent::ScanDone {
                app_name: wa.display_name,
                report,
                note: None,
            });
        });
    }

    fn start_cleanup(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        let Some(report) = self.report.clone() else {
            return;
        };
        let app_name = self.active_app.clone().unwrap_or_else(|| "App".to_string());
        let use_q = self.use_quarantine;
        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        self.busy_label = Some(format!("Cleaning leftovers for {app_name}..."));
        self.status_line = self.busy_label.clone().unwrap_or_default();

        thread::spawn(move || {
            let res = execute_cleanup(&app_name, &report.files, &report.registry, use_q);
            let _ = tx.send(WorkerEvent::CleanupDone(res));
        });
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        let mut icon_disc = false;
        let mut loaded = 0usize;
        if let Some(rx) = &self.icon_rx {
            while loaded < 4 {
                match rx.try_recv() {
                    Ok((id, img)) => {
                        let tex = ctx.load_texture(
                            format!("p_icon_{id}"),
                            img,
                            egui::TextureOptions::LINEAR,
                        );
                        self.icons.insert(id, tex);
                        loaded += 1;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        icon_disc = true;
                        break;
                    }
                }
            }
        }
        if icon_disc {
            self.icon_rx = None;
        }
        let mut s_icon_disc = false;
        if let Some(rx) = &self.store_icon_rx {
            while loaded < 8 {
                match rx.try_recv() {
                    Ok((id, img)) => {
                        let tex = ctx.load_texture(
                            format!("p_icon_{id}"),
                            img,
                            egui::TextureOptions::LINEAR,
                        );
                        self.icons.insert(id, tex);
                        loaded += 1;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        s_icon_disc = true;
                        break;
                    }
                }
            }
        }
        if s_icon_disc {
            self.store_icon_rx = None;
        }
        if loaded > 0 {
            ctx.request_repaint();
        }

        let mut size_disc = false;
        let mut size_updated = false;
        if let Some(rx) = &self.size_rx {
            loop {
                match rx.try_recv() {
                    Ok((id, kb)) => {
                        if let Some(pos) = self.apps.iter().position(|a| a.id == id) {
                            let prev = self.apps[pos].estimated_size_kb;
                            if kb > prev {
                                self.apps[pos].estimated_size_kb = kb;
                                self.total_kb = self.total_kb.saturating_sub(prev).saturating_add(kb);
                                if let Some(rc) = self.row_cache.get_mut(pos) {
                                    rc.size_text = format_kb(kb);
                                }
                                if self.sort_col == SortCol::Size {
                                    self.cache_dirty = true;
                                }
                                size_updated = true;
                            }
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        size_disc = true;
                        break;
                    }
                }
            }
        }
        if size_disc {
            self.size_rx = None;
        }
        if size_updated {
            ctx.request_repaint();
        }

        if let Some(rx) = &self.store_rx {
            if let Ok(list) = rx.try_recv() {
                self.store_apps = list;
                self.store_cache_dirty = true;
                self.store_rx = None;
                let store_clone = self.store_apps.clone();
                let (tx, irx) = mpsc::channel();
                self.store_icon_rx = Some(irx);
                thread::spawn(move || {
                    for w in store_clone {
                        if let Some(img) = load_windows_app_icon_image(&w) {
                            if tx.send((format!("winapp:{}", w.full_name), img)).is_err() {
                                return;
                            }
                        }
                    }
                });
                ctx.request_repaint();
            }
        }

        if let Some(rx) = &self.update_rx {
            match rx.try_recv() {
                Ok(st) => {
                    self.update_status = st;
                    self.checking_updates = false;
                    self.update_check_started = None;
                    self.update_rx = None;
                    if self.status_line == "Checking for updates..." {
                        self.status_line.clear();
                    }
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.checking_updates = false;
                    self.update_check_started = None;
                    self.update_rx = None;
                    if self.status_line == "Checking for updates..." {
                        self.status_line.clear();
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {
                    if let Some(started) = self.update_check_started {
                        if started.elapsed() >= std::time::Duration::from_secs(10) {
                            self.checking_updates = false;
                            self.update_check_started = None;
                            self.update_rx = None;
                            if self.status_line == "Checking for updates..." {
                                self.status_line.clear();
                            }
                            ctx.request_repaint();
                        } else {
                            ctx.request_repaint_after(std::time::Duration::from_millis(250));
                        }
                    }
                }
            }
        }

        let mut finished = false;
        let mut refresh_sizes = false;
        if let Some(rx) = &self.worker_rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    WorkerEvent::Progress(msg) => {
                        self.busy_label = Some(msg.clone());
                        self.status_line = msg;
                    }
                    WorkerEvent::ScanDone {
                        app_name,
                        report,
                        note,
                    } => {
                        finished = true;
                        let prefix = note.map(|n| format!("{n}  ·  ")).unwrap_or_default();
                        self.status_line = format!(
                            "{prefix}{} files and {} registry items found",
                            report.files.len(),
                            report.registry.len()
                        );
                        self.active_app = Some(app_name);
                        self.report = Some(report);
                        self.leftover_tab = LeftoverTab::Files;
                        self.last_view_change = ctx.input(|i| i.time);
                    }
                    WorkerEvent::CleanupDone(res) => {
                        finished = true;
                        self.status_line = format!(
                            "Removed {} files and {} registry entries",
                            res.files_deleted, res.reg_deleted
                        );
                        self.last_cleanup = None;
                        self.report = None;
                        self.active_app = None;
                        self.last_view_change = ctx.input(|i| i.time);
                        self.apps = enumerate_installed_apps();
                        self.store_apps = enumerate_windows_apps();
                        self.store_cache_dirty = true;
                        refresh_sizes = true;
                        ctx.request_repaint();
                    }
                    WorkerEvent::Error(err) => {
                        finished = true;
                        self.status_line = err;
                    }
                }
            }
        }
        if finished {
            self.busy_label = None;
            self.worker_rx = None;
        }
        if refresh_sizes {
            self.rebuild_row_cache();
            self.spawn_size_loader();
        }
        if self.busy_label.is_some() {
            ctx.request_repaint();
        }
    }
}

impl eframe::App for PortableApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ensure_smooth_drag_hook();
        if ctx.input(|i| i.viewport().close_requested()) && self.busy_label.is_none() {
            std::process::exit(0);
        }
        self.poll_background(ctx);

        ctx.input(|i| {
            if i.modifiers.ctrl && i.key_pressed(Key::F) && self.report.is_none() {
                self.search_open = true;
                self.focus_search = true;
            }
            if i.key_pressed(Key::F5) && self.busy_label.is_none() {
                self.refresh();
            }
            if i.key_pressed(Key::Escape) {
                if self.confirm.is_some() {
                    self.confirm = None;
                } else if self.show_about {
                    self.show_about = false;
                } else if self.search_open {
                    self.search_open = false;
                    if !self.search.is_empty() {
                        self.search.clear();
                        self.cache_dirty = true;
                        self.store_cache_dirty = true;
                    }
                }
            }
        });

        egui::TopBottomPanel::top("portable_menu")
            .exact_height(30.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(BG_CHROME)
                    .inner_margin(Margin::symmetric(8, 0)),
            )
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                ui.painter().hline(
                    ctx.screen_rect().x_range(),
                    rect.bottom(),
                    Stroke::new(1.0_f32, BORDER_GRID),
                );
                ui.horizontal_centered(|ui| {
                    let bar_bottom = rect.bottom();
                    egui::menu::bar(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                    ui.menu_button("File", |ui| {
                        if ui.button("Export to HTML...").clicked() {
                            match export_apps_html(&self.apps) {
                                Ok(path) => {
                                    self.status_line = format!("Exported list to {}", path.display());
                                    open_url(&path.to_string_lossy());
                                }
                                Err(e) => self.status_line = e,
                            }
                            ui.close_menu();
                        }
                        if ui.button("Open Backups Folder").clicked() {
                            let dir = backups_root_dir();
                            let _ = std::fs::create_dir_all(&dir);
                            let _ = Command::new("explorer").arg(&dir).spawn();
                            ui.close_menu();
                        }
                        if ui
                            .add_enabled(self.busy_label.is_none(), egui::Button::new("Refresh (F5)"))
                            .clicked()
                        {
                            self.refresh();
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Exit").clicked() {
                            if self.busy_label.is_none() {
                                std::process::exit(0);
                            }
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            ui.close_menu();
                        }
                        auto_close_menu_on_leave(ui, bar_bottom);
                    });

                    ui.menu_button("Action", |ui| {
                        let busy = self.busy_label.is_some();
                        if self.tab == PortableTab::Desktop {
                            let sel = self.selected_desktop_app();
                            if ui
                                .add_enabled(sel.is_some() && !busy, egui::Button::new("Uninstall"))
                                .clicked()
                            {
                                if let Some(a) = sel.clone() {
                                    self.confirm = Some(ConfirmKind::UninstallDesktop(a));
                                }
                                ui.close_menu();
                            }
                            if ui
                                .add_enabled(sel.is_some() && !busy, egui::Button::new("Force Removal"))
                                .clicked()
                            {
                                if let Some(a) = sel.clone() {
                                    self.confirm = Some(ConfirmKind::ForceDesktop(a));
                                }
                                ui.close_menu();
                            }
                            let has_mod = sel.as_ref().is_some_and(|a| !a.modify_path.is_empty());
                            if ui
                                .add_enabled(has_mod && !busy, egui::Button::new("Modify"))
                                .clicked()
                            {
                                if let Some(a) = sel.clone() {
                                    thread::spawn(move || {
                                        let _ = run_modify_command(&a);
                                    });
                                }
                                ui.close_menu();
                            }
                            if ui
                                .add_enabled(sel.is_some() && !busy, egui::Button::new("Remove Entry"))
                                .clicked()
                            {
                                if let Some(a) = sel.clone() {
                                    self.confirm = Some(ConfirmKind::RemoveEntry(a));
                                }
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui
                                .add_enabled(sel.is_some(), egui::Button::new("Registry Entry"))
                                .clicked()
                            {
                                if let Some(a) = &sel {
                                    open_registry_key(&a.registry_key_path);
                                }
                                ui.close_menu();
                            }
                            let has_dir = sel
                                .as_ref()
                                .is_some_and(|a| !a.install_location.is_empty() && Path::new(&a.install_location).exists());
                            if ui
                                .add_enabled(has_dir, egui::Button::new("Installation Folder"))
                                .clicked()
                            {
                                if let Some(a) = &sel {
                                    let _ = Command::new("explorer").arg(&a.install_location).spawn();
                                }
                                ui.close_menu();
                            }
                            let has_url = sel.as_ref().is_some_and(|a| !a.url_info_about.is_empty());
                            if ui
                                .add_enabled(has_url, egui::Button::new("Program Website"))
                                .clicked()
                            {
                                if let Some(a) = &sel {
                                    open_url(&a.url_info_about);
                                }
                                ui.close_menu();
                            }
                            if ui
                                .add_enabled(sel.is_some(), egui::Button::new("Search Online"))
                                .clicked()
                            {
                                if let Some(a) = &sel {
                                    open_url(&format!(
                                        "https://www.google.com/search?q={}",
                                        a.name.replace(' ', "+")
                                    ));
                                }
                                ui.close_menu();
                            }
                        } else {
                            let sel = self.selected_store.as_deref().and_then(|id| {
                                self.store_apps.iter().find(|w| w.full_name == id).cloned()
                            });
                            if ui
                                .add_enabled(sel.is_some() && !busy, egui::Button::new("Uninstall"))
                                .clicked()
                            {
                                if let Some(w) = sel {
                                    self.confirm = Some(ConfirmKind::UninstallStore(w));
                                }
                                ui.close_menu();
                            }
                        }
                        auto_close_menu_on_leave(ui, bar_bottom);
                    });

                    ui.menu_button("View", |ui| {
                        if ui
                            .selectable_label(self.tab == PortableTab::Desktop, "Desktop Apps")
                            .clicked()
                        {
                            self.report = None;
                            self.tab = PortableTab::Desktop;
                            self.last_view_change = ui.ctx().input(|i| i.time);
                            ui.close_menu();
                        }
                        if ui
                            .selectable_label(self.tab == PortableTab::StoreApps, "Windows Store Apps")
                            .clicked()
                        {
                            self.report = None;
                            self.tab = PortableTab::StoreApps;
                            self.last_view_change = ui.ctx().input(|i| i.time);
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Sort by Name").clicked() {
                            self.sort_col = SortCol::Name;
                            self.sort_asc = true;
                            self.cache_dirty = true;
                            ui.close_menu();
                        }
                        if ui.button("Sort by Size").clicked() {
                            self.sort_col = SortCol::Size;
                            self.sort_asc = false;
                            self.cache_dirty = true;
                            ui.close_menu();
                        }
                        if ui.button("Sort by Installed On").clicked() {
                            self.sort_col = SortCol::Date;
                            self.sort_asc = false;
                            self.cache_dirty = true;
                            ui.close_menu();
                        }
                        auto_close_menu_on_leave(ui, bar_bottom);
                    });

                    ui.menu_button("Help", |ui| {
                        if ui.button("Check for Updates").clicked() {
                            self.spawn_update_check();
                            ui.close_menu();
                        }
                        if ui.button("GitHub Repository").clicked() {
                            open_url("https://github.com/futurist4/unsnail");
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("About UnSnail Portable").clicked() {
                            self.show_about = true;
                            ui.close_menu();
                        }
                        auto_close_menu_on_leave(ui, bar_bottom);
                    });
                    if self.report.is_none() {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let (btn_rect, resp) =
                                ui.allocate_exact_size(Vec2::splat(22.0), Sense::click());
                            let resp = resp
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text("Search (Ctrl+F)");
                            let hov_t = ease_out_cubic(ctx.animate_bool_with_time(
                                egui::Id::new("p_lens_hov"),
                                resp.hovered(),
                                anim_time(ANIM_FAST),
                            ));
                            let raw_search_t = ctx.animate_bool_with_time(
                                egui::Id::new("p_search_open"),
                                self.search_open,
                                anim_time(ANIM_MED),
                            );
                            let search_t = if self.search_open {
                                ease_out_cubic(raw_search_t)
                            } else {
                                ease_in_out_cubic(raw_search_t)
                            };
                            let fill = lerp_color(
                                lerp_color(Color32::TRANSPARENT, BG_HOVER, hov_t),
                                BG_SELECTED,
                                search_t,
                            );
                            if fill.a() > 2 {
                                ui.painter().rect_filled(btn_rect, CornerRadius::same(4), fill);
                            }
                            let stroke_col = lerp_color(
                                lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, hov_t),
                                ACCENT_BLUE,
                                search_t,
                            );
                            let scale = 1.0 + 0.06 * search_t;
                            let c = Pos2::new(btn_rect.center().x - 1.5, btn_rect.center().y - 1.5);
                            ui.painter()
                                .circle_stroke(c, 4.2 * scale, Stroke::new(1.5_f32, stroke_col));
                            ui.painter().line_segment(
                                [
                                    Pos2::new(c.x + 3.0 * scale, c.y + 3.0 * scale),
                                    Pos2::new(c.x + 6.3 * scale, c.y + 6.3 * scale),
                                ],
                                Stroke::new(1.7_f32, stroke_col),
                            );
                            if resp.clicked() {
                                self.search_open = !self.search_open;
                                if self.search_open {
                                    self.focus_search = true;
                                } else if !self.search.is_empty() {
                                    self.search.clear();
                                    self.cache_dirty = true;
                                    self.store_cache_dirty = true;
                                }
                            }

                            if search_t > 0.004 {
                                let target_w = 204.0_f32;
                                let pill_w = (target_w * search_t).max(1.0);
                                let pill_h = 22.0_f32;
                                let (pill_rect, _) =
                                    ui.allocate_exact_size(Vec2::new(pill_w, pill_h), Sense::hover());
                                let edit_id = egui::Id::new("p_inline_search_input");
                                let has_focus = ctx.memory(|m| m.has_focus(edit_id));
                                let focus_t = ctx.animate_bool_with_time(
                                    egui::Id::new("p_search_foc"),
                                    has_focus && self.search_open,
                                    anim_time(ANIM_FAST),
                                );
                                let border_c = lerp_color(BORDER_CONTROL, ACCENT_BLUE, focus_t);
                                let alpha_scale = search_t.clamp(0.0, 1.0);
                                let bg_c = Color32::from_rgba_unmultiplied(
                                    BG_INPUT.r(),
                                    BG_INPUT.g(),
                                    BG_INPUT.b(),
                                    (255.0 * alpha_scale).round() as u8,
                                );
                                let stroke_c = Color32::from_rgba_unmultiplied(
                                    border_c.r(),
                                    border_c.g(),
                                    border_c.b(),
                                    (255.0 * alpha_scale).round() as u8,
                                );
                                ui.painter().rect(
                                    pill_rect,
                                    CornerRadius::same(4),
                                    bg_c,
                                    Stroke::new(1.0_f32, stroke_c),
                                    egui::StrokeKind::Inside,
                                );

                                let has_text = !self.search.is_empty();
                                let clear_reserve = if has_text { 20.0 } else { 4.0 };
                                let fixed_inner = Rect::from_min_size(
                                    Pos2::new(pill_rect.left() + 7.0, pill_rect.top()),
                                    Vec2::new(target_w - 7.0 - clear_reserve, pill_h),
                                );
                                let mut child = ui.new_child(
                                    egui::UiBuilder::new()
                                        .max_rect(fixed_inner)
                                        .layout(Layout::left_to_right(Align::Center)),
                                );
                                child.set_clip_rect(pill_rect.shrink(1.0));
                                child.set_opacity(alpha_scale);
                                let edit = egui::TextEdit::singleline(&mut self.search)
                                    .id(edit_id)
                                    .frame(false)
                                    .hint_text("Search programs...")
                                    .font(FontId::proportional(12.0))
                                    .desired_width(fixed_inner.width())
                                    .margin(Margin::symmetric(0, 3));
                                let edit_resp = child.add(edit);
                                if edit_resp.changed() {
                                    self.cache_dirty = true;
                                    self.store_cache_dirty = true;
                                }
                                if self.focus_search && self.search_open && search_t > 0.05 {
                                    edit_resp.request_focus();
                                    self.focus_search = false;
                                } else if !self.search_open && edit_resp.has_focus() {
                                    edit_resp.surrender_focus();
                                }

                                if has_text && pill_w > 36.0 {
                                    let x_rect = Rect::from_center_size(
                                        Pos2::new(pill_rect.right() - 11.0, pill_rect.center().y),
                                        Vec2::splat(16.0),
                                    );
                                    if pill_rect.contains(x_rect.center()) {
                                        let x_resp = ui
                                            .interact(
                                                x_rect,
                                                egui::Id::new("p_search_clear_x"),
                                                Sense::click(),
                                            )
                                            .on_hover_cursor(CursorIcon::PointingHand)
                                            .on_hover_text("Clear");
                                        let x_hov = ctx.animate_bool_with_time(
                                            egui::Id::new("p_search_xhov"),
                                            x_resp.hovered(),
                                            anim_time(ANIM_FAST),
                                        );
                                        if x_hov > 0.01 {
                                            ui.painter().circle_filled(
                                                x_rect.center(),
                                                7.0,
                                                lerp_color(Color32::TRANSPARENT, BG_HOVER, x_hov),
                                            );
                                        }
                                        let xc = lerp_color(TEXT_MUTED, TEXT_PRIMARY, x_hov);
                                        let c = x_rect.center();
                                        let r = 3.2;
                                        ui.painter().line_segment(
                                            [Pos2::new(c.x - r, c.y - r), Pos2::new(c.x + r, c.y + r)],
                                            Stroke::new(1.4_f32, xc),
                                        );
                                        ui.painter().line_segment(
                                            [Pos2::new(c.x + r, c.y - r), Pos2::new(c.x - r, c.y + r)],
                                            Stroke::new(1.4_f32, xc),
                                        );
                                        if x_resp.clicked() {
                                            self.search.clear();
                                            self.cache_dirty = true;
                                            self.store_cache_dirty = true;
                                            self.focus_search = true;
                                        }
                                    }
                                }
                            }
                        });
                    }
                    });
                });
            });

        egui::TopBottomPanel::bottom("portable_bottom")
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(BG_CHROME)
                    .inner_margin(Margin::symmetric(12, 6)),
            )
            .show(ctx, |ui| {
                let bar_rect = ui.max_rect();
                ui.painter().hline(
                    ctx.screen_rect().x_range(),
                    bar_rect.top() - 6.0,
                    Stroke::new(1.0_f32, BORDER_GRID),
                );
                if self.busy_label.is_some() {
                    let t = ui.ctx().input(|i| i.time) as f32;
                    let phase = (t * 0.85) % 1.0;
                    let beam_w = (bar_rect.width() * 0.28).max(70.0);
                    let x0 = bar_rect.left() - beam_w + (bar_rect.width() + beam_w) * phase;
                    let beam = Rect::from_min_size(
                        Pos2::new(x0.max(bar_rect.left()), bar_rect.top() - 6.0),
                        Vec2::new(
                            (x0 + beam_w).min(bar_rect.right()) - x0.max(bar_rect.left()),
                            2.0,
                        ),
                    );
                    if beam.width() > 0.0 {
                        ui.painter().rect_filled(beam, CornerRadius::same(1), ACCENT_BLUE);
                    }
                }

                ui.horizontal(|ui| {
                    if let Some(busy) = &self.busy_label {
                        ui.label(RichText::new(busy).size(11.5).color(TEXT_PRIMARY));
                    } else if !self.status_line.is_empty() {
                        ui.label(RichText::new(&self.status_line).size(11.5).color(TEXT_SECONDARY));
                    } else if self.tab == PortableTab::Desktop {
                        ui.label(
                            RichText::new(format!(
                                "{} programs  ·  {} total",
                                self.apps.len(),
                                format_kb(self.total_kb)
                            ))
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                        );
                    } else {
                        ui.label(
                            RichText::new(format!("{} Store apps", self.store_apps.len()))
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        if self.checking_updates {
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
                            if let UpdateStatus::Available { version, url } = &self.update_status {
                                let url_clone = url.clone();
                                if ui
                                    .link(
                                        RichText::new(format!("Update v{version}"))
                                            .size(11.0)
                                            .color(ACCENT_BLUE),
                                    )
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    open_url(&url_clone);
                                }
                            }
                        }
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_GRID).inner_margin(Margin::ZERO))
            .show(ctx, |ui| {
                if !prefers_reduced_motion() {
                    let now = ctx.input(|i| i.time);
                    let elapsed = (now - self.last_view_change).clamp(0.0, ANIM_VIEW);
                    let view_t = (elapsed / ANIM_VIEW) as f32;
                    let eased = ease_out_cubic(view_t);
                    if view_t < 1.0 {
                        ctx.request_repaint();
                    }
                    let slide_y = (1.0 - eased) * 5.0;
                    if slide_y > 0.05 {
                        ui.add_space(slide_y);
                    }
                    ui.set_opacity(0.25 + 0.75 * eased);
                }

                if self.report.is_some() {
                    self.render_leftovers(ui);
                } else {
                    match self.tab {
                        PortableTab::Desktop => self.render_desktop_list(ui),
                        PortableTab::StoreApps => self.render_store_list(ui),
                    }
                }
            });

        self.render_confirm_modal(ctx);
        if self.saved_settings.use_quarantine != self.use_quarantine
            || self.saved_settings.portable_store_tab != (self.tab == PortableTab::StoreApps)
        {
            self.saved_settings.use_quarantine = self.use_quarantine;
            self.saved_settings.portable_store_tab = self.tab == PortableTab::StoreApps;
            save_settings(&self.saved_settings);
        }
        if self.show_about {
            let mut open = true;
            egui::Window::new("About UnSnail Portable")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .fixed_size(Vec2::new(340.0, 120.0))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        if let Some(tex) = &self.logo {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
                            ui.painter().image(
                                tex.id(),
                                r,
                                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                                Color32::WHITE,
                            );
                        }
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!("UnSnail Portable {}", env!("CARGO_PKG_VERSION")))
                                    .size(14.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new("Native Windows uninstaller and deep leftover cleaner.")
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                            );
                        });
                    });
                    ui.add_space(10.0);
                    ui.label(RichText::new("Created by futurista").size(11.5).color(TEXT_MUTED));
                });
            if !open {
                self.show_about = false;
            }
        }
    }
}

impl PortableApp {
    fn render_desktop_list(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing.y = 0.0;
        self.ensure_filtered();

        let total_w = ui.available_width();
        let col_size = 76.0;
        let col_date = 96.0;
        let col_name = (total_w - col_size - col_date - 12.0).max(180.0);
        let widths = [col_name, col_size, col_date];

        let header_h = 24.0;
        let (hrect, _) = ui.allocate_exact_size(Vec2::new(total_w, header_h), Sense::hover());
        ui.painter().rect_filled(hrect, CornerRadius::ZERO, BG_HEADER);
        ui.painter().hline(hrect.x_range(), hrect.bottom(), Stroke::new(1.0_f32, BORDER_GRID));

        let headers = [
            ("Program Name", SortCol::Name, false),
            ("Size", SortCol::Size, true),
            ("Installed On", SortCol::Date, true),
        ];
        let mut x = hrect.left();
        for (i, (label, col, right_align)) in headers.into_iter().enumerate() {
            let cell = Rect::from_min_size(Pos2::new(x, hrect.top()), Vec2::new(widths[i], header_h));
            let resp = ui
                .interact(cell, ui.id().with(("phdr", i)), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            if resp.hovered() {
                ui.painter().rect_filled(cell, CornerRadius::ZERO, BG_HOVER);
            }
            if resp.clicked() {
                if self.sort_col == col {
                    self.sort_asc = !self.sort_asc;
                } else {
                    self.sort_col = col;
                    self.sort_asc = col == SortCol::Name;
                }
                self.cache_dirty = true;
            }
            let arrow = if self.sort_col == col {
                if self.sort_asc { " ▲" } else { " ▼" }
            } else {
                ""
            };
            paint_text(
                ui.painter(),
                cell,
                &format!("{label}{arrow}"),
                FontId::proportional(12.0),
                if self.sort_col == col { TEXT_PRIMARY } else { TEXT_SECONDARY },
                right_align,
            );
            if i + 1 < widths.len() {
                ui.painter().vline(
                    cell.right(),
                    (cell.top() + 6.0)..=(cell.bottom() - 6.0),
                    Stroke::new(1.0_f32, BORDER_GRID),
                );
            }
            x += widths[i];
        }

        let mut next_sel = self.selected_id.clone();
        let mut trigger: Option<ConfirmKind> = None;

        let scroll_out = egui::ScrollArea::vertical()
            .id_salt("portable_desktop_scroll")
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show_rows(ui, 22.0, self.filtered_indices.len(), |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for (offset, &app_idx) in self.filtered_indices[range.clone()].iter().enumerate() {
                    let row_i = range.start + offset;
                    let app = &self.apps[app_idx];
                    let rc = &self.row_cache[app_idx];
                    let is_sel = next_sel.as_deref() == Some(app.id.as_str());
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::click());
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);

                    let base_bg = if rc.is_recent {
                        BG_RECENT
                    } else if row_i % 2 == 1 {
                        BG_ROW_ALT
                    } else {
                        BG_GRID
                    };
                    let hov_t = ui.ctx().animate_bool_with_time(
                        ui.id().with(("pd_hov", &app.id)),
                        resp.hovered() && !is_sel,
                        anim_time(ANIM_FAST),
                    );
                    let sel_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
                        ui.id().with(("pd_sel", &app.id)),
                        is_sel,
                        anim_time(ANIM_FAST),
                    ));
                    let bg = lerp_color(lerp_color(base_bg, BG_HOVER, hov_t), BG_SELECTED, sel_t);
                    ui.painter().rect_filled(rect, CornerRadius::ZERO, bg);
                    if sel_t > 0.02 {
                        let bar_h = (rect.height() - 4.0) * sel_t;
                        let bar = Rect::from_center_size(
                            Pos2::new(rect.left() + 1.5, rect.center().y),
                            Vec2::new(2.5, bar_h),
                        );
                        ui.painter().rect_filled(bar, CornerRadius::same(1), ACCENT_BLUE);
                    }
                    ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, Color32::from_rgb(33, 33, 36)));

                    let icon_rect = Rect::from_min_size(
                        Pos2::new((rect.left() + 8.0).round(), (rect.center().y - 8.0).round()),
                        Vec2::splat(16.0),
                    );
                    if let Some(tex) = self.icons.get(&app.id) {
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

                    let name_rect = Rect::from_min_max(
                        Pos2::new(icon_rect.right() + 5.0, rect.top()),
                        Pos2::new(rect.left() + col_name, rect.bottom()),
                    );
                    paint_text(
                        ui.painter(),
                        name_rect,
                        &rc.display_name,
                        FontId::proportional(12.0),
                        TEXT_PRIMARY,
                        false,
                    );

                    ui.painter().text(
                        Pos2::new(rect.left() + col_name + col_size - 8.0, rect.center().y),
                        Align2::RIGHT_CENTER,
                        &rc.size_text,
                        FontId::proportional(11.5),
                        TEXT_SECONDARY,
                    );

                    ui.painter().text(
                        Pos2::new(rect.left() + col_name + col_size + col_date - 8.0, rect.center().y),
                        Align2::RIGHT_CENTER,
                        &rc.date_text,
                        FontId::proportional(11.5),
                        TEXT_MUTED,
                    );

                    if resp.clicked() {
                        next_sel = Some(app.id.clone());
                    }
                    if resp.double_clicked() && self.busy_label.is_none() {
                        next_sel = Some(app.id.clone());
                        trigger = Some(ConfirmKind::UninstallDesktop(app.clone()));
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Uninstall").clicked() && self.busy_label.is_none() {
                            trigger = Some(ConfirmKind::UninstallDesktop(app.clone()));
                            ui.close_menu();
                        }
                        if ui.button("Force Removal").clicked() && self.busy_label.is_none() {
                            trigger = Some(ConfirmKind::ForceDesktop(app.clone()));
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
                        if ui.button("Remove Entry").clicked() && self.busy_label.is_none() {
                            trigger = Some(ConfirmKind::RemoveEntry(app.clone()));
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Registry Entry").clicked() {
                            open_registry_key(&app.registry_key_path);
                            ui.close_menu();
                        }
                        if !app.install_location.is_empty()
                            && Path::new(&app.install_location).exists()
                            && ui.button("Installation Folder").clicked()
                        {
                            let _ = Command::new("explorer").arg(&app.install_location).spawn();
                            ui.close_menu();
                        }
                        if !app.url_info_about.is_empty() && ui.button("Program Website").clicked() {
                            open_url(&app.url_info_about);
                            ui.close_menu();
                        }
                        if ui.button("Search Online").clicked() {
                            let encoded = app.name.replace(' ', "+");
                            open_url(&format!("https://www.google.com/search?q={encoded}"));
                            ui.close_menu();
                        }
                    });
                }
            });
        paint_glow_scrollbar(ui, &scroll_out, true);

        self.selected_id = next_sel;
        if let Some(c) = trigger {
            self.confirm = Some(c);
        }
    }

    fn render_store_list(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing.y = 0.0;
        if self.store_cache_dirty {
            let q = self.search.trim().to_lowercase();
            self.filtered_store_indices = self
                .store_apps
                .iter()
                .enumerate()
                .filter(|(_, a)| q.is_empty() || a.display_name.to_lowercase().contains(&q))
                .map(|(i, _)| i)
                .collect();
            self.store_cache_dirty = false;
        }

        let total_w = ui.available_width();
        let col_ver = 110.0;
        let col_name = (total_w - col_ver - 12.0).max(200.0);

        let header_h = 24.0;
        let (hrect, _) = ui.allocate_exact_size(Vec2::new(total_w, header_h), Sense::hover());
        ui.painter().rect_filled(hrect, CornerRadius::ZERO, BG_HEADER);
        ui.painter().hline(hrect.x_range(), hrect.bottom(), Stroke::new(1.0_f32, BORDER_GRID));
        paint_text(
            ui.painter(),
            Rect::from_min_size(hrect.min, Vec2::new(col_name, header_h)),
            "Store App",
            FontId::proportional(12.0),
            TEXT_SECONDARY,
            false,
        );
        ui.painter().vline(
            hrect.left() + col_name,
            (hrect.top() + 6.0)..=(hrect.bottom() - 6.0),
            Stroke::new(1.0_f32, BORDER_GRID),
        );
        paint_text(
            ui.painter(),
            Rect::from_min_size(Pos2::new(hrect.left() + col_name, hrect.top()), Vec2::new(col_ver, header_h)),
            "Version",
            FontId::proportional(12.0),
            TEXT_SECONDARY,
            true,
        );

        let mut next_sel = self.selected_store.clone();
        let mut trigger: Option<ConfirmKind> = None;

        let scroll_out = egui::ScrollArea::vertical()
            .id_salt("portable_store_scroll")
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show_rows(ui, 22.0, self.filtered_store_indices.len(), |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for (offset, &idx) in self.filtered_store_indices[range.clone()].iter().enumerate() {
                    let row_i = range.start + offset;
                    let app = &self.store_apps[idx];
                    let is_sel = next_sel.as_deref() == Some(app.full_name.as_str());
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::click());
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                    let base_bg = if row_i % 2 == 1 { BG_ROW_ALT } else { BG_GRID };
                    let hov_t = ui.ctx().animate_bool_with_time(
                        ui.id().with(("ps_hov", &app.full_name)),
                        resp.hovered() && !is_sel,
                        anim_time(ANIM_FAST),
                    );
                    let sel_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
                        ui.id().with(("ps_sel", &app.full_name)),
                        is_sel,
                        anim_time(ANIM_FAST),
                    ));
                    let bg = lerp_color(lerp_color(base_bg, BG_HOVER, hov_t), BG_SELECTED, sel_t);
                    ui.painter().rect_filled(rect, CornerRadius::ZERO, bg);
                    if sel_t > 0.02 {
                        let bar_h = (rect.height() - 4.0) * sel_t;
                        let bar = Rect::from_center_size(
                            Pos2::new(rect.left() + 1.5, rect.center().y),
                            Vec2::new(2.5, bar_h),
                        );
                        ui.painter().rect_filled(bar, CornerRadius::same(1), ACCENT_BLUE);
                    }
                    ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, Color32::from_rgb(33, 33, 36)));

                    let icon_rect = Rect::from_min_size(
                        Pos2::new((rect.left() + 8.0).round(), (rect.center().y - 8.0).round()),
                        Vec2::splat(16.0),
                    );
                    let icon_key = format!("winapp:{}", app.full_name);
                    if let Some(tex) = self.icons.get(&icon_key) {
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

                    paint_text(
                        ui.painter(),
                        Rect::from_min_max(
                            Pos2::new(icon_rect.right() + 5.0, rect.top()),
                            Pos2::new(rect.left() + col_name, rect.bottom()),
                        ),
                        &app.display_name,
                        FontId::proportional(12.0),
                        TEXT_PRIMARY,
                        false,
                    );
                    ui.painter().text(
                        Pos2::new(rect.left() + col_name + col_ver - 8.0, rect.center().y),
                        Align2::RIGHT_CENTER,
                        &app.version,
                        FontId::proportional(11.5),
                        TEXT_SECONDARY,
                    );

                    if resp.clicked() {
                        next_sel = Some(app.full_name.clone());
                    }
                    if resp.double_clicked() && self.busy_label.is_none() {
                        next_sel = Some(app.full_name.clone());
                        trigger = Some(ConfirmKind::UninstallStore(app.clone()));
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Uninstall").clicked() && self.busy_label.is_none() {
                            trigger = Some(ConfirmKind::UninstallStore(app.clone()));
                            ui.close_menu();
                        }
                        if !app.install_folder.is_empty()
                            && Path::new(&app.install_folder).exists()
                            && ui.button("Installation Folder").clicked()
                        {
                            let _ = Command::new("explorer").arg(&app.install_folder).spawn();
                            ui.close_menu();
                        }
                    });
                }
            });
        paint_glow_scrollbar(ui, &scroll_out, true);

        self.selected_store = next_sel;
        if let Some(c) = trigger {
            self.confirm = Some(c);
        }
    }

    fn render_leftovers(&mut self, ui: &mut egui::Ui) {
        let Some(report) = &mut self.report else {
            return;
        };
        let files_n = report.files.len();
        let reg_n = report.registry.len();
        let sel_count = report.files.iter().filter(|f| f.selected).count()
            + report.registry.iter().filter(|r| r.selected).count();
        let mut ask_delete = false;
        let mut go_back = false;

        egui::Frame::new()
            .fill(BG_CHROME)
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    if ui
                        .add(toolbar_button("Back"))
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        go_back = true;
                    }
                    if let Some(name) = &self.active_app {
                        ui.label(RichText::new(name).size(13.0).strong().color(TEXT_PRIMARY));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        if ui
                            .add_enabled(
                                sel_count > 0 && self.busy_label.is_none(),
                                danger_button(&format!("Delete ({sel_count})")),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            ask_delete = true;
                        }
                        fluent_checkbox(ui, "p_quarantine", &mut self.use_quarantine, "Quarantine");
                    });
                });
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    segmented_control(
                        ui,
                        "p_lo_tab",
                        &mut self.leftover_tab,
                        &[
                            (LeftoverTab::Files, "Files"),
                            (LeftoverTab::Registry, "Registry"),
                        ],
                        24.0,
                        152.0,
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{files_n} files, {reg_n} registry"))
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                        );
                    });
                });
            });
        let sep_y = ui.cursor().top();
        ui.painter().hline(
            ui.max_rect().x_range(),
            sep_y,
            Stroke::new(1.0_f32, BORDER_GRID),
        );

        if let Some(res) = &self.last_cleanup {
            egui::Frame::new()
                .fill(BG_HEADER)
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "Removed {} files and {} registry entries",
                            res.files_deleted, res.reg_deleted
                        ))
                        .size(12.0)
                        .color(ACCENT_SUCCESS),
                    );
                });
        }

        let lo_out = egui::ScrollArea::vertical()
            .id_salt("p_lo_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                match self.leftover_tab {
                    LeftoverTab::Files => {
                        for (idx, f) in report.files.iter_mut().enumerate() {
                            let bg = if idx % 2 == 1 { BG_ROW_ALT } else { BG_GRID };
                            egui::Frame::new()
                                .fill(bg)
                                .inner_margin(Margin::symmetric(12, 4))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        fluent_checkbox(ui, ("pf", idx), &mut f.selected, "");
                                        ui.label(
                                            RichText::new(f.path.to_string_lossy().as_ref())
                                                .monospace()
                                                .size(11.5)
                                                .color(TEXT_PRIMARY),
                                        );
                                    });
                                });
                        }
                    }
                    LeftoverTab::Registry => {
                        for (idx, r) in report.registry.iter_mut().enumerate() {
                            let bg = if idx % 2 == 1 { BG_ROW_ALT } else { BG_GRID };
                            egui::Frame::new()
                                .fill(bg)
                                .inner_margin(Margin::symmetric(12, 4))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        fluent_checkbox(ui, ("pr", idx), &mut r.selected, "");
                                        let full = match &r.value_name {
                                            Some(v) => format!("{}\\{} [{}]", r.hive, r.key_path, v),
                                            None => format!("{}\\{}", r.hive, r.key_path),
                                        };
                                        ui.label(
                                            RichText::new(full)
                                                .monospace()
                                                .size(11.5)
                                                .color(TEXT_PRIMARY),
                                        );
                                    });
                                });
                        }
                    }
                }
            });
        paint_glow_scrollbar(ui, &lo_out, false);

        if go_back {
            self.report = None;
            self.last_cleanup = None;
            self.active_app = None;
            self.status_line.clear();
            self.last_view_change = ui.ctx().input(|i| i.time);
        } else if ask_delete {
            self.confirm = Some(ConfirmKind::DeleteLeftovers);
        }
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context) {
        let is_open = self.confirm.is_some();
        let scrim_t = ctx.animate_bool_with_time(
            egui::Id::new("p_modal_scrim"),
            is_open,
            anim_time(ANIM_SLOW),
        );
        if let Some(kind) = &self.confirm {
            let snap = match kind {
                ConfirmKind::UninstallDesktop(a) => (
                    format!("Uninstall {}?", a.name),
                    "Runs the built-in uninstaller and scans for leftover files and registry entries."
                        .to_string(),
                    "Uninstall",
                    false,
                ),
                ConfirmKind::ForceDesktop(a) => (
                    format!("Force remove {}?", a.name),
                    "Skips the built-in uninstaller and scans directly for all leftover files and registry keys."
                        .to_string(),
                    "Scan Leftovers",
                    true,
                ),
                ConfirmKind::RemoveEntry(a) => (
                    format!("Remove registry entry for {}?", a.name),
                    "Deletes only the Uninstall registration entry without removing files.".to_string(),
                    "Remove Entry",
                    true,
                ),
                ConfirmKind::UninstallStore(w) => (
                    format!("Uninstall {}?", w.display_name),
                    "Removes the Microsoft Store package and scans for leftover data.".to_string(),
                    "Uninstall",
                    false,
                ),
                ConfirmKind::DeleteLeftovers => (
                    "Delete selected leftovers?".to_string(),
                    if self.use_quarantine {
                        "Selected files will be quarantined in unsnail_data\\backups and registry keys backed up."
                            .to_string()
                    } else {
                        "Selected files and registry entries will be permanently removed.".to_string()
                    },
                    "Delete",
                    true,
                ),
            };
            self.closing_modal = Some(snap);
        }
        if scrim_t <= 0.005 {
            if !is_open {
                self.closing_modal = None;
            }
            return;
        }
        let Some((title, body, btn_label, is_danger)) = self.closing_modal.clone() else {
            return;
        };

        let eased = if is_open {
            ease_out_cubic(scrim_t)
        } else {
            ease_in_out_cubic(scrim_t)
        };
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("p_scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .interactable(is_open)
            .show(ctx, |ui| {
                let (_, _) = ui.allocate_exact_size(
                    screen.size(),
                    if is_open { Sense::click() } else { Sense::hover() },
                );
                ui.painter().rect_filled(
                    screen,
                    CornerRadius::ZERO,
                    Color32::from_black_alpha((150.0 * eased) as u8),
                );
            });

        let offset_y = if prefers_reduced_motion() {
            0.0
        } else {
            (1.0 - eased) * 10.0
        };
        let mut cancel = false;
        let mut proceed = false;

        egui::Window::new("Confirm")
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .interactable(is_open)
            .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, offset_y))
            .fixed_size(Vec2::new(400.0, 145.0))
            .show(ctx, |ui| {
                ui.set_opacity(eased);
                ui.add_space(6.0);
                ui.label(RichText::new(title).size(13.5).strong().color(TEXT_PRIMARY));
                ui.add_space(6.0);
                ui.label(RichText::new(body).size(12.0).color(TEXT_SECONDARY));
                ui.add_space(16.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let b = if is_danger {
                        danger_button(btn_label)
                    } else {
                        primary_button(btn_label)
                    };
                    if ui
                        .add_enabled(is_open, b)
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        proceed = true;
                    }
                    if ui
                        .add_enabled(is_open, toolbar_button("Cancel"))
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });

        if cancel {
            self.confirm = None;
        } else if proceed {
            if let Some(action) = self.confirm.take() {
                match action {
                    ConfirmKind::UninstallDesktop(a) => self.start_desktop_uninstall(a, true),
                    ConfirmKind::ForceDesktop(a) => self.start_desktop_uninstall(a, false),
                    ConfirmKind::RemoveEntry(a) => {
                        match remove_uninstall_entry(&a) {
                            Ok(_) => {
                                self.status_line = format!("Removed entry for {}", a.name);
                                self.refresh();
                            }
                            Err(e) => self.status_line = e,
                        }
                    }
                    ConfirmKind::UninstallStore(w) => self.start_store_uninstall(w, true),
                    ConfirmKind::DeleteLeftovers => self.start_cleanup(),
                }
            }
        }
    }
}

fn auto_close_menu_on_leave(ui: &mut egui::Ui, bar_bottom: f32) {
    let popup_rect = ui.min_rect().expand(14.0);
    if let Some(pos) = ui.ctx().pointer_latest_pos() {
        if pos.y > bar_bottom + 4.0 && !popup_rect.contains(pos) {
            ui.close_menu();
        }
    }
}

fn paint_text(
    painter: &egui::Painter,
    cell: Rect,
    text: &str,
    font: FontId,
    color: Color32,
    right_align: bool,
) {
    let inner = cell.shrink2(Vec2::new(8.0, 1.0));
    if inner.width() <= 4.0 || text.is_empty() {
        return;
    }
    let clipped = painter.with_clip_rect(inner);
    if right_align {
        clipped.text(
            Pos2::new(inner.right(), inner.center().y),
            Align2::RIGHT_CENTER,
            text,
            font,
            color,
        );
    } else {
        clipped.text(
            Pos2::new(inner.left(), inner.center().y),
            Align2::LEFT_CENTER,
            text,
            font,
            color,
        );
    }
}

fn format_kb(kb: u64) -> String {
    if kb == 0 {
        return String::new();
    }
    let bytes = kb as f64 * 1024.0;
    if bytes >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} GB", bytes / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024.0 * 1024.0 {
        format!("{:.1} MB", bytes / (1024.0 * 1024.0))
    } else {
        format!("{kb} KB")
    }
}

fn format_date(raw: &str) -> String {
    if raw.len() != 8 || !raw.chars().all(|c| c.is_ascii_digit()) {
        return String::new();
    }
    let year = &raw[0..4];
    let month_idx: usize = raw[4..6].parse().unwrap_or(0);
    let day: u32 = raw[6..8].parse().unwrap_or(0);
    let months = [
        "", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    if month_idx >= 1 && month_idx <= 12 && day >= 1 && day <= 31 {
        format!("{} {:02}, {}", months[month_idx], day, year)
    } else {
        String::new()
    }
}

fn is_recently_installed(raw: &str, today: chrono::NaiveDate) -> bool {
    if raw.len() != 8 || !raw.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Ok(y) = raw[0..4].parse::<i32>() else { return false };
    let Ok(m) = raw[4..6].parse::<u32>() else { return false };
    let Ok(d) = raw[6..8].parse::<u32>() else { return false };
    let Some(date) = chrono::NaiveDate::from_ymd_opt(y, m, d) else {
        return false;
    };
    let diff = today.signed_duration_since(date).num_days();
    (0..=7).contains(&diff)
}

fn open_registry_key(full_path: &str) {
    let normalized = full_path
        .replacen("HKLM\\", "HKEY_LOCAL_MACHINE\\", 1)
        .replacen("HKCU\\", "HKEY_CURRENT_USER\\", 1)
        .replacen("HKU\\", "HKEY_USERS\\", 1);
    let _ = Command::new("reg")
        .args([
            "add",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit",
            "/v",
            "LastKey",
            "/t",
            "REG_SZ",
            "/d",
            &format!("Computer\\{normalized}"),
            "/f",
        ])
        .creation_flags(0x08000000)
        .status();
    let _ = Command::new("regedit").spawn();
}

fn open_url(url: &str) {
    open_external_url(url);
}

fn export_apps_html(apps: &[InstalledApp]) -> Result<std::path::PathBuf, String> {
    let base_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(env::temp_dir);
    let out_path = base_dir.join("unsnail_installed_programs.html");
    let total_kb: u64 = apps.iter().map(|a| a.estimated_size_kb).sum();
    let generated_at = chrono::Local::now().format("%b %d, %Y %H:%M").to_string();
    let version = env!("CARGO_PKG_VERSION");

    let mut html = String::with_capacity(apps.len() * 220 + 4096);
    html.push_str(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>UnSnail - Installed Programs</title><style>:root{--bg:#141416;--surface:#1c1c20;--header:#232328;--row-alt:#18181c;--hover:#27272e;--border:#2b2b32;--text:#e6e6ea;--muted:#9a9aa6;--dim:#6e6e7a;--accent:#7c3aed;--accent-h:#8b5cf6}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:13px/1.5 'Segoe UI',system-ui,-apple-system,sans-serif;-webkit-font-smoothing:antialiased}.wrap{max-width:1120px;margin:0 auto;padding:36px 28px 48px}header{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:16px;padding-bottom:20px;border-bottom:1px solid var(--border)}h1{margin:0;font-size:22px;font-weight:600;letter-spacing:-0.01em;color:var(--text)}.sub{margin:4px 0 0;color:var(--muted);font-size:13px}.stats{display:flex;gap:28px}.stat{text-align:right}.stat-v{font-size:16px;font-weight:600;font-variant-numeric:tabular-nums;color:var(--text)}.stat-k{font-size:11px;color:var(--muted)}.toolbar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:20px 0 14px}#q{width:280px;max-width:100%;padding:7px 11px;border-radius:4px;border:1px solid var(--border);background:var(--surface);color:var(--text);font:inherit;outline:none;transition:border-color .14s}#q:focus{border-color:var(--accent)}#shown{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}.table-wrap{border:1px solid var(--border);border-radius:6px;overflow:hidden;background:var(--surface)}table{width:100%;border-collapse:collapse;font-size:13px}thead th{position:sticky;top:0;background:var(--header);color:var(--muted);font-weight:600;font-size:12px;text-align:left;padding:10px 12px;border-bottom:1px solid var(--border);cursor:pointer;user-select:none;transition:color .12s}thead th:hover{color:var(--text)}thead th.asc::after{content:' \\25B2';color:var(--accent-h);font-size:10px}thead th.desc::after{content:' \\25BC';color:var(--accent-h);font-size:10px}tbody td{padding:9px 12px;border-bottom:1px solid var(--border);vertical-align:middle}tbody tr:nth-child(even){background:var(--row-alt)}tbody tr:hover{background:var(--hover)}tbody tr:last-child td{border-bottom:none}.name{font-weight:500;color:var(--text)}.pub,.ver{color:var(--muted)}.r{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.date{color:var(--dim)}footer{margin-top:0;padding-top:16px;border-top:1px solid var(--border);display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px;font-size:12px;color:var(--dim)}footer a{color:var(--accent-h);text-decoration:none}footer a:hover{text-decoration:underline}.snail-stage{position:relative;height:36px;margin-top:20px;overflow:hidden;user-select:none}.snail-trail{position:absolute;left:0;bottom:2px;height:2px;width:0;background:linear-gradient(90deg,transparent,rgba(124,58,237,.55));border-radius:2px;pointer-events:none;will-change:width}.snail-wrap{position:absolute;left:0;bottom:1px;width:48px;height:28px;cursor:pointer;will-change:transform}.snail-svg{width:48px;height:28px;display:block;overflow:visible}.snail-shell{transform-origin:24px 18px;animation:shellBob 1.15s ease-in-out infinite}.snail-body{transform-origin:26px 26px;animation:footSlide 1.15s ease-in-out infinite}.snail-ant{transform-origin:40px 14px;animation:antSway 1.6s ease-in-out infinite}@keyframes shellBob{0%,100%{transform:translateY(0) rotate(0deg)}50%{transform:translateY(-1.2px) rotate(-2.5deg)}}@keyframes footSlide{0%,100%{transform:scaleX(1)}50%{transform:scaleX(1.06) scaleY(.96)}}@keyframes antSway{0%,100%{transform:rotate(0deg)}50%{transform:rotate(7deg)}}.snail-wrap.paused *{animation-play-state:paused}@media (prefers-reduced-motion:reduce){.snail-shell,.snail-body,.snail-ant{animation:none}}@media print{body{background:#fff;color:#111}.table-wrap{border-color:#ddd;background:#fff}thead th{background:#f4f4f6;color:#333;border-color:#ddd}tbody td{border-color:#eee;color:#111}tbody tr:nth-child(even){background:#fafafa}.toolbar,.snail-stage{display:none}footer{border-color:#ddd;color:#555}}</style></head><body><div class=\"wrap\">",
    );
    html.push_str(&format!(
        "<header><div><h1>Installed Programs</h1><p class=\"sub\">Exported on {generated_at}</p></div><div class=\"stats\"><div class=\"stat\"><div class=\"stat-v\">{}</div><div class=\"stat-k\">Programs</div></div><div class=\"stat\"><div class=\"stat-v\">{}</div><div class=\"stat-k\">Total Size</div></div></div></header>",
        apps.len(),
        format_kb(total_kb)
    ));
    html.push_str(&format!(
        "<div class=\"toolbar\"><input id=\"q\" type=\"search\" placeholder=\"Filter programs...\" autocomplete=\"off\"><span id=\"shown\">{} of {} programs</span></div><div class=\"table-wrap\"><table id=\"t\"><thead><tr><th data-col=\"0\" data-type=\"str\" class=\"asc\">Program Name</th><th data-col=\"1\" data-type=\"str\">Publisher</th><th data-col=\"2\" data-type=\"str\">Version</th><th data-col=\"3\" data-type=\"num\" class=\"r\">Size</th><th data-col=\"4\" data-type=\"str\" class=\"r\">Installed On</th></tr></thead><tbody>",
        apps.len(),
        apps.len()
    ));

    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    for a in apps {
        let disp_name = if a.is_64bit {
            a.name.clone()
        } else {
            format!("{} (32-bit)", a.name)
        };
        html.push_str(&format!(
            "<tr><td class=\"name\">{}</td><td class=\"pub\">{}</td><td class=\"ver\">{}</td><td class=\"r\" data-v=\"{}\">{}</td><td class=\"r date\" data-v=\"{}\">{}</td></tr>",
            esc(&disp_name),
            esc(&a.publisher),
            esc(&a.version),
            a.estimated_size_kb,
            esc(&format_kb(a.estimated_size_kb)),
            esc(&a.install_date),
            esc(&format_date(&a.install_date))
        ));
    }

    html.push_str(&format!(
        "</tbody></table></div><div class=\"snail-stage\" id=\"snailStage\" aria-hidden=\"true\"><div class=\"snail-trail\" id=\"snailTrail\"></div><div class=\"snail-wrap\" id=\"snail\" title=\"Click to boost\"><svg class=\"snail-svg\" viewBox=\"0 0 64 36\" fill=\"none\" xmlns=\"http://www.w3.org/2000/svg\"><g class=\"snail-body\"><path d=\"M7 31C11 32 45 32 51 29.5C55 27.8 55.5 23 51.5 21.5C47.5 20 44.5 22.5 41 24.5C34 28.5 14 27 7 31Z\" fill=\"#a78bfa\"/><circle cx=\"49.5\" cy=\"24.5\" r=\"1.2\" fill=\"#141416\"/></g><g class=\"snail-ant\"><path d=\"M49 21.5L53.5 14.5\" stroke=\"#a78bfa\" stroke-width=\"1.8\" stroke-linecap=\"round\"/><circle cx=\"54\" cy=\"13.8\" r=\"1.7\" fill=\"#c4b5fd\"/><path d=\"M51.5 22.5L57 17.5\" stroke=\"#a78bfa\" stroke-width=\"1.6\" stroke-linecap=\"round\"/><circle cx=\"57.5\" cy=\"17\" r=\"1.4\" fill=\"#c4b5fd\"/></g><g class=\"snail-shell\"><circle cx=\"27\" cy=\"18\" r=\"12.5\" fill=\"#7c3aed\" stroke=\"#c4b5fd\" stroke-width=\"1.6\"/><path d=\"M27 18C27 15.2 29.5 13.5 31.8 14.8C34.2 16.2 34 20.2 31.2 22.2C27.8 24.6 22.4 23.2 20.6 19C18.6 14.4 21.6 9.5 26.8 9.2\" stroke=\"#ede9fe\" stroke-width=\"1.8\" stroke-linecap=\"round\"/></g></svg></div></div><footer><span>Generated by UnSnail v{version}</span><span>Created by <a href=\"https://github.com/futurist4/unsnail\" target=\"_blank\" rel=\"noopener noreferrer\">futurista</a></span></footer></div><script>const q=document.getElementById('q'),tb=document.querySelector('#t tbody'),sh=document.getElementById('shown'),rows=[...tb.rows],ths=[...document.querySelectorAll('#t thead th')];q.addEventListener('input',()=>{{const v=q.value.trim().toLowerCase();let n=0;for(const r of rows){{const m=!v||r.textContent.toLowerCase().includes(v);r.style.display=m?'':'none';if(m)n++;}}sh.textContent=n+' of '+rows.length+' programs';}});let sc=0,sa=true;ths.forEach(th=>th.addEventListener('click',()=>{{const c=+th.dataset.col,tp=th.dataset.type;sa=sc===c?!sa:tp==='str';sc=c;ths.forEach(x=>x.classList.remove('asc','desc'));th.classList.add(sa?'asc':'desc');rows.sort((a,b)=>{{const av=a.cells[c].dataset.v??a.cells[c].textContent.trim().toLowerCase(),bv=b.cells[c].dataset.v??b.cells[c].textContent.trim().toLowerCase();const d=tp==='num'?(+av)-(+bv):av.localeCompare(bv);return sa?d:-d;}});rows.forEach(r=>tb.appendChild(r));}}));(()=>{{const stage=document.getElementById('snailStage'),el=document.getElementById('snail'),trail=document.getElementById('snailTrail');if(!stage||!el||matchMedia('(prefers-reduced-motion:reduce)').matches)return;let x=-48,speed=28,boost=0,paused=false,last=performance.now();el.addEventListener('mouseenter',()=>{{paused=true;el.classList.add('paused');}});el.addEventListener('mouseleave',()=>{{paused=false;el.classList.remove('paused');}});el.addEventListener('click',()=>{{boost=140;}});function tick(now){{const dt=Math.min((now-last)/1000,.05);last=now;if(!paused){{boost=Math.max(0,boost-180*dt);x+=(speed+boost)*dt;const maxX=stage.clientWidth+12;if(x>maxX)x=-48;el.style.transform='translate3d('+x.toFixed(2)+'px,0,0)';trail.style.width=Math.max(0,x+12).toFixed(1)+'px';}}requestAnimationFrame(tick);}}requestAnimationFrame(tick);}})();</script></body></html>"
    ));

    std::fs::write(&out_path, html).map_err(|e| format!("Failed to write HTML export: {e}"))?;
    Ok(out_path)
}

fn check_latest_release() -> UpdateStatus {
    let Some(bytes) = http_get_https("api.github.com", "/repos/futurist4/unsnail/releases/latest")
    else {
        return UpdateStatus::Idle;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return UpdateStatus::Idle;
    };
    let Some(tag) = val.get("tag_name").and_then(|v| v.as_str()) else {
        return UpdateStatus::Idle;
    };
    let url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/futurist4/unsnail/releases/latest");
    let latest = tag.trim().trim_start_matches('v');
    let current = env!("CARGO_PKG_VERSION");
    if is_newer_version(latest, current) {
        UpdateStatus::Available {
            version: latest.to_string(),
            url: url.trim().to_string(),
        }
    } else {
        UpdateStatus::Idle
    }
}

fn is_newer_version(latest: &str, current: &str) -> bool {
    let parse = |s: &str| -> (u32, u32, u32) {
        let mut it = s.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        (
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
        )
    };
    parse(latest) > parse(current)
}

fn main() -> eframe::Result<()> {
    let preload = thread::spawn(enumerate_installed_apps);
    play_startup_logo_splash();
    let preloaded_apps = preload.join().unwrap_or_else(|_| enumerate_installed_apps());

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("UnSnail Portable")
        .with_inner_size([560.0, 560.0])
        .with_min_inner_size([440.0, 380.0]);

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
        "UnSnail Portable",
        options,
        Box::new(move |cc| Ok(Box::new(PortableApp::new(cc, preloaded_apps)))),
    ) {
        show_fatal_error(&format!("Failed to start UnSnail Portable: {e}"));
        return Err(e);
    }
    Ok(())
}
