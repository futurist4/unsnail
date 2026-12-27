use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Shadow,
    Stroke, TextStyle, Visuals,
};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::{InvalidateRect, ValidateRect};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
    WINHTTP_FLAG_SECURE,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, DefWindowProcW, EnumThreadWindows, GetWindowLongPtrW, IsWindowVisible,
    MessageBoxW, SetWindowLongPtrW, SystemParametersInfoW, GWLP_WNDPROC, GWL_STYLE, MB_ICONERROR,
    MB_OK, SWP_NOSIZE, SW_SHOWNORMAL, WINDOWPOS, WM_ENTERSIZEMOVE, WM_EXITSIZEMOVE, WM_MOVE,
    WM_PAINT, WM_SETTINGCHANGE, WM_SIZE, WM_SIZING, WM_WINDOWPOSCHANGED, WNDPROC, WS_CAPTION,
};

static DRAG_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
static ORIG_WNDPROC: AtomicIsize = AtomicIsize::new(0);
static IN_DRAG_MOVE: AtomicBool = AtomicBool::new(false);
static DRAG_RESIZED: AtomicBool = AtomicBool::new(false);
static REDUCED_MOTION_INIT: AtomicBool = AtomicBool::new(false);
static REDUCED_MOTION: AtomicBool = AtomicBool::new(false);

fn refresh_os_reduced_motion() {
    unsafe {
        let mut client_anim: BOOL = 1;
        let ok = SystemParametersInfoW(
            0x1042,
            0,
            &mut client_anim as *mut BOOL as *mut std::ffi::c_void,
            0,
        );
        let reduced = ok != 0 && client_anim == 0;
        REDUCED_MOTION.store(reduced, Ordering::Relaxed);
        REDUCED_MOTION_INIT.store(true, Ordering::Relaxed);
    }
}

pub fn prefers_reduced_motion() -> bool {
    if !REDUCED_MOTION_INIT.load(Ordering::Relaxed) {
        refresh_os_reduced_motion();
    }
    REDUCED_MOTION.load(Ordering::Relaxed)
}

pub fn anim_time(base: f32) -> f32 {
    if prefers_reduced_motion() {
        0.0
    } else {
        base
    }
}

pub fn ensure_smooth_drag_hook() {
    if DRAG_HOOK_INSTALLED.load(Ordering::Relaxed) {
        return;
    }
    unsafe {
        let mut target: HWND = std::ptr::null_mut();
        EnumThreadWindows(
            GetCurrentThreadId(),
            Some(find_main_window_cb),
            &mut target as *mut HWND as LPARAM,
        );
        if target.is_null() {
            return;
        }
        if DRAG_HOOK_INSTALLED.swap(true, Ordering::SeqCst) {
            return;
        }
        refresh_os_reduced_motion();
        let dark: BOOL = 1;
        let _ = DwmSetWindowAttribute(
            target,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &dark as *const BOOL as *const std::ffi::c_void,
            std::mem::size_of::<BOOL>() as u32,
        );
        let prev = SetWindowLongPtrW(
            target,
            GWLP_WNDPROC,
            smooth_drag_wndproc as *const () as usize as isize,
        );
        if prev != 0 {
            ORIG_WNDPROC.store(prev, Ordering::SeqCst);
        }
    }
}

unsafe extern "system" fn find_main_window_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if IsWindowVisible(hwnd) != 0 {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32;
        if (style & WS_CAPTION) == WS_CAPTION {
            *(lparam as *mut HWND) = hwnd;
            return 0;
        }
    }
    1
}

unsafe extern "system" fn smooth_drag_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let orig = ORIG_WNDPROC.load(Ordering::Acquire);
    let call_orig = |m: u32, wp: WPARAM, lp: LPARAM| -> LRESULT {
        if orig != 0 {
            let f: WNDPROC = std::mem::transmute(orig);
            CallWindowProcW(f, hwnd, m, wp, lp)
        } else {
            DefWindowProcW(hwnd, m, wp, lp)
        }
    };

    match msg {
        WM_ENTERSIZEMOVE => {
            IN_DRAG_MOVE.store(true, Ordering::SeqCst);
            DRAG_RESIZED.store(false, Ordering::SeqCst);
            call_orig(msg, wparam, lparam)
        }
        WM_EXITSIZEMOVE => {
            let pure_move =
                IN_DRAG_MOVE.swap(false, Ordering::SeqCst) && !DRAG_RESIZED.swap(false, Ordering::SeqCst);
            let res = call_orig(msg, wparam, lparam);
            if pure_move {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            res
        }
        WM_SIZING | WM_SIZE => {
            if IN_DRAG_MOVE.load(Ordering::Relaxed) {
                DRAG_RESIZED.store(true, Ordering::SeqCst);
            }
            call_orig(msg, wparam, lparam)
        }
        WM_WINDOWPOSCHANGED => {
            if IN_DRAG_MOVE.load(Ordering::Relaxed)
                && !DRAG_RESIZED.load(Ordering::Relaxed)
                && lparam != 0
            {
                let wp = &*(lparam as *const WINDOWPOS);
                if (wp.flags & SWP_NOSIZE) != 0 {
                    return DefWindowProcW(hwnd, msg, wparam, lparam);
                }
            }
            call_orig(msg, wparam, lparam)
        }
        WM_MOVE => {
            if IN_DRAG_MOVE.load(Ordering::Relaxed) && !DRAG_RESIZED.load(Ordering::Relaxed) {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            call_orig(msg, wparam, lparam)
        }
        WM_PAINT => {
            if IN_DRAG_MOVE.load(Ordering::Relaxed) && !DRAG_RESIZED.load(Ordering::Relaxed) {
                ValidateRect(hwnd, std::ptr::null());
                return 0;
            }
            call_orig(msg, wparam, lparam)
        }
        WM_SETTINGCHANGE => {
            refresh_os_reduced_motion();
            call_orig(msg, wparam, lparam)
        }
        _ => call_orig(msg, wparam, lparam),
    }
}

pub fn open_external_url(url: &str) {
    let verb: Vec<u16> = OsStr::new("open").encode_wide().chain(std::iter::once(0)).collect();
    let target: Vec<u16> = OsStr::new(url).encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}

pub fn http_get_https(host: &str, path: &str) -> Option<Vec<u8>> {
    let agent: Vec<u16> = OsStr::new("UnSnail/1.0").encode_wide().chain(std::iter::once(0)).collect();
    let w_host: Vec<u16> = OsStr::new(host).encode_wide().chain(std::iter::once(0)).collect();
    let w_verb: Vec<u16> = OsStr::new("GET").encode_wide().chain(std::iter::once(0)).collect();
    let w_path: Vec<u16> = OsStr::new(path).encode_wide().chain(std::iter::once(0)).collect();
    let w_hdr: Vec<u16> = OsStr::new("Accept: application/vnd.github+json\r\n")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let session = WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return None;
        }
        let conn = WinHttpConnect(session, w_host.as_ptr(), 443, 0);
        if conn.is_null() {
            WinHttpCloseHandle(session);
            return None;
        }
        let req = WinHttpOpenRequest(
            conn,
            w_verb.as_ptr(),
            w_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if req.is_null() {
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return None;
        }

        let sent = WinHttpSendRequest(
            req,
            w_hdr.as_ptr(),
            (w_hdr.len() - 1) as u32,
            std::ptr::null(),
            0,
            0,
            0,
        );
        let mut body = Vec::new();
        if sent != 0 && WinHttpReceiveResponse(req, std::ptr::null_mut()) != 0 {
            loop {
                let mut avail = 0u32;
                if WinHttpQueryDataAvailable(req, &mut avail) == 0 || avail == 0 {
                    break;
                }
                let to_read = avail.min(65_536) as usize;
                let start = body.len();
                body.resize(start + to_read, 0);
                let mut read = 0u32;
                if WinHttpReadData(req, body[start..].as_mut_ptr() as *mut _, to_read as u32, &mut read) == 0 {
                    body.truncate(start);
                    break;
                }
                body.truncate(start + read as usize);
                if body.len() > 2 * 1024 * 1024 {
                    break;
                }
            }
        }
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        if body.is_empty() { None } else { Some(body) }
    }
}

pub fn default_wgpu_options() -> eframe::egui_wgpu::WgpuConfiguration {
    let mut create_new = eframe::egui_wgpu::WgpuSetupCreateNew::default();
    create_new.instance_descriptor.backends = eframe::wgpu::Backends::DX12;
    create_new.native_adapter_selector = Some(Arc::new(|adapters, surface| {
        adapters
            .iter()
            .filter(|a| surface.map_or(true, |s| a.is_surface_supported(s)))
            .max_by_key(|a| match a.get_info().device_type {
                eframe::wgpu::DeviceType::DiscreteGpu => 4,
                eframe::wgpu::DeviceType::IntegratedGpu => 3,
                eframe::wgpu::DeviceType::VirtualGpu => 2,
                eframe::wgpu::DeviceType::Cpu => 1,
                eframe::wgpu::DeviceType::Other => 0,
            })
            .cloned()
            .ok_or_else(|| "No compatible graphics adapter found".to_string())
    }));
    eframe::egui_wgpu::WgpuConfiguration {
        present_mode: eframe::wgpu::PresentMode::AutoNoVsync,
        desired_maximum_frame_latency: Some(2),
        wgpu_setup: eframe::egui_wgpu::WgpuSetup::CreateNew(create_new),
        ..Default::default()
    }
}

pub fn show_fatal_error(msg: &str) {
    let title: Vec<u16> = OsStr::new("UnSnail")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let body: Vec<u16> = OsStr::new(msg)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

pub const BG_CHROME: Color32 = Color32::from_rgb(30, 30, 30);
pub const BG_GRID: Color32 = Color32::from_rgb(24, 24, 24);
pub const BG_ROW_ALT: Color32 = Color32::from_rgb(28, 28, 28);
pub const BG_HEADER: Color32 = Color32::from_rgb(37, 37, 38);
pub const BG_CONTROL: Color32 = Color32::from_rgb(45, 45, 48);
pub const BG_HOVER: Color32 = Color32::from_rgb(56, 56, 60);
pub const BG_SELECTED: Color32 = Color32::from_rgb(46, 31, 77);
pub const BG_INPUT: Color32 = Color32::from_rgb(20, 20, 20);

pub const BORDER_GRID: Color32 = Color32::from_rgb(45, 45, 48);
pub const BORDER_CONTROL: Color32 = Color32::from_rgb(66, 66, 70);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(230, 230, 230);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(160, 160, 160);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(112, 112, 112);

pub const ACCENT_BLUE: Color32 = Color32::from_rgb(124, 58, 237);
pub const ACCENT_BLUE_BORDER: Color32 = Color32::from_rgb(139, 92, 246);
pub const ACCENT_DANGER: Color32 = Color32::from_rgb(186, 42, 34);
pub const ACCENT_DANGER_BORDER: Color32 = Color32::from_rgb(212, 62, 54);
pub const ACCENT_SUCCESS: Color32 = Color32::from_rgb(76, 175, 80);
pub const ACCENT_WARNING: Color32 = Color32::from_rgb(210, 153, 34);

pub const ANIM_FAST: f32 = 0.10;
pub const ANIM_MED: f32 = 0.18;
pub const ANIM_SLOW: f32 = 0.24;
pub const ANIM_VIEW: f64 = 0.18;

pub const LOGO_BYTES: &[u8] = include_bytes!("asset/logo.png");

pub fn load_window_icon() -> Option<Arc<egui::IconData>> {
    let img = image::load_from_memory(LOGO_BYTES).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(Arc::new(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }))
}

pub fn load_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory(LOGO_BYTES).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    let color_image = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture("brand_logo", color_image, egui::TextureOptions::LINEAR))
}

pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let fonts_dir = PathBuf::from(env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string()))
        .join("Fonts");

    if let Ok(bytes) = fs::read(fonts_dir.join("segoeui.ttf")) {
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
            fam.insert(0, "segoe_ui".to_owned());
        }
    }

    if let Ok(bytes) = fs::read(fonts_dir.join("CascadiaMono.ttf")) {
        fonts
            .font_data
            .insert("cascadia_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
            fam.insert(0, "cascadia_mono".to_owned());
        }
    }

    ctx.set_fonts(fonts);
}

pub fn apply_enterprise_dark_theme(ctx: &egui::Context) {
    configure_fonts(ctx);

    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (TextStyle::Heading, FontId::new(16.0, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(12.5, FontFamily::Proportional)),
        (TextStyle::Button, FontId::new(12.5, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(12.0, FontFamily::Monospace)),
        (TextStyle::Small, FontId::new(11.5, FontFamily::Proportional)),
    ]
    .into();

    style.animation_time = anim_time(0.14);
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 5.0);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.interact_size = egui::vec2(36.0, 26.0);
    style.spacing.scroll = egui::style::ScrollStyle::thin();
    style.spacing.scroll.bar_width = 7.0;
    style.spacing.scroll.floating = false;
    style.scroll_animation = egui::style::ScrollAnimation::new(1500.0, egui::Rangef::new(0.08, 0.20));

    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.panel_fill = BG_GRID;
    visuals.window_fill = BG_CHROME;
    visuals.faint_bg_color = BG_ROW_ALT;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.code_bg_color = BG_INPUT;
    visuals.hyperlink_color = ACCENT_BLUE;
    visuals.warn_fg_color = ACCENT_WARNING;
    visuals.error_fg_color = ACCENT_DANGER;

    visuals.window_corner_radius = CornerRadius::same(4);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_CONTROL);
    visuals.window_shadow = Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(130),
    };
    visuals.popup_shadow = Shadow {
        offset: [0, 4],
        blur: 12,
        spread: 0,
        color: Color32::from_black_alpha(120),
    };
    visuals.menu_corner_radius = CornerRadius::same(3);

    visuals.selection.bg_fill = BG_SELECTED;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);

    visuals.widgets.noninteractive.bg_fill = BG_CHROME;
    visuals.widgets.noninteractive.weak_bg_fill = BG_CHROME;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_GRID);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(3);

    visuals.widgets.inactive.bg_fill = BG_CONTROL;
    visuals.widgets.inactive.weak_bg_fill = BG_CONTROL;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_CONTROL);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(3);

    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(92, 92, 98));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(3);

    visuals.widgets.active.bg_fill = BG_SELECTED;
    visuals.widgets.active.weak_bg_fill = BG_SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(3);

    visuals.widgets.open.bg_fill = BG_HOVER;
    visuals.widgets.open.weak_bg_fill = BG_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.open.corner_radius = CornerRadius::same(3);

    style.visuals = visuals;
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_style_of(egui::Theme::Dark, style.clone());
    ctx.set_style_of(egui::Theme::Light, style);
}

pub fn toolbar_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(egui::RichText::new(label).color(TEXT_PRIMARY).size(12.5))
        .fill(BG_CONTROL)
        .stroke(Stroke::new(1.0_f32, BORDER_CONTROL))
        .corner_radius(CornerRadius::same(3))
}

pub fn primary_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(egui::RichText::new(label).color(Color32::WHITE).size(12.5))
        .fill(ACCENT_BLUE)
        .stroke(Stroke::new(1.0_f32, ACCENT_BLUE_BORDER))
        .corner_radius(CornerRadius::same(3))
}

pub fn danger_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(egui::RichText::new(label).color(Color32::WHITE).size(12.5))
        .fill(ACCENT_DANGER)
        .stroke(Stroke::new(1.0_f32, ACCENT_DANGER_BORDER))
        .corner_radius(CornerRadius::same(3))
}

pub fn group_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CHROME)
        .stroke(Stroke::new(1.0_f32, BORDER_GRID))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(16))
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

pub fn ease_out_cubic(t: f32) -> f32 {
    let inv = 1.0 - t.clamp(0.0, 1.0);
    1.0 - inv * inv * inv
}

pub fn ease_in_out_cubic(t: f32) -> f32 {
    let c = t.clamp(0.0, 1.0);
    if c < 0.5 {
        4.0 * c * c * c
    } else {
        let f = -2.0 * c + 2.0;
        1.0 - (f * f * f) * 0.5
    }
}

pub fn segmented_control<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    current: &mut T,
    items: &[(T, &str)],
    height: f32,
    total_width: f32,
) {
    if items.is_empty() {
        return;
    }
    let (track_rect, _) = ui.allocate_exact_size(egui::vec2(total_width, height), egui::Sense::hover());
    ui.painter().rect(
        track_rect,
        CornerRadius::same(5),
        BG_INPUT,
        Stroke::new(1.0_f32, BORDER_GRID),
        egui::StrokeKind::Inside,
    );

    let active_idx = items
        .iter()
        .position(|(v, _)| v == current)
        .unwrap_or(0) as f32;
    let anim_idx = ui.ctx().animate_value_with_time(
        ui.id().with(("seg_idx", &id_salt)),
        active_idx,
        anim_time(ANIM_MED),
    );

    let pad = 2.0_f32;
    let cell_w = (track_rect.width() - pad * 2.0) / items.len() as f32;
    let pill_rect = egui::Rect::from_min_size(
        egui::pos2(track_rect.left() + pad + anim_idx * cell_w, track_rect.top() + pad),
        egui::vec2(cell_w, height - pad * 2.0),
    );
    ui.painter().rect_filled(pill_rect, CornerRadius::same(4), ACCENT_BLUE);

    for (i, (val, label)) in items.iter().enumerate() {
        let cell = egui::Rect::from_min_size(
            egui::pos2(track_rect.left() + pad + (i as f32) * cell_w, track_rect.top() + pad),
            egui::vec2(cell_w, height - pad * 2.0),
        );
        let resp = ui
            .interact(cell, ui.id().with(("seg_btn", &id_salt, i)), egui::Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if resp.clicked() {
            *current = *val;
        }
        let col = if *current == *val {
            Color32::WHITE
        } else if resp.hovered() {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        };
        ui.painter().text(
            cell.center(),
            egui::Align2::CENTER_CENTER,
            *label,
            FontId::proportional(12.0),
            col,
        );
    }
}

pub fn fluent_toggle(ui: &mut egui::Ui, id_salt: impl std::hash::Hash, on: &mut bool) -> egui::Response {
    let desired = egui::vec2(40.0, 20.0);
    let (rect, mut resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }

    let on_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
        ui.id().with(("toggle_on", &id_salt)),
        *on,
        anim_time(ANIM_FAST),
    ));
    let hov_t = ui.ctx().animate_bool_with_time(
        ui.id().with(("toggle_hov", &id_salt)),
        resp.hovered(),
        anim_time(ANIM_FAST),
    );

    let off_fill = lerp_color(BG_INPUT, BG_CONTROL, hov_t);
    let on_fill = lerp_color(ACCENT_BLUE, ACCENT_BLUE_BORDER, hov_t);
    let track_fill = lerp_color(off_fill, on_fill, on_t);
    let border_col = lerp_color(
        lerp_color(Color32::from_rgb(122, 122, 128), TEXT_SECONDARY, hov_t),
        on_fill,
        on_t,
    );

    let radius = rect.height() * 0.5;
    ui.painter().rect(
        rect,
        CornerRadius::same(radius as u8),
        track_fill,
        Stroke::new(1.0_f32, border_col),
        egui::StrokeKind::Inside,
    );

    let thumb_r = 6.0 + 0.8 * hov_t;
    let cx = egui::lerp((rect.left() + radius)..=(rect.right() - radius), on_t);
    let thumb_col = lerp_color(Color32::from_rgb(208, 208, 212), Color32::WHITE, on_t);
    ui.painter().circle_filled(egui::pos2(cx, rect.center().y), thumb_r, thumb_col);

    resp
}

pub fn fluent_checkbox(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    checked: &mut bool,
    label: &str,
) -> egui::Response {
    let box_size = 15.0_f32;
    let resp = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let (rect, mut r) = ui.allocate_exact_size(egui::vec2(box_size, box_size), egui::Sense::click());
            r = r.on_hover_cursor(egui::CursorIcon::PointingHand);
            if r.clicked() {
                *checked = !*checked;
                r.mark_changed();
            }
            let on_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
                ui.id().with(("fchk_on", &id_salt)),
                *checked,
                anim_time(ANIM_FAST),
            ));
            let hov_t = ui.ctx().animate_bool_with_time(
                ui.id().with(("fchk_hov", &id_salt)),
                r.hovered(),
                anim_time(ANIM_FAST),
            );
            let fill = lerp_color(
                lerp_color(BG_INPUT, BG_CONTROL, hov_t),
                lerp_color(ACCENT_BLUE, ACCENT_BLUE_BORDER, hov_t),
                on_t,
            );
            let stroke_col = lerp_color(
                lerp_color(BORDER_CONTROL, TEXT_SECONDARY, hov_t),
                lerp_color(ACCENT_BLUE, ACCENT_BLUE_BORDER, hov_t),
                on_t,
            );
            ui.painter().rect(
                rect,
                CornerRadius::same(3),
                fill,
                Stroke::new(1.0_f32, stroke_col),
                egui::StrokeKind::Inside,
            );
            if on_t > 0.05 {
                let c = Color32::from_rgba_unmultiplied(255, 255, 255, (255.0 * on_t) as u8);
                let p1 = egui::pos2(rect.left() + 3.5, rect.center().y + 0.3);
                let p2 = egui::pos2(rect.left() + 6.2, rect.bottom() - 4.0);
                let p3 = egui::pos2(rect.right() - 3.3, rect.top() + 4.0);
                ui.painter().line_segment([p1, p2], Stroke::new(1.7_f32, c));
                ui.painter().line_segment([p2, p3], Stroke::new(1.7_f32, c));
            }
            if !label.is_empty() {
                let lr = ui
                    .add(
                        egui::Label::new(egui::RichText::new(label).size(12.0).color(TEXT_PRIMARY))
                            .sense(egui::Sense::click()),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if lr.clicked() {
                    *checked = !*checked;
                    r.mark_changed();
                }
            }
            r
        })
        .inner;
    resp
}

pub fn setting_toggle_row(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    title: &str,
    subtitle: &str,
    value: &mut bool,
    width: f32,
) {
    let row_h = 56.0;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, row_h), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let hov_t = ui.ctx().animate_bool_with_time(
        ui.id().with(("srow_h", &id_salt)),
        resp.hovered(),
        anim_time(ANIM_FAST),
    );
    let bg = lerp_color(BG_CHROME, Color32::from_rgb(38, 38, 42), hov_t);
    ui.painter().rect_filled(rect, CornerRadius::same(4), bg);

    if resp.clicked() {
        *value = !*value;
    }

    let inner = rect.shrink2(egui::vec2(14.0, 8.0));
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    child.vertical(|ui| {
        ui.add_space(2.0);
        ui.label(egui::RichText::new(title).size(13.0).color(TEXT_PRIMARY));
        ui.label(egui::RichText::new(subtitle).size(11.5).color(TEXT_SECONDARY));
    });
    child.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        fluent_toggle(ui, id_salt, value);
        ui.add_space(6.0);
        let state_label = if *value { "On" } else { "Off" };
        let state_col = if *value { TEXT_PRIMARY } else { TEXT_MUTED };
        ui.label(egui::RichText::new(state_label).size(12.0).color(state_col));
    });
}
