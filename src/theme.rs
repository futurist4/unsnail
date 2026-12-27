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
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, POINT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, InvalidateRect,
    ReleaseDC, SelectObject, ValidateRect, AC_SRC_ALPHA, AC_SRC_OVER, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, BLENDFUNCTION, DIB_RGB_COLORS,
};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
    WINHTTP_FLAG_SECURE,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    EnumThreadWindows, GetSystemMetrics, GetWindowLongPtrW, IsWindowVisible, MessageBoxW,
    PeekMessageW, RegisterClassW, SetWindowLongPtrW, ShowWindow, SystemParametersInfoW,
    TranslateMessage, UnregisterClassW, UpdateLayeredWindow, GWLP_WNDPROC, GWL_STYLE,
    MB_ICONERROR, MB_OK, MSG, PM_REMOVE, SM_CXSCREEN, SM_CYSCREEN, SWP_NOSIZE, SW_SHOWNOACTIVATE,
    SW_SHOWNORMAL, ULW_ALPHA, WINDOWPOS, WM_ENTERSIZEMOVE, WM_EXITSIZEMOVE, WM_MOVE, WM_PAINT,
    WM_SETTINGCHANGE, WM_SIZE, WM_SIZING, WM_WINDOWPOSCHANGED, WNDCLASSW, WNDPROC, WS_CAPTION,
    WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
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

pub const SPACE_XS: f32 = 4.0;
pub const SPACE_SM: f32 = 8.0;
pub const SPACE_MD: f32 = 12.0;
pub const SPACE_LG: f32 = 16.0;
pub const SPACE_XL: f32 = 24.0;
pub const SPACE_2XL: f32 = 32.0;
pub const SETTINGS_COL_MAX_W: f32 = 820.0;
pub const RADIUS_SM: u8 = 4;
pub const RADIUS_MD: u8 = 8;

pub fn play_startup_logo_splash() {
    if prefers_reduced_motion() {
        return;
    }
    let Ok(dyn_img) = image::load_from_memory(LOGO_BYTES) else {
        return;
    };
    let rgba = dyn_img.to_rgba8();
    let src_w = rgba.width() as usize;
    let src_h = rgba.height() as usize;
    let src = rgba.as_raw();
    if src_w == 0 || src_h == 0 {
        return;
    }

    unsafe {
        let screen_w = GetSystemMetrics(SM_CXSCREEN).max(800);
        let screen_h = GetSystemMetrics(SM_CYSCREEN).max(600);
        let canvas = ((screen_h as f32 * 0.24).round() as i32).clamp(220, 420);
        let pos_x = (screen_w - canvas) / 2;
        let pos_y = (screen_h - canvas) / 2;

        let class_name: Vec<u16> = OsStr::new("UnSnailSplashClass")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let hinst = GetModuleHandleW(std::ptr::null());

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(DefWindowProcW),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT,
            class_name.as_ptr(),
            std::ptr::null(),
            WS_POPUP,
            pos_x,
            pos_y,
            canvas,
            canvas,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            UnregisterClassW(class_name.as_ptr(), hinst);
            return;
        }

        let screen_dc = GetDC(std::ptr::null_mut());
        let mem_dc = CreateCompatibleDC(screen_dc);
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = canvas;
        bmi.bmiHeader.biHeight = -canvas;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let mut bits_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        let dib = CreateDIBSection(
            mem_dc,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            std::ptr::null_mut(),
            0,
        );
        if dib.is_null() || bits_ptr.is_null() {
            if !dib.is_null() {
                DeleteObject(dib);
            }
            DeleteDC(mem_dc);
            ReleaseDC(std::ptr::null_mut(), screen_dc);
            DestroyWindow(hwnd);
            UnregisterClassW(class_name.as_ptr(), hinst);
            return;
        }

        let old_obj = SelectObject(mem_dc, dib);
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);

        let pixel_count = (canvas * canvas) as usize;
        let pixels = std::slice::from_raw_parts_mut(bits_ptr as *mut u32, pixel_count);
        let half = canvas as f32 * 0.5;
        let base_logo = canvas as f32 * 0.52;

        let start = std::time::Instant::now();
        let total = 0.88_f32;
        let mut msg: MSG = std::mem::zeroed();

        loop {
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            let elapsed = start.elapsed().as_secs_f32();
            if elapsed >= total {
                break;
            }

            let enter_e = ease_out_cubic((elapsed / 0.36).clamp(0.0, 1.0));
            let exit_e = ease_in_out_cubic(((elapsed - 0.58) / 0.30).clamp(0.0, 1.0));
            let alpha_master = (enter_e * (1.0 - exit_e)).clamp(0.0, 1.0);
            let logo_size = base_logo * ((0.64 + 0.36 * enter_e) + 0.14 * exit_e);
            let logo_half = logo_size * 0.5;
            let ring_t = ease_out_cubic((elapsed / 0.62).clamp(0.0, 1.0));
            let ring_r = base_logo * (0.48 + 0.38 * ring_t);
            let ring_alpha = ((1.0 - ring_t) * 0.72 * (1.0 - exit_e)).clamp(0.0, 1.0);
            let halo_r = logo_size * 0.68;

            pixels.fill(0);

            for py in 0..canvas {
                let dy = py as f32 + 0.5 - half;
                let row_off = (py as usize) * (canvas as usize);
                for px in 0..canvas {
                    let dx = px as f32 + 0.5 - half;
                    let dist = (dx * dx + dy * dy).sqrt();

                    let mut out_r = 0.0_f32;
                    let mut out_g = 0.0_f32;
                    let mut out_b = 0.0_f32;
                    let mut out_a = 0.0_f32;

                    if dist < halo_r {
                        let t = 1.0 - (dist / halo_r);
                        let ha = t * t * 0.22 * alpha_master;
                        out_r += ACCENT_BLUE.r() as f32 * ha;
                        out_g += ACCENT_BLUE.g() as f32 * ha;
                        out_b += ACCENT_BLUE.b() as f32 * ha;
                        out_a += ha;
                    }

                    if ring_alpha > 0.005 {
                        let rd = (dist - ring_r).abs();
                        if rd < 1.8 {
                            let ra = ((1.8 - rd) / 1.8) * ring_alpha;
                            out_r = out_r * (1.0 - ra) + ACCENT_BLUE_BORDER.r() as f32 * ra;
                            out_g = out_g * (1.0 - ra) + ACCENT_BLUE_BORDER.g() as f32 * ra;
                            out_b = out_b * (1.0 - ra) + ACCENT_BLUE_BORDER.b() as f32 * ra;
                            out_a = out_a * (1.0 - ra) + ra;
                        }
                    }

                    if dx.abs() < logo_half && dy.abs() < logo_half {
                        let u = ((dx + logo_half) / logo_size) * (src_w - 1) as f32;
                        let v = ((dy + logo_half) / logo_size) * (src_h - 1) as f32;
                        let x0 = (u.floor() as usize).min(src_w - 1);
                        let y0 = (v.floor() as usize).min(src_h - 1);
                        let x1 = (x0 + 1).min(src_w - 1);
                        let y1 = (y0 + 1).min(src_h - 1);
                        let fx = u - x0 as f32;
                        let fy = v - y0 as f32;

                        let i00 = (y0 * src_w + x0) * 4;
                        let i10 = (y0 * src_w + x1) * 4;
                        let i01 = (y1 * src_w + x0) * 4;
                        let i11 = (y1 * src_w + x1) * 4;

                        let w00 = (1.0 - fx) * (1.0 - fy);
                        let w10 = fx * (1.0 - fy);
                        let w01 = (1.0 - fx) * fy;
                        let w11 = fx * fy;

                        let la = ((src[i00 + 3] as f32 * w00
                            + src[i10 + 3] as f32 * w10
                            + src[i01 + 3] as f32 * w01
                            + src[i11 + 3] as f32 * w11)
                            / 255.0)
                            * alpha_master;

                        if la > 0.002 {
                            let lr = src[i00] as f32 * w00
                                + src[i10] as f32 * w10
                                + src[i01] as f32 * w01
                                + src[i11] as f32 * w11;
                            let lg = src[i00 + 1] as f32 * w00
                                + src[i10 + 1] as f32 * w10
                                + src[i01 + 1] as f32 * w01
                                + src[i11 + 1] as f32 * w11;
                            let lb = src[i00 + 2] as f32 * w00
                                + src[i10 + 2] as f32 * w10
                                + src[i01 + 2] as f32 * w01
                                + src[i11 + 2] as f32 * w11;

                            out_r = out_r * (1.0 - la) + lr * la;
                            out_g = out_g * (1.0 - la) + lg * la;
                            out_b = out_b * (1.0 - la) + lb * la;
                            out_a = out_a * (1.0 - la) + la;
                        }
                    }

                    let a8 = (out_a.clamp(0.0, 1.0) * 255.0).round() as u32;
                    let r8 = (out_r.clamp(0.0, 255.0)).round() as u32;
                    let g8 = (out_g.clamp(0.0, 255.0)).round() as u32;
                    let b8 = (out_b.clamp(0.0, 255.0)).round() as u32;
                    pixels[row_off + px as usize] = (a8 << 24) | (r8 << 16) | (g8 << 8) | b8;
                }
            }

            let dst_pt = POINT { x: pos_x, y: pos_y };
            let win_size = SIZE {
                cx: canvas,
                cy: canvas,
            };
            let src_pt = POINT { x: 0, y: 0 };
            let blend = BLENDFUNCTION {
                BlendOp: AC_SRC_OVER as u8,
                BlendFlags: 0,
                SourceConstantAlpha: 255,
                AlphaFormat: AC_SRC_ALPHA as u8,
            };

            UpdateLayeredWindow(
                hwnd,
                screen_dc,
                &dst_pt,
                &win_size,
                mem_dc,
                &src_pt,
                0,
                &blend,
                ULW_ALPHA,
            );

            std::thread::sleep(std::time::Duration::from_millis(8));
        }

        SelectObject(mem_dc, old_obj);
        DeleteObject(dib);
        DeleteDC(mem_dc);
        ReleaseDC(std::ptr::null_mut(), screen_dc);
        DestroyWindow(hwnd);
        UnregisterClassW(class_name.as_ptr(), hinst);
    }
}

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
    ctx.options_mut(|o| {
        o.line_scroll_speed = 56.0;
    });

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
    style.spacing.scroll = egui::style::ScrollStyle {
        floating: true,
        bar_width: 10.0,
        handle_min_length: 36.0,
        bar_inner_margin: 4.0,
        bar_outer_margin: 5.0,
        floating_width: 5.0,
        floating_allocated_width: 14.0,
        foreground_color: false,
        dormant_background_opacity: 0.0,
        active_background_opacity: 0.0,
        interact_background_opacity: 0.0,
        dormant_handle_opacity: 0.0,
        active_handle_opacity: 0.0,
        interact_handle_opacity: 0.0,
    };
    style.scroll_animation = egui::style::ScrollAnimation::new(1800.0, egui::Rangef::new(0.08, 0.22));

    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.override_text_color = None;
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
    visuals.widgets.inactive.corner_radius = CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(92, 92, 98));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(5);

    visuals.widgets.active.bg_fill = BG_SELECTED;
    visuals.widgets.active.weak_bg_fill = BG_SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(5);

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

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GlowKind {
    Primary,
    Secondary,
    Danger,
}

pub struct GlowButton<'a> {
    label: &'a str,
    kind: GlowKind,
    active: bool,
    min_h: f32,
}

impl<'a> GlowButton<'a> {
    pub fn active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }
}

impl<'a> egui::Widget for GlowButton<'a> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let enabled = ui.is_enabled();
        let font = FontId::new(12.5, FontFamily::Proportional);
        let galley = ui.painter().layout_no_wrap(
            self.label.to_string(),
            font.clone(),
            if enabled { TEXT_PRIMARY } else { TEXT_MUTED },
        );
        let pad_x = 14.0_f32;
        let desired = egui::vec2((galley.size().x + pad_x * 2.0).max(58.0), self.min_h);
        let sense = if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        };
        let (rect, mut resp) = ui.allocate_exact_size(desired, sense);
        if enabled {
            resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
        }

        let ctx = ui.ctx();
        let id = resp.id;
        let hovered = enabled && resp.hovered();
        let pressed = enabled && resp.is_pointer_button_down_on();
        let focused = enabled && resp.has_focus();

        let hov_t = ease_out_cubic(ctx.animate_bool_with_time(
            id.with("glow_h"),
            hovered,
            anim_time(ANIM_FAST),
        ));
        let act_t = ease_out_cubic(ctx.animate_bool_with_time(
            id.with("glow_a"),
            self.active,
            anim_time(ANIM_FAST),
        ));
        let prs_t = ctx.animate_bool_with_time(
            id.with("glow_p"),
            pressed,
            anim_time(0.06),
        );
        let foc_t = ctx.animate_bool_with_time(
            id.with("glow_f"),
            focused,
            anim_time(ANIM_FAST),
        );

        let sheen_id = id.with("glow_sheen");
        let now = ctx.input(|i| i.time);
        let mut sheen_pos = -1.0_f32;
        if !prefers_reduced_motion() && enabled {
            if hovered {
                let start_t = ctx.data_mut(|d| {
                    *d.get_temp_mut_or_insert_with(sheen_id, || now)
                });
                let el = (now - start_t) as f32;
                let dur = 0.42_f32;
                if el < dur {
                    sheen_pos = ease_out_cubic(el / dur);
                    ctx.request_repaint();
                }
            } else {
                ctx.data_mut(|d| d.remove::<f64>(sheen_id));
            }
        }

        let glow_rgb = match self.kind {
            GlowKind::Primary => Color32::from_rgb(139, 92, 246),
            GlowKind::Secondary => Color32::from_rgb(124, 58, 237),
            GlowKind::Danger => Color32::from_rgb(220, 62, 54),
        };

        let (rest_fill, hov_fill, prs_fill, rest_border, hov_border, rest_text) = match self.kind {
            GlowKind::Primary => (
                ACCENT_BLUE,
                Color32::from_rgb(139, 78, 248),
                Color32::from_rgb(106, 46, 212),
                ACCENT_BLUE_BORDER,
                Color32::from_rgb(184, 152, 255),
                Color32::WHITE,
            ),
            GlowKind::Secondary => (
                Color32::from_rgb(38, 38, 43),
                Color32::from_rgb(48, 42, 62),
                Color32::from_rgb(34, 28, 48),
                Color32::from_rgb(68, 68, 76),
                Color32::from_rgb(148, 108, 248),
                TEXT_PRIMARY,
            ),
            GlowKind::Danger => (
                ACCENT_DANGER,
                Color32::from_rgb(210, 54, 46),
                Color32::from_rgb(156, 34, 28),
                ACCENT_DANGER_BORDER,
                Color32::from_rgb(245, 118, 112),
                Color32::WHITE,
            ),
        };

        let draw_rect = rect.shrink(0.5 * prs_t);
        let radius = CornerRadius::same(6);
        let intensity = match self.kind {
            GlowKind::Primary | GlowKind::Danger => {
                if enabled {
                    (0.32 + 0.68 * hov_t).max(act_t) * (1.0 - 0.35 * prs_t)
                } else {
                    0.0
                }
            }
            GlowKind::Secondary => {
                if enabled {
                    (hov_t.max(act_t * 0.85)) * (1.0 - 0.35 * prs_t)
                } else {
                    0.0
                }
            }
        };

        let painter = ui.painter();

        if intensity > 0.01 {
            for (expand, alpha_k) in [
                (5.5_f32, 0.045_f32),
                (3.8_f32, 0.085_f32),
                (2.3_f32, 0.13_f32),
                (1.1_f32, 0.18_f32),
            ] {
                let a = (intensity * alpha_k * 255.0).round() as u8;
                if a > 0 {
                    painter.rect_filled(
                        draw_rect.expand(expand),
                        CornerRadius::same((6.0 + expand).round() as u8),
                        Color32::from_rgba_unmultiplied(glow_rgb.r(), glow_rgb.g(), glow_rgb.b(), a),
                    );
                }
            }
        }

        let (fill, border_col, text_col) = if !enabled {
            (
                Color32::from_rgb(33, 33, 37),
                Color32::from_rgb(50, 50, 56),
                TEXT_MUTED,
            )
        } else {
            let active_fill = if self.kind == GlowKind::Secondary && act_t > 0.01 {
                lerp_color(rest_fill, BG_SELECTED, act_t)
            } else {
                rest_fill
            };
            let active_border = if self.kind == GlowKind::Secondary && act_t > 0.01 {
                lerp_color(rest_border, ACCENT_BLUE_BORDER, act_t)
            } else {
                rest_border
            };
            let f = lerp_color(lerp_color(active_fill, hov_fill, hov_t), prs_fill, prs_t);
            let b = lerp_color(active_border, hov_border, hov_t.max(act_t));
            let tc = lerp_color(rest_text, Color32::WHITE, hov_t.max(act_t));
            (f, b, tc)
        };

        painter.rect(
            draw_rect,
            radius,
            fill,
            Stroke::new(1.0_f32, border_col),
            egui::StrokeKind::Inside,
        );

        if sheen_pos >= 0.0 {
            let clipped = painter.with_clip_rect(draw_rect.shrink(1.0));
            let travel = draw_rect.width() + 56.0;
            let cx = draw_rect.left() - 28.0 + travel * sheen_pos;
            let fade = (1.0 - (sheen_pos * 2.0 - 1.0).abs()).clamp(0.0, 1.0);
            for (w, k) in [(44.0_f32, 0.35_f32), (24.0_f32, 0.65_f32), (10.0_f32, 1.0_f32)] {
                let sa = (fade * 14.0 * k).round() as u8;
                if sa > 0 {
                    let band = egui::Rect::from_center_size(
                        egui::pos2(cx, draw_rect.center().y),
                        egui::vec2(w, draw_rect.height()),
                    );
                    clipped.rect_filled(
                        band,
                        CornerRadius::same(4),
                        Color32::from_rgba_unmultiplied(255, 255, 255, sa),
                    );
                }
            }
        }

        if foc_t > 0.02 {
            let fa = (foc_t * 235.0).round() as u8;
            painter.rect_stroke(
                draw_rect.expand(2.2),
                CornerRadius::same(8),
                Stroke::new(1.6_f32, Color32::from_rgba_unmultiplied(196, 181, 253, fa)),
                egui::StrokeKind::Outside,
            );
        }

        let text_galley = painter.layout_no_wrap(self.label.to_string(), font, text_col);
        let text_pos = egui::pos2(
            draw_rect.center().x - text_galley.size().x * 0.5,
            draw_rect.center().y - text_galley.size().y * 0.5 + 0.5 * prs_t,
        );
        painter
            .with_clip_rect(draw_rect.shrink2(egui::vec2(6.0, 2.0)))
            .galley(text_pos, text_galley, text_col);

        resp
    }
}

pub fn toolbar_button(label: &str) -> GlowButton<'_> {
    GlowButton {
        label,
        kind: GlowKind::Secondary,
        active: false,
        min_h: 28.0,
    }
}

pub fn primary_button(label: &str) -> GlowButton<'_> {
    GlowButton {
        label,
        kind: GlowKind::Primary,
        active: false,
        min_h: 28.0,
    }
}

pub fn danger_button(label: &str) -> GlowButton<'_> {
    GlowButton {
        label,
        kind: GlowKind::Danger,
        active: false,
        min_h: 28.0,
    }
}

pub fn group_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CHROME)
        .stroke(Stroke::new(1.0_f32, BORDER_GRID))
        .corner_radius(CornerRadius::same(RADIUS_MD))
        .inner_margin(Margin::same(SPACE_LG as i8))
}

#[allow(dead_code)]
pub fn settings_card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CHROME)
        .stroke(Stroke::new(1.0_f32, BORDER_GRID))
        .corner_radius(CornerRadius::same(RADIUS_MD))
        .inner_margin(Margin::ZERO)
}

#[allow(dead_code)]
pub fn settings_section_header(ui: &mut egui::Ui, title: &str) {
    ui.label(egui::RichText::new(title).size(14.5).strong().color(TEXT_PRIMARY));
    ui.add_space(SPACE_SM);
}

#[allow(dead_code)]
pub fn settings_hairline(ui: &mut egui::Ui) {
    let w = ui.available_width().max(1.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 1.0), egui::Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(1.0_f32, BORDER_GRID),
    );
}

pub fn paint_glow_scrollbar<R>(
    ui: &egui::Ui,
    out: &egui::scroll_area::ScrollAreaOutput<R>,
    always_visible: bool,
) {
    let view_h = out.inner_rect.height();
    let content_h = out.content_size.y;
    let scrollable = content_h > view_h + 0.5;
    if !scrollable && !always_visible {
        return;
    }

    let scroll_style = ui.spacing().scroll;
    let show_factor = ui.ctx().animate_bool_responsive(
        out.id.with("v"),
        always_visible || scrollable,
    );
    if show_factor <= 0.01 {
        return;
    }

    let right_edge = out.inner_rect.right() + show_factor * scroll_style.floating_allocated_width;
    let track_top = out.inner_rect.top() + 4.0;
    let track_bottom = (out.inner_rect.bottom() - 4.0).max(track_top + 8.0);
    let track_h = (track_bottom - track_top).max(1.0);

    let area_rect = egui::Rect::from_min_max(
        out.inner_rect.min,
        egui::pos2(right_edge, out.inner_rect.bottom()),
    );
    let bar_resp = ui.ctx().read_response(out.id.with(1usize));
    let bar_hovered = bar_resp
        .as_ref()
        .is_some_and(|r| r.hovered() || r.dragged() || r.is_pointer_button_down_on());
    let bar_dragged = bar_resp
        .as_ref()
        .is_some_and(|r| r.dragged() || r.is_pointer_button_down_on());
    if bar_hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let area_hovered = ui.rect_contains_pointer(area_rect) || bar_hovered;

    let prev_id = out.id.with("glow_sb_prev_off");
    let prev_off = ui
        .ctx()
        .data(|d| d.get_temp::<f32>(prev_id).unwrap_or(out.state.offset.y));
    let moving = (out.state.offset.y - prev_off).abs() > 0.2;
    ui.ctx()
        .data_mut(|d| d.insert_temp(prev_id, out.state.offset.y));
    if moving || bar_dragged {
        ui.ctx().request_repaint();
    }

    let area_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
        out.id.with("glow_sb_area"),
        area_hovered,
        anim_time(ANIM_FAST),
    ));
    let hov_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
        out.id.with("glow_sb_hov"),
        bar_hovered,
        anim_time(ANIM_FAST),
    ));
    let drag_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
        out.id.with("glow_sb_drag"),
        bar_dragged,
        anim_time(ANIM_FAST),
    ));
    let act_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
        out.id.with("glow_sb_act"),
        moving || bar_hovered,
        anim_time(ANIM_SLOW),
    ));

    let energy = (hov_t * 0.85 + act_t * 0.45 + drag_t * 0.35).clamp(0.0, 1.0);
    let width = egui::lerp(
        5.0..=9.5,
        (hov_t * 0.78 + act_t * 0.22 + area_t * 0.14).clamp(0.0, 1.0),
    ) * show_factor;
    let max_x = right_edge - scroll_style.bar_outer_margin;
    let min_x = max_x - width;
    let track_rect = egui::Rect::from_min_max(
        egui::pos2(min_x, track_top),
        egui::pos2(max_x, track_bottom),
    );
    let track_r = (width * 0.5).ceil() as u8;
    let painter = ui.painter();

    let groove_fill = lerp_color(
        Color32::from_rgba_unmultiplied(255, 255, 255, ((8.0 + 10.0 * area_t) * show_factor) as u8),
        Color32::from_rgba_unmultiplied(139, 92, 246, (34.0 * show_factor) as u8),
        energy,
    );
    let groove_stroke = Stroke::new(
        1.0_f32,
        Color32::from_rgba_unmultiplied(139, 92, 246, (44.0 * energy * show_factor) as u8),
    );
    painter.rect(
        track_rect,
        CornerRadius::same(track_r),
        groove_fill,
        groove_stroke,
        egui::StrokeKind::Inside,
    );

    if !scrollable {
        return;
    }

    let max_off = (content_h - view_h).max(1.0);
    let thumb_len = ((view_h / content_h) * track_h)
        .max(scroll_style.handle_min_length)
        .min(track_h);
    let travel = (track_h - thumb_len).max(0.0);
    let frac = (out.state.offset.y / max_off).clamp(0.0, 1.0);
    let thumb_top = track_top + frac * travel;
    let thumb_rect = egui::Rect::from_min_size(
        egui::pos2(min_x, thumb_top),
        egui::vec2(width, thumb_len),
    );

    let outer_alpha = ((18.0 + 50.0 * energy) * show_factor).round() as u8;
    let inner_alpha = ((24.0 + 68.0 * energy) * show_factor).round() as u8;
    painter.rect_filled(
        thumb_rect.expand2(egui::vec2(3.2, 4.0)),
        CornerRadius::same(track_r.saturating_add(4)),
        Color32::from_rgba_unmultiplied(124, 58, 237, outer_alpha),
    );
    painter.rect_filled(
        thumb_rect.expand2(egui::vec2(1.4, 2.0)),
        CornerRadius::same(track_r.saturating_add(2)),
        Color32::from_rgba_unmultiplied(167, 139, 250, inner_alpha),
    );

    let idle_thumb = Color32::from_rgba_unmultiplied(138, 118, 196, (180.0 * show_factor) as u8);
    let active_thumb = lerp_color(ACCENT_BLUE_BORDER, Color32::from_rgb(196, 181, 253), drag_t);
    let thumb_fill = lerp_color(idle_thumb, active_thumb, energy);
    let rim_alpha = ((44.0 + 136.0 * energy) * show_factor).round() as u8;
    painter.rect(
        thumb_rect,
        CornerRadius::same(track_r),
        thumb_fill,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(221, 214, 254, rim_alpha)),
        egui::StrokeKind::Inside,
    );
}

#[allow(dead_code)]
pub fn settings_action_row(
    ui: &mut egui::Ui,
    width: f32,
    title: &str,
    subtitle: &str,
    subtitle_col: Color32,
    subtitle_mono: bool,
    trailing_reserve_w: f32,
    add_trailing: impl FnOnce(&mut egui::Ui),
) {
    let inner_w = (width - SPACE_LG * 2.0).max(160.0);
    let text_w = if trailing_reserve_w > 0.0 {
        (inner_w - trailing_reserve_w - SPACE_LG).max(120.0)
    } else {
        inner_w
    };
    egui::Frame::new()
        .inner_margin(Margin::symmetric(SPACE_LG as i8, SPACE_MD as i8))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(text_w, 0.0),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        ui.set_max_width(text_w);
                        ui.spacing_mut().item_spacing.y = SPACE_XS;
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(title).size(13.0).color(TEXT_PRIMARY),
                            )
                            .wrap(),
                        );
                        let mut sub = egui::RichText::new(subtitle).size(11.5).color(subtitle_col);
                        if subtitle_mono {
                            sub = sub.monospace();
                        }
                        ui.add(egui::Label::new(sub).wrap());
                    },
                );
                if trailing_reserve_w > 0.0 {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), add_trailing);
                }
            });
        });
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
    ui.painter().rect_filled(
        pill_rect.expand(3.0),
        CornerRadius::same(7),
        Color32::from_rgba_unmultiplied(124, 58, 237, 24),
    );
    ui.painter().rect_filled(
        pill_rect.expand(1.4),
        CornerRadius::same(5),
        Color32::from_rgba_unmultiplied(139, 92, 246, 36),
    );
    ui.painter().rect(
        pill_rect,
        CornerRadius::same(4),
        ACCENT_BLUE,
        Stroke::new(1.0_f32, ACCENT_BLUE_BORDER),
        egui::StrokeKind::Inside,
    );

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

fn paint_toggle_visual(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    id_salt: impl std::hash::Hash,
    on: bool,
    hovered: bool,
) {
    let on_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
        ui.id().with(("toggle_on", &id_salt)),
        on,
        anim_time(ANIM_FAST),
    ));
    let hov_t = ui.ctx().animate_bool_with_time(
        ui.id().with(("toggle_hov", &id_salt)),
        hovered,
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
}

#[allow(dead_code)]
pub fn fluent_toggle(ui: &mut egui::Ui, id_salt: impl std::hash::Hash, on: &mut bool) -> egui::Response {
    let desired = egui::vec2(40.0, 20.0);
    let (rect, mut resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    paint_toggle_visual(ui, rect, id_salt, *on, resp.hovered());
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
    let inner_w = (width - SPACE_LG * 2.0).max(160.0);
    let toggle_w = 40.0_f32;
    let state_w = 24.0_f32;
    let trailing_w = state_w + SPACE_SM + toggle_w;
    let text_w = (inner_w - trailing_w - SPACE_LG).max(120.0);

    let title_galley = ui.painter().layout(
        title.to_string(),
        FontId::proportional(13.0),
        TEXT_PRIMARY,
        text_w,
    );
    let sub_galley = ui.painter().layout(
        subtitle.to_string(),
        FontId::proportional(11.5),
        TEXT_SECONDARY,
        text_w,
    );
    let content_h = (title_galley.size().y + SPACE_XS + sub_galley.size().y).max(20.0);
    let row_h = (content_h + SPACE_MD * 2.0).max(52.0);

    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, row_h), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    resp.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Checkbox, ui.is_enabled(), *value, title)
    });
    let hovered = resp.hovered();
    let hov_t = ui.ctx().animate_bool_with_time(
        ui.id().with(("srow_h", &id_salt)),
        hovered,
        anim_time(ANIM_FAST),
    );
    if hov_t > 0.005 {
        let bg = Color32::from_rgba_unmultiplied(44, 44, 49, (255.0 * hov_t) as u8);
        ui.painter()
            .rect_filled(rect.shrink(1.0), CornerRadius::same(RADIUS_SM), bg);
    }

    if resp.clicked() {
        *value = !*value;
    }

    let text_x = rect.left() + SPACE_LG;
    let top_y = rect.center().y - content_h * 0.5;
    ui.painter()
        .galley(egui::pos2(text_x, top_y), title_galley.clone(), TEXT_PRIMARY);
    ui.painter().galley(
        egui::pos2(text_x, top_y + title_galley.size().y + SPACE_XS),
        sub_galley,
        TEXT_SECONDARY,
    );

    let sw_rect = egui::Rect::from_min_size(
        egui::pos2(rect.right() - SPACE_LG - toggle_w, rect.center().y - 10.0),
        egui::vec2(toggle_w, 20.0),
    );
    paint_toggle_visual(ui, sw_rect, id_salt, *value, hovered);

    let state_label = if *value { "On" } else { "Off" };
    let state_col = if *value { TEXT_PRIMARY } else { TEXT_MUTED };
    ui.painter().text(
        egui::pos2(sw_rect.left() - SPACE_SM, rect.center().y),
        egui::Align2::RIGHT_CENTER,
        state_label,
        FontId::proportional(12.0),
        state_col,
    );
}
