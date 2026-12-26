use eframe::egui;
use std::env;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, PostMessageW,
    PostQuitMessage, PrivateExtractIconsW, RegisterClassW, SetForegroundWindow, TrackPopupMenu,
    TranslateMessage, HICON, HWND_MESSAGE, IDI_APPLICATION, MF_STRING, MSG, TPM_NONOTIFY,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_RBUTTONUP, WNDCLASSW,
};

const WM_TRAY_ICON: u32 = WM_APP + 42;
const CMD_OPEN: usize = 1001;
const CMD_QUIT: usize = 1002;
const TRAY_UID: u32 = 1;

struct TrayShared {
    ctx: egui::Context,
    force_quit: Arc<AtomicBool>,
}

static TRAY_SHARED: OnceLock<TrayShared> = OnceLock::new();

pub struct TrayHandle {
    hwnd: Arc<AtomicIsize>,
}

impl TrayHandle {
    pub fn spawn(ctx: egui::Context, force_quit: Arc<AtomicBool>) -> Self {
        let _ = TRAY_SHARED.set(TrayShared { ctx, force_quit });
        let hwnd_slot = Arc::new(AtomicIsize::new(0));
        let hwnd_bg = Arc::clone(&hwnd_slot);

        thread::spawn(move || unsafe {
            let hinstance = GetModuleHandleW(std::ptr::null());
            let class_name = to_wide("UnSnailTrayWindowClass");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(tray_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return;
            }
            hwnd_bg.store(hwnd as isize, Ordering::SeqCst);

            let hicon = load_tray_icon();
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = TRAY_UID;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_ICON;
            nid.hIcon = if hicon.is_null() {
                LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
            } else {
                hicon
            };
            let tip = to_wide("UnSnail");
            for (dst, &src) in nid.szTip.iter_mut().zip(tip.iter()) {
                *dst = src;
            }
            Shell_NotifyIconW(NIM_ADD, &nid);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            Shell_NotifyIconW(NIM_DELETE, &nid);
            if !hicon.is_null() {
                DestroyIcon(hicon);
            }
        });

        Self { hwnd: hwnd_slot }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        let raw = self.hwnd.swap(0, Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                PostMessageW(raw as HWND, WM_CLOSE, 0, 0);
            }
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY_ICON => {
            let event = (lparam & 0xFFFF) as u32;
            if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                restore_main_window();
            } else if event == WM_RBUTTONUP {
                show_tray_menu(hwnd);
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn restore_main_window() {
    if let Some(shared) = TRAY_SHARED.get() {
        shared.ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        shared.ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        shared.ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        shared.ctx.request_repaint();
    }
}

unsafe fn quit_main_window(hwnd: HWND) {
    if let Some(shared) = TRAY_SHARED.get() {
        shared.force_quit.store(true, Ordering::SeqCst);
    }
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_UID;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    std::process::exit(0);
}

unsafe fn show_tray_menu(hwnd: HWND) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    let open_label = to_wide("Open UnSnail");
    let quit_label = to_wide("Quit");
    AppendMenuW(menu, MF_STRING, CMD_OPEN, open_label.as_ptr());
    AppendMenuW(menu, MF_STRING, CMD_QUIT, quit_label.as_ptr());

    let mut pt: POINT = std::mem::zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null(),
    );
    DestroyMenu(menu);

    if cmd as usize == CMD_OPEN {
        restore_main_window();
    } else if cmd as usize == CMD_QUIT {
        quit_main_window(hwnd);
    }
}

unsafe fn load_tray_icon() -> HICON {
    let Ok(exe) = env::current_exe() else {
        return std::ptr::null_mut();
    };
    let wide = to_wide(&exe.to_string_lossy());
    let mut hicon: HICON = std::ptr::null_mut();
    let mut icon_id = 0u32;
    let count = PrivateExtractIconsW(wide.as_ptr(), 0, 32, 32, &mut hicon, &mut icon_id, 1, 0);
    if count > 0 && !hicon.is_null() {
        hicon
    } else {
        std::ptr::null_mut()
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}
