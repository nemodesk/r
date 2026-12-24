//! Local application lock for the desktop UI.
//!
//! This is deliberately separate from the remote-access permanent password and
//! from `RustDesk2.toml`. The latter is synchronized with the service process;
//! this secret only protects opening the main UI and quitting the tray.
//!
//! Only a random salt and a PBKDF2 hash are stored. There is intentionally no
//! recovery/backdoor path. Uninstall must delete [`file`].

use hbb_common::{
    anyhow::anyhow,
    config::Config,
    log,
    rand::{rngs::OsRng, RngCore},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};

const ITERATIONS: u32 = 210_000;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AppLockConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    salt: String,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    iterations: u32,
}

enum LoadState {
    Missing,
    Valid(AppLockConfig),
    Invalid,
}

pub fn file() -> std::path::PathBuf {
    Config::path("app_lock.toml")
}

fn load() -> LoadState {
    let path = file();
    match std::fs::read_to_string(&path) {
        Ok(content) => match hbb_common::toml::from_str(&content) {
            Ok(cfg) => LoadState::Valid(cfg),
            Err(err) => {
                log::error!("Failed to parse app lock config '{}': {}", path.display(), err);
                LoadState::Invalid
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => LoadState::Missing,
        Err(err) => {
            log::error!("Failed to read app lock config '{}': {}", path.display(), err);
            LoadState::Invalid
        }
    }
}

fn load_valid() -> Option<AppLockConfig> {
    match load() {
        LoadState::Valid(cfg) => Some(cfg),
        LoadState::Missing => Some(AppLockConfig::default()),
        LoadState::Invalid => None,
    }
}

fn save(cfg: &AppLockConfig) -> ResultType<()> {
    let path = file();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    hbb_common::config::store_path(path, cfg)?;
    Ok(())
}

fn valid_secret(cfg: &AppLockConfig) -> bool {
    (100_000..=2_000_000).contains(&cfg.iterations)
        && hex::decode(&cfg.salt)
            .map(|salt| salt.len() == SALT_LEN)
            .unwrap_or(false)
        && hex::decode(&cfg.hash)
            .map(|hash| hash.len() == KEY_LEN)
            .unwrap_or(false)
}

pub fn is_enabled() -> bool {
    match load() {
        // A damaged/unreadable config must fail closed. Verification below
        // also rejects malformed salt/hash fields of an enabled record.
        LoadState::Invalid => true,
        LoadState::Missing => false,
        LoadState::Valid(cfg) if !cfg.enabled => false,
        // Enabled but missing/malformed secret is also a damaged state:
        // require the uninstall recovery path rather than failing open.
        LoadState::Valid(_) => true,
    }
}

fn hash_password(password: &str, salt: &[u8], iterations: u32) -> String {
    let mut out = [0u8; KEY_LEN];
    pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
        password.as_bytes(),
        salt,
        iterations,
        &mut out,
    );
    hex::encode(out)
}

fn random_salt() -> Vec<u8> {
    let mut salt = vec![0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

fn valid_password_len(password: &str) -> bool {
    let len = password.chars().count();
    (4..=128).contains(&len)
}

/// Enable the lock or change its password. When already enabled, the current
/// password must be supplied and verified first.
pub fn set_password(old_password: &str, new_password: &str) -> ResultType<()> {
    if !valid_password_len(new_password) {
        return Err(anyhow!("password length must be 4-128 characters"));
    }
    let current = load_valid()
        .ok_or_else(|| anyhow!("app lock config is damaged; uninstall to reset"))?;
    if current.enabled && !verify(old_password) {
        return Err(anyhow!("current password is incorrect"));
    }
    let salt = random_salt();
    let iterations = if (100_000..=2_000_000).contains(&current.iterations) {
        current.iterations
    } else {
        ITERATIONS
    };
    let cfg = AppLockConfig {
        enabled: true,
        salt: hex::encode(&salt),
        hash: hash_password(new_password, &salt, iterations),
        iterations,
    };
    save(&cfg)?;
    Ok(())
}

pub fn verify(password: &str) -> bool {
    let Some(cfg) = load_valid() else {
        // Damaged config cannot be unlocked by guessing; uninstall is the
        // documented recovery path.
        return false;
    };
    if !cfg.enabled || cfg.salt.is_empty() || cfg.hash.is_empty() {
        // If the feature is off there is nothing to unlock.
        return !cfg.enabled;
    }
    if !valid_secret(&cfg) {
        return false;
    }
    let Ok(salt) = hex::decode(&cfg.salt) else {
        return false;
    };
    let Ok(expected) = hex::decode(&cfg.hash) else {
        return false;
    };
    let actual = hash_password(password, &salt, cfg.iterations);
    let Ok(actual) = hex::decode(actual) else {
        return false;
    };
    // Constant-time comparison for equal-length digests.
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Disable and remove the stored secret. The current password is mandatory.
pub fn disable(password: &str) -> ResultType<()> {
    match load() {
        LoadState::Missing => return Ok(()),
        LoadState::Invalid => {
            return Err(anyhow!("app lock config is damaged; uninstall to reset"));
        }
        LoadState::Valid(cfg) if !cfg.enabled => {
            if !clear() {
                return Err(anyhow!("failed to remove app lock config"));
            }
            return Ok(());
        }
        LoadState::Valid(_) => {}
    }
    if !verify(password) {
        return Err(anyhow!("current password is incorrect"));
    }
    if !clear() {
        return Err(anyhow!("failed to remove app lock config"));
    }
    Ok(())
}

/// Called by the disable action and uninstallers only. Must never be invoked
/// by ordinary upgrade or startup paths. Returns false when an existing file
/// could not be removed.
pub fn clear() -> bool {
    let path = file();
    match std::fs::remove_file(&path) {
        Ok(()) => {
            log::info!("App lock config removed: {}", path.display());
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(err) => {
            log::error!("Failed to remove app lock config '{}': {}", path.display(), err);
            false
        }
    }
}

// ---- C ABI used by the Windows runner and the tray process ----
//
// Flutter uses the same exports through `dart:ffi`. Keeping the ABI here avoids
// editing generated flutter_rust_bridge output. Strings are UTF-8; returned
// error messages must be released with `app_lock_free_string`.

const APP_LOCK_OK: i32 = 0;
const APP_LOCK_WRONG_PASSWORD: i32 = 1;
const APP_LOCK_INVALID_PASSWORD: i32 = 2;
const APP_LOCK_IO_ERROR: i32 = 3;

fn c_string(value: String) -> *mut std::os::raw::c_char {
    std::ffi::CString::new(value)
        .unwrap_or_else(|_| std::ffi::CString::new("").unwrap())
        .into_raw()
}

/// Returns 1 when the lock is enabled, 0 otherwise.
#[no_mangle]
pub extern "C" fn app_lock_is_enabled() -> i32 {
    i32::from(u8::from(is_enabled()))
}

/// Returns 1 for a correct password (or when the lock is disabled), else 0.
#[no_mangle]
pub extern "C" fn app_lock_verify(password: *const std::os::raw::c_char) -> i32 {
    if password.is_null() {
        return 0;
    }
    let Ok(password) = unsafe { std::ffi::CStr::from_ptr(password) }.to_str() else {
        return 0;
    };
    i32::from(u8::from(verify(password)))
}

fn set_password_result(old_password: &str, new_password: &str) -> i32 {
    if !valid_password_len(new_password) {
        return APP_LOCK_INVALID_PASSWORD;
    }
    match set_password(old_password, new_password) {
        Ok(()) => APP_LOCK_OK,
        Err(err) if err.to_string() == "current password is incorrect" => {
            APP_LOCK_WRONG_PASSWORD
        }
        Err(err) => {
            log::error!("Failed to set app lock password: {}", err);
            APP_LOCK_IO_ERROR
        }
    }
}

/// Returns APP_LOCK_* status.
#[no_mangle]
pub extern "C" fn app_lock_set_password(
    old_password: *const std::os::raw::c_char,
    new_password: *const std::os::raw::c_char,
) -> i32 {
    let old_password = if old_password.is_null() {
        ""
    } else {
        unsafe { std::ffi::CStr::from_ptr(old_password) }
            .to_str()
            .unwrap_or("")
    };
    let Some(new_password) = (if new_password.is_null() {
        None
    } else {
        unsafe { std::ffi::CStr::from_ptr(new_password) }.to_str().ok()
    }) else {
        return APP_LOCK_INVALID_PASSWORD;
    };
    set_password_result(old_password, new_password)
}

/// Returns APP_LOCK_* status.
#[no_mangle]
pub extern "C" fn app_lock_disable(password: *const std::os::raw::c_char) -> i32 {
    if password.is_null() {
        return APP_LOCK_WRONG_PASSWORD;
    }
    let Ok(password) = unsafe { std::ffi::CStr::from_ptr(password) }.to_str() else {
        return APP_LOCK_WRONG_PASSWORD;
    };
    match disable(password) {
        Ok(()) => APP_LOCK_OK,
        Err(err) if err.to_string() == "current password is incorrect" => {
            APP_LOCK_WRONG_PASSWORD
        }
        Err(err) => {
            log::error!("Failed to disable app lock: {}", err);
            APP_LOCK_IO_ERROR
        }
    }
}

/// Returns a localized message for the last status. The caller owns the string.
#[no_mangle]
pub extern "C" fn app_lock_status_message(status: i32) -> *mut std::os::raw::c_char {
    let key = match status {
        APP_LOCK_WRONG_PASSWORD => "Current password is incorrect",
        APP_LOCK_INVALID_PASSWORD => "Password must be 4-128 characters",
        APP_LOCK_IO_ERROR => "Failed to save app lock password",
        _ => "",
    };
    c_string(crate::lang::translate(key.to_owned()))
}

#[no_mangle]
pub extern "C" fn app_lock_free_string(ptr: *mut std::os::raw::c_char) {
    if !ptr.is_null() {
        unsafe { drop(std::ffi::CString::from_raw(ptr)) };
    }
}

#[cfg(windows)]
pub fn prompt_for_password(parent: isize, title: &str, message: &str) -> Option<String> {
    use std::ffi::c_void;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_CAPTION: u32 = 0x00C0_0000;
    const WS_SYSMENU: u32 = 0x0008_0000;
    const WS_CLIPCHILDREN: u32 = 0x0200_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_TABSTOP: u32 = 0x0001_0000;
    const WS_EX_CLIENTEDGE: u32 = 0x0000_0200;
    const WS_EX_DLGMODALFRAME: u32 = 0x0000_0001;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_CONTROLPARENT: u32 = 0x0001_0000;
    const DS_CENTER: u32 = 0x0800;
    const DS_MODALFRAME: u32 = 0x80;
    const ES_PASSWORD: u32 = 0x0020;
    const ES_AUTOHSCROLL: u32 = 0x0080;
    const BS_DEFPUSHBUTTON: u32 = 0x0001;
    const WM_COMMAND: u32 = 0x0111;
    const WM_INITDIALOG: u32 = 0x0110;
    const WM_CLOSE: u32 = 0x0010;
    const EM_SETLIMITTEXT: u32 = 0x00C5;
    const IDOK: usize = 1;
    const IDCANCEL: usize = 2;
    const ID_PASSWORD: usize = 100;

    #[link(name = "user32")]
    extern "system" {
        fn DialogBoxIndirectParamW(
            h_instance: *mut c_void,
            template: *const c_void,
            parent: *mut c_void,
            dialog_proc: Option<
                unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
            >,
            init_param: isize,
        ) -> isize;
        fn GetDlgItem(hwnd: *mut c_void, id: i32) -> *mut c_void;
        fn SetFocus(hwnd: *mut c_void) -> *mut c_void;
        fn SendMessageW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize)
            -> isize;
        fn GetWindowTextW(hwnd: *mut c_void, text: *mut u16, max_count: i32) -> i32;
        fn EndDialog(hwnd: *mut c_void, result: isize) -> i32;
    }

    #[repr(C)]
    struct DlgTemplateHeader {
        style: u32,
        ex_style: u32,
        cdit: u16,
        x: i16,
        y: i16,
        cx: i16,
        cy: i16,
    }

    let ok_text = crate::lang::translate("OK".to_owned());
    let cancel_text = crate::lang::translate("Cancel".to_owned());

    // Dialog units. The template is built in memory so no resource script or
    // additional build step is needed in the Flutter runner.
    let mut template = Vec::<u16>::new();
    fn push_u16(template: &mut Vec<u16>, value: u16) {
        template.push(value);
    }
    fn push_u32(template: &mut Vec<u16>, value: u32) {
        template.push((value & 0xffff) as u16);
        template.push((value >> 16) as u16);
    }
    fn align_dword(template: &mut Vec<u16>) {
        while (template.len() * 2) % 4 != 0 {
            template.push(0);
        }
    }
    fn push_z(template: &mut Vec<u16>, value: &str) {
        template.extend(value.encode_utf16());
        template.push(0);
    }

    let header = DlgTemplateHeader {
        style: WS_POPUP
            | WS_VISIBLE
            | WS_CAPTION
            | WS_SYSMENU
            | WS_CLIPCHILDREN
            | DS_MODALFRAME
            | DS_CENTER,
        ex_style: WS_EX_DLGMODALFRAME | WS_EX_TOPMOST | WS_EX_CONTROLPARENT,
        cdit: 4,
        x: 0,
        y: 0,
        cx: 210,
        cy: 82,
    };
    push_u32(&mut template, header.style);
    push_u32(&mut template, header.ex_style);
    push_u16(&mut template, header.cdit);
    push_u16(&mut template, header.x as u16);
    push_u16(&mut template, header.y as u16);
    push_u16(&mut template, header.cx as u16);
    push_u16(&mut template, header.cy as u16);
    push_u16(&mut template, 0); // no menu
    push_u16(&mut template, 0); // default dialog class
    push_z(&mut template, title);

    // Static label.
    align_dword(&mut template);
    push_u32(&mut template, WS_CHILD | WS_VISIBLE);
    push_u32(&mut template, 0);
    push_u16(&mut template, 10);
    push_u16(&mut template, 10);
    push_u16(&mut template, 190);
    push_u16(&mut template, 12);
    push_u16(&mut template, 101);
    push_u16(&mut template, 0xffff);
    push_u16(&mut template, 0x0082); // static
    push_z(&mut template, message);
    push_u16(&mut template, 0); // creation data

    // Password edit.
    align_dword(&mut template);
    push_u32(&mut template, WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL);
    push_u32(&mut template, WS_EX_CLIENTEDGE);
    push_u16(&mut template, 10);
    push_u16(&mut template, 27);
    push_u16(&mut template, 190);
    push_u16(&mut template, 14);
    push_u16(&mut template, ID_PASSWORD as u16);
    push_u16(&mut template, 0xffff);
    push_u16(&mut template, 0x0081); // edit
    push_u16(&mut template, 0); // empty text
    push_u16(&mut template, 0); // creation data

    // OK button.
    align_dword(&mut template);
    push_u32(&mut template, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON);
    push_u32(&mut template, 0);
    push_u16(&mut template, 105);
    push_u16(&mut template, 55);
    push_u16(&mut template, 42);
    push_u16(&mut template, 16);
    push_u16(&mut template, IDOK as u16);
    push_u16(&mut template, 0xffff);
    push_u16(&mut template, 0x0080); // button
    push_z(&mut template, &ok_text);
    push_u16(&mut template, 0); // creation data

    // Cancel button.
    align_dword(&mut template);
    push_u32(&mut template, WS_CHILD | WS_VISIBLE | WS_TABSTOP);
    push_u32(&mut template, 0);
    push_u16(&mut template, 153);
    push_u16(&mut template, 55);
    push_u16(&mut template, 47);
    push_u16(&mut template, 16);
    push_u16(&mut template, IDCANCEL as u16);
    push_u16(&mut template, 0xffff);
    push_u16(&mut template, 0x0080); // button
    push_z(&mut template, &cancel_text);
    push_u16(&mut template, 0); // creation data

    unsafe extern "system" fn dialog_proc(
        hwnd: *mut c_void,
        msg: u32,
        wparam: usize,
        _lparam: isize,
    ) -> isize {
        match msg {
            WM_INITDIALOG => {
                let edit = GetDlgItem(hwnd, ID_PASSWORD as i32);
                // 128 Unicode scalar values may take up to 256 UTF-16 units.
                SendMessageW(edit, EM_SETLIMITTEXT, 256, 0);
                SetFocus(edit);
                1
            }
            WM_COMMAND => {
                let id = wparam & 0xffff;
                if id == IDOK {
                    let edit = GetDlgItem(hwnd, ID_PASSWORD as i32);
                    let mut buffer = vec![0u16; 257];
                    let len = GetWindowTextW(edit, buffer.as_mut_ptr(), buffer.len() as i32);
                    let password = if len <= 0 {
                        String::new()
                    } else {
                        String::from_utf16_lossy(&buffer[..len as usize])
                    };
                    // Store through a property-free route: the dialog result
                    // carries a pointer allocated by Rust and recovered below.
                    let boxed = Box::new(password);
                    EndDialog(hwnd, Box::into_raw(boxed) as isize);
                    1
                } else if id == IDCANCEL {
                    EndDialog(hwnd, 0);
                    1
                } else {
                    0
                }
            }
            WM_CLOSE => {
                EndDialog(hwnd, 0);
                1
            }
            _ => 0,
        }
    }

    // DLGTEMPLATE requires DWORD alignment. Vec<u16> only guarantees 2-byte
    // alignment, so copy the built template into a u32-backed allocation.
    let mut aligned_template = vec![0u32; (template.len() + 1) / 2];
    unsafe {
        std::ptr::copy_nonoverlapping(
            template.as_ptr() as *const u8,
            aligned_template.as_mut_ptr() as *mut u8,
            template.len() * 2,
        );
    }

    let result = unsafe {
        DialogBoxIndirectParamW(
            std::ptr::null_mut(),
            aligned_template.as_ptr() as *const c_void,
            parent as *mut c_void,
            Some(dialog_proc),
            0,
        )
    };
    if result == 0 || result == -1 {
        return None;
    }
    Some(unsafe { *Box::from_raw(result as *mut String) })
}

/// Interactive gate used by the tray and one-shot launcher. Returns false on
/// cancel; bad passwords stay in the retry loop.
#[cfg(windows)]
pub fn ensure_unlocked(parent: isize, title: &str) -> bool {
    if !is_enabled() {
        return true;
    }
    let caption = format!(
        "{} - {}",
        title,
        crate::lang::translate("App lock".to_owned())
    );
    let message = crate::lang::translate("Enter app lock password".to_owned());
    loop {
        let password = prompt_for_password(parent, &caption, &message);
        let Some(password) = password else {
            return false;
        };
        if verify(&password) {
            return true;
        }
        let error = crate::lang::translate("Current password is incorrect".to_owned());
        unsafe {
            use std::ffi::c_void;
            #[link(name = "user32")]
            extern "system" {
                fn MessageBoxW(
                    hwnd: *mut c_void,
                    text: *const u16,
                    caption: *const u16,
                    flags: u32,
                ) -> i32;
            }
            let text: Vec<u16> = error
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let caption: Vec<u16> = caption
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            MessageBoxW(
                parent as *mut c_void,
                text.as_ptr(),
                caption.as_ptr(),
                0x30,
            );
        }
    }
}

/// Called directly by the Windows runner before showing the main window.
#[cfg(windows)]
#[no_mangle]
pub extern "C" fn app_lock_ensure_unlocked(parent: isize) -> i32 {
    i32::from(u8::from(ensure_unlocked(parent, &crate::get_app_name())))
}

#[cfg(all(test, not(target_os = "android")))]
mod tests {
    use super::*;

    // These tests only exercise hashing; touching Config::path in unit tests
    // would read/write the real user's config directory.
    #[test]
    fn hash_is_salted_and_verifiable() {
        let salt = random_salt();
        let a = hash_password("secret", &salt, 100_000);
        let b = hash_password("secret", &salt, 100_000);
        let c = hash_password("other", &salt, 100_000);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), KEY_LEN * 2);
    }
}
