use crate::models::RecoveryScripts;
use base64::Engine as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Embedded PowerShell scripts and registry manifest so the single portable `.exe`
/// works completely standalone without any external files.
const PS_COMMON: &[u8] = include_bytes!("../../scripts/ps/common.ps1");
const PS_REGISTRY: &[u8] = include_bytes!("../../scripts/ps/registry.json");
const PS_AUDIT: &[u8] = include_bytes!("../../scripts/ps/audit-offline.ps1");
const PS_SNAPSHOT: &[u8] = include_bytes!("../../scripts/ps/snapshot.ps1");
const PS_APPLY: &[u8] = include_bytes!("../../scripts/ps/apply-privacy.ps1");
const PS_FIREWALL: &[u8] = include_bytes!("../../scripts/ps/firewall-shield.ps1");
const PS_SESSION: &[u8] = include_bytes!("../../scripts/ps/session.ps1");

const RECOVERY_PS1: &[u8] = include_bytes!("../../resources/emergency-recover.ps1");
const RECOVERY_BAT: &[u8] = include_bytes!("../../resources/emergency-recover.bat");

const EMBEDDED_PS_FILES: &[(&str, &[u8])] = &[
    ("common.ps1", PS_COMMON),
    ("registry.json", PS_REGISTRY),
    ("audit-offline.ps1", PS_AUDIT),
    ("snapshot.ps1", PS_SNAPSHOT),
    ("apply-privacy.ps1", PS_APPLY),
    ("firewall-shield.ps1", PS_FIREWALL),
    ("session.ps1", PS_SESSION),
];

/// Returns `%APPDATA%\WocowPrivacyEnvs` (compatible with existing user data).
pub fn get_user_data_dir() -> PathBuf {
    let dir = dirs::config_dir()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
        .join("WocowPrivacyEnvs");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn get_desktop_dir() -> PathBuf {
    dirs::desktop_dir().unwrap_or_else(get_user_data_dir)
}

/// Atomic file write: creates a unique temporary sibling file and renames it into place.
pub fn atomic_write(path: &Path, contents: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建目录: {e}"))?;
    }
    let tmp_name = format!(
        "{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        use std::io::Write;
        f.write_all(contents)?;
        f.sync_all()?;
        drop(f);
        // On Windows, fs::rename replaces existing files atomically on NTFS when using MoveFileEx,
        // and Rust's std::fs::rename uses MoveFileExW(MOVEFILE_REPLACE_EXISTING).
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res.map_err(|e| format!("写入文件失败: {e}"))
}

/// Materializes embedded PowerShell scripts into `<data_dir>/runtime-ps/` and ensures byte-for-byte
/// integrity before execution.
pub fn ensure_ps_scripts_dir(data_dir: &Path) -> Result<PathBuf, String> {
    let ps_dir = data_dir.join("runtime-ps");
    fs::create_dir_all(&ps_dir).map_err(|e| format!("无法创建脚本目录: {e}"))?;
    for &(name, bytes) in EMBEDDED_PS_FILES {
        let target = ps_dir.join(name);
        let up_to_date = fs::read(&target).map(|existing| existing == bytes).unwrap_or(false);
        if !up_to_date {
            atomic_write(&target, bytes)?;
        }
    }
    Ok(ps_dir)
}

pub fn copy_recovery_scripts(directory: &Path) -> Result<RecoveryScripts, String> {
    fs::create_dir_all(directory).map_err(|e| format!("无法创建恢复目录: {e}"))?;
    let ps1_path = directory.join("emergency-recover.ps1");
    let bat_path = directory.join("emergency-recover.bat");
    atomic_write(&ps1_path, RECOVERY_PS1)?;
    atomic_write(&bat_path, RECOVERY_BAT)?;
    Ok(RecoveryScripts {
        ps1_path: ps1_path.to_string_lossy().to_string(),
        bat_path: bat_path.to_string_lossy().to_string(),
    })
}

/// Windows DPAPI current-user encryption for proxy credentials (`dpapi:<base64>`).
#[cfg(windows)]
pub fn encrypt_dpapi(plaintext: &str) -> Result<String, String> {
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut std::ffi::c_void,
            p_prompt_struct: *mut std::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    let bytes = plaintext.as_bytes();
    let input = DataBlob {
        cb_data: bytes.len() as u32,
        pb_data: bytes.as_ptr() as *mut u8,
    };
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    let ok = unsafe {
        CryptProtectData(
            &input,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pb_data.is_null() {
        return Err("DPAPI 加密失败".to_string());
    }
    let encrypted = unsafe {
        let slice = std::slice::from_raw_parts(output.pb_data, output.cb_data as usize);
        let encoded = base64::engine::general_purpose::STANDARD.encode(slice);
        LocalFree(output.pb_data as *mut std::ffi::c_void);
        encoded
    };
    Ok(format!("dpapi:{encrypted}"))
}

#[cfg(windows)]
pub fn decrypt_dpapi(encoded: &str) -> Result<String, String> {
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut std::ffi::c_void,
            p_prompt_struct: *mut std::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    let b64 = encoded.strip_prefix("dpapi:").unwrap_or(encoded);
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "DPAPI 解码失败".to_string())?;
    let input = DataBlob {
        cb_data: raw.len() as u32,
        pb_data: raw.as_ptr() as *mut u8,
    };
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pb_data.is_null() {
        return Err("DPAPI 解密失败".to_string());
    }
    let result = unsafe {
        let slice = std::slice::from_raw_parts(output.pb_data, output.cb_data as usize);
        let text = String::from_utf8(slice.to_vec()).map_err(|_| "DPAPI 解密结果非 UTF-8".to_string());
        LocalFree(output.pb_data as *mut std::ffi::c_void);
        text
    };
    result
}

#[cfg(not(windows))]
pub fn encrypt_dpapi(plaintext: &str) -> Result<String, String> {
    Ok(format!(
        "dpapi:{}",
        base64::engine::general_purpose::STANDARD.encode(plaintext.as_bytes())
    ))
}

#[cfg(not(windows))]
pub fn decrypt_dpapi(encoded: &str) -> Result<String, String> {
    let b64 = encoded.strip_prefix("dpapi:").unwrap_or(encoded);
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "DPAPI 解码失败".to_string())?;
    String::from_utf8(raw).map_err(|_| "DPAPI 解密结果非 UTF-8".to_string())
}
