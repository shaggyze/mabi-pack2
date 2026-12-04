use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use base64::prelude::*;

#[cfg(target_os = "windows")]
use winapi::um::dpapi::CryptUnprotectData;
#[cfg(target_os = "windows")]
use winapi::um::wincrypt::CRYPTOAPI_BLOB;

#[cfg(target_os = "windows")]
pub fn dpapi_decrypt(encrypted: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    let mut data_in = CRYPTOAPI_BLOB {
        cbData: encrypted.len() as u32,
        pbData: encrypted.as_ptr() as *mut _,
    };
    let mut data_out = CRYPTOAPI_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let success = unsafe {
        CryptUnprotectData(&mut data_in, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), 0, &mut data_out)
    };
    if success == 0 {
        return Err("CryptUnprotectData failed".to_string());
    }
    let decrypted = unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) }.to_vec();
    unsafe { winapi::um::winbase::LocalFree(data_out.pbData as *mut _) };
    Ok(decrypted)
}

#[cfg(not(target_os = "windows"))]
pub fn dpapi_decrypt(_encrypted: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI only available on Windows".to_string())
}

pub fn get_webview2_key() -> Result<Vec<u8>, String> {
    let localappdata = std::env::var("LOCALAPPDATA").map_err(|_| "LOCALAPPDATA not set".to_string())?;
    // Chromium keeps `Local State` at the user-data root, beside (not inside) the `Default` profile.
    let local_state_path = std::path::PathBuf::from(localappdata)
        .join("com.shaggyze.mabi-patcher")
        .join("EBWebView")
        .join("Local State");
    get_chromium_key(&local_state_path)
}

/// Decrypt the AES-256 master key from a Chromium `Local State` file
/// (`os_crypt.encrypted_key`, base64 → strip 5-byte "DPAPI" prefix → DPAPI decrypt).
/// Works for any Chromium browser (Chrome/Edge/Brave) and the app's own WebView2.
pub fn get_chromium_key(local_state_path: &std::path::Path) -> Result<Vec<u8>, String> {
    let text = std::fs::read_to_string(local_state_path).map_err(|e| e.to_string())?;
    let json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let b64_key = json["os_crypt"]["encrypted_key"].as_str().ok_or("No encrypted_key in Local State")?;
    let decoded = BASE64_STANDARD.decode(b64_key).map_err(|e| e.to_string())?;
    if decoded.len() < 5 || &decoded[0..5] != b"DPAPI" {
        return Err("Invalid key format (expected DPAPI prefix)".to_string());
    }
    dpapi_decrypt(&decoded[5..])
}

/// Chromium cookie DBs at `meta.version` >= 24 prepend SHA-256(host_key) (32
/// bytes) to every cookie value before encrypting it; strip it from the
/// decrypted bytes. Older DBs (and too-short values) are returned unchanged.
pub fn strip_host_hash(decrypted: &[u8], db_version: i64) -> &[u8] {
    const HOST_HASH_LEN: usize = 32;
    if db_version >= 24 && decrypted.len() >= HOST_HASH_LEN {
        &decrypted[HOST_HASH_LEN..]
    } else {
        decrypted
    }
}

/// Decrypt a `v10` AES-256-GCM cookie value; `db_version` is the cookie DB's
/// `meta.version` (see [`strip_host_hash`]).
pub fn decrypt_cookie(encrypted_value: &[u8], key: &[u8], db_version: i64) -> Result<String, String> {
    if encrypted_value.len() < 3 + 12 + 16 || &encrypted_value[0..3] != b"v10" {
        return Err("Invalid cookie format (expected v10 prefix)".to_string());
    }
    let nonce = &encrypted_value[3..3 + 12];
    let ciphertext = &encrypted_value[3 + 12..];
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let nonce_arr = aes_gcm::Nonce::try_from(nonce).map_err(|_| "Invalid cookie nonce".to_string())?;
    let decrypted = cipher.decrypt(&nonce_arr, ciphertext).map_err(|e| e.to_string())?;
    String::from_utf8(strip_host_hash(&decrypted, db_version).to_vec()).map_err(|e| e.to_string())
}

/// A Chromium browser whose v20 cookies are unwrapped by its own elevation
/// service (its per-browser `IElevator` COM server has a distinct CLSID/IID).
#[derive(Clone, Copy, Debug)]
pub enum AppBoundBrowser {
    Chrome,
    Edge,
    Brave,
}

/// Decrypt a Chrome 127+ `v20` AES-256-GCM cookie value with the app-bound key.
/// The plaintext is a 32-byte domain hash followed by the cookie value.
pub fn decrypt_cookie_v20(encrypted_value: &[u8], key: &[u8]) -> Result<String, String> {
    if encrypted_value.len() < 3 + 12 + 16 || &encrypted_value[0..3] != b"v20" {
        return Err("Invalid cookie format (expected v20 prefix)".to_string());
    }
    let nonce = &encrypted_value[3..3 + 12];
    let ciphertext = &encrypted_value[3 + 12..];
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let nonce_arr = aes_gcm::Nonce::try_from(nonce).map_err(|_| "Invalid cookie nonce".to_string())?;
    let decrypted = cipher.decrypt(&nonce_arr, ciphertext).map_err(|e| e.to_string())?;
    let value = if decrypted.len() >= 32 { &decrypted[32..] } else { &decrypted[..] };
    String::from_utf8(value.to_vec()).map_err(|e| e.to_string())
}

/// Recover the 32-byte app-bound AES key from a Chromium `Local State`
/// (`os_crypt.app_bound_encrypted_key`, base64 → strip 4-byte "APPB" → unwrap
/// through the browser's `IElevator` COM elevation service). Current Chrome may
/// bind the elevator to its own install path and reject outside callers; the
/// caller treats an `Err` as "v20 present but not decryptable".
#[cfg(target_os = "windows")]
pub use app_bound::decrypt_app_bound_key;

#[cfg(not(target_os = "windows"))]
pub fn decrypt_app_bound_key(_browser: AppBoundBrowser, _local_state_path: &std::path::Path) -> Result<Vec<u8>, String> {
    Err("app-bound decryption is Windows-only".to_string())
}

/// Child-process entry point: `mabi-patcher --app-bound-key <chrome|edge|brave>
/// <local_state_path>`. Prints the 32-byte key as lowercase hex to stdout and
/// exits 0, or exits non-zero on failure. Run in a separate process so a crash
/// in the browser's COM elevator cannot take down the GUI. Returns (does nothing)
/// when the flag is absent.
pub fn run_app_bound_key_if_requested() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("--app-bound-key") {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        use std::io::Write;
        let browser = match args.get(2).map(String::as_str) {
            Some("chrome") => AppBoundBrowser::Chrome,
            Some("edge") => AppBoundBrowser::Edge,
            Some("brave") => AppBoundBrowser::Brave,
            _ => std::process::exit(2),
        };
        let path = match args.get(3) {
            Some(p) => std::path::PathBuf::from(p),
            None => std::process::exit(2),
        };
        match decrypt_app_bound_key(browser, &path) {
            Ok(key) => {
                let hex: String = key.iter().map(|b| format!("{:02x}", b)).collect();
                let _ = std::io::stdout().write_all(hex.as_bytes());
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            Err(_) => std::process::exit(1),
        }
    }
    #[cfg(not(target_os = "windows"))]
    std::process::exit(1);
}

#[cfg(target_os = "windows")]
mod app_bound {
    use super::AppBoundBrowser;
    use base64::prelude::*;
    use std::path::Path;
    use winapi::ctypes::c_void;
    use std::ptr::null_mut;
    use winapi::shared::guiddef::GUID;
    use winapi::shared::minwindef::DWORD;
    use winapi::shared::winerror::HRESULT;
    use winapi::shared::wtypes::BSTR;
    use winapi::um::combaseapi::{CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize};
    use winapi::um::oleauto::{SysAllocStringByteLen, SysFreeString, SysStringByteLen};
    use winapi::um::unknwnbase::IUnknown;

    // IElevator : IUnknown — DecryptData is at vtable slot 5 (after the three
    // IUnknown methods, RunRecoveryCRXElevated and EncryptData).
    #[repr(C)]
    struct IElevatorVtbl {
        query_interface: unsafe extern "system" fn(*mut IElevator, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut IElevator) -> u32,
        release: unsafe extern "system" fn(*mut IElevator) -> u32,
        run_recovery_crx_elevated: unsafe extern "system" fn(*mut IElevator, BSTR, BSTR, BSTR, BSTR, DWORD, *mut usize) -> HRESULT,
        encrypt_data: unsafe extern "system" fn(*mut IElevator, i32, BSTR, *mut BSTR, *mut DWORD) -> HRESULT,
        decrypt_data: unsafe extern "system" fn(*mut IElevator, BSTR, *mut BSTR, *mut DWORD) -> HRESULT,
    }
    #[repr(C)]
    struct IElevator {
        vtbl: *const IElevatorVtbl,
    }

    const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> GUID {
        GUID { Data1: d1, Data2: d2, Data3: d3, Data4: d4 }
    }

    /// (CLSID, IID) of the browser's elevation service.
    fn elevator_ids(b: AppBoundBrowser) -> (GUID, GUID) {
        match b {
            AppBoundBrowser::Chrome => (
                guid(0x708860E0, 0xF641, 0x4611, [0x88, 0x95, 0x7D, 0x86, 0x7D, 0xD3, 0x67, 0x5B]),
                guid(0x463ABECF, 0x410D, 0x407F, [0x8A, 0xF5, 0x0D, 0xF3, 0x5A, 0x00, 0x5C, 0xC8]),
            ),
            AppBoundBrowser::Edge => (
                guid(0x1FCBE96C, 0x1697, 0x43AF, [0x91, 0x40, 0x28, 0x97, 0xC7, 0xC6, 0x97, 0x67]),
                guid(0xC9C2B807, 0x7731, 0x4F34, [0x81, 0xB7, 0x44, 0xFF, 0x77, 0x79, 0x52, 0x2B]),
            ),
            AppBoundBrowser::Brave => (
                guid(0x576B31AF, 0x6369, 0x4B6B, [0x85, 0x60, 0xE4, 0xB2, 0x03, 0xA9, 0x7A, 0x8B]),
                guid(0xF396861E, 0x0C8E, 0x4C71, [0x82, 0x56, 0x2F, 0xAE, 0x6D, 0x75, 0x9C, 0xE9]),
            ),
        }
    }

    pub fn decrypt_app_bound_key(browser: AppBoundBrowser, local_state_path: &Path) -> Result<Vec<u8>, String> {
        let text = std::fs::read_to_string(local_state_path).map_err(|e| e.to_string())?;
        let json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let b64 = json["os_crypt"]["app_bound_encrypted_key"]
            .as_str()
            .ok_or("no app_bound_encrypted_key in Local State")?;
        let blob = BASE64_STANDARD.decode(b64).map_err(|e| e.to_string())?;
        if blob.len() < 4 || &blob[0..4] != b"APPB" {
            return Err("app-bound key missing APPB prefix".to_string());
        }
        unsafe { call_elevator(browser, &blob[4..]) }
    }

    unsafe fn call_elevator(browser: AppBoundBrowser, cipher: &[u8]) -> Result<Vec<u8>, String> {
        // MTA, not STA: this runs on a Tokio blocking worker with no message
        // pump, and an STA there deadlocks on the out-of-process elevator call.
        const COINIT_MULTITHREADED: DWORD = 0x0;
        const CLSCTX_LOCAL_SERVER: DWORD = 0x4;
        const RPC_C_AUTHN_DEFAULT: DWORD = 0xFFFF_FFFF;
        const RPC_C_AUTHZ_DEFAULT: DWORD = 0xFFFF_FFFF;
        const RPC_C_AUTHN_LEVEL_PKT_PRIVACY: DWORD = 6;
        const RPC_C_IMP_LEVEL_IMPERSONATE: DWORD = 3;
        const EOAC_DYNAMIC_CLOAKING: DWORD = 0x40;

        let (clsid, iid) = elevator_ids(browser);
        let hr = CoInitializeEx(null_mut(), COINIT_MULTITHREADED);
        // S_OK/S_FALSE mean this call initialized COM; RPC_E_CHANGED_MODE (negative)
        // means another mode was already set, so we must not balance it.
        let did_init = hr >= 0;
        let result = (|| -> Result<Vec<u8>, String> {
            let mut elev: *mut IElevator = null_mut();
            let hr = CoCreateInstance(
                &clsid,
                null_mut(),
                CLSCTX_LOCAL_SERVER,
                &iid,
                &mut elev as *mut _ as *mut *mut c_void,
            );
            if hr < 0 || elev.is_null() {
                return Err(format!("CoCreateInstance failed 0x{:08X}", hr as u32));
            }
            let _ = CoSetProxyBlanket(
                elev as *mut IUnknown,
                RPC_C_AUTHN_DEFAULT,
                RPC_C_AUTHZ_DEFAULT,
                null_mut(),
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                null_mut(),
                EOAC_DYNAMIC_CLOAKING,
            );
            let vt = &*(*elev).vtbl;
            let in_bstr = SysAllocStringByteLen(cipher.as_ptr() as *const i8, cipher.len() as u32);
            if in_bstr.is_null() {
                (vt.release)(elev);
                return Err("SysAllocStringByteLen failed".to_string());
            }
            let mut out_bstr: BSTR = null_mut();
            let mut last_error: DWORD = 0;
            let hr = (vt.decrypt_data)(elev, in_bstr, &mut out_bstr, &mut last_error);
            SysFreeString(in_bstr);
            if hr < 0 || out_bstr.is_null() {
                (vt.release)(elev);
                return Err(format!("IElevator::DecryptData failed 0x{:08X} (last_error {})", hr as u32, last_error));
            }
            let len = SysStringByteLen(out_bstr) as usize;
            let data = std::slice::from_raw_parts(out_bstr as *const u8, len).to_vec();
            SysFreeString(out_bstr);
            (vt.release)(elev);
            if data.len() < 32 {
                return Err(format!("elevator returned {} bytes, need >= 32", data.len()));
            }
            Ok(data[data.len() - 32..].to_vec())
        })();
        if did_init {
            CoUninitialize();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_hash_stripped_only_from_v24_dbs() {
        let mut v = vec![0xAAu8; 32];
        v.extend_from_slice(b"cookie-value");
        assert_eq!(strip_host_hash(&v, 24), b"cookie-value");
        assert_eq!(strip_host_hash(&v, 25), b"cookie-value");
        assert_eq!(strip_host_hash(&v, 23), &v[..]);
        assert_eq!(strip_host_hash(b"short", 24), b"short");
    }

    #[test]
    fn decrypt_cookie_strips_hash_for_v24() {
        let key = [7u8; 32];
        let nonce = [1u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut plain = vec![0xFFu8; 32];
        plain.extend_from_slice(b"NxLSession-value");
        let ct = cipher.encrypt(&aes_gcm::Nonce::try_from(&nonce[..]).unwrap(), plain.as_slice()).unwrap();
        let mut enc = b"v10".to_vec();
        enc.extend_from_slice(&nonce);
        enc.extend_from_slice(&ct);
        assert_eq!(decrypt_cookie(&enc, &key, 24).unwrap(), "NxLSession-value");
        assert!(decrypt_cookie(&enc, &key, 0).is_err(), "hash bytes are not UTF-8");
    }
}
