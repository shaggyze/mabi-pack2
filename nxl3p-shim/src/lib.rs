//! Replacement for `nexon_x64.dll`, which the official Nexon Launcher normally
//! deploys next to its `nexon_client.exe`.
//!
//! Mabinogi's `nexon_api_x64.dll` finds a running `nexon_client.exe`, loads
//! `<its dir>\bin\nexon_x64.dll` and calls `nxapi_get_func_addr(code)`:
//!
//!   0xbeef0001  init(param)                 -> i32 (0 = ok)
//!   0xbeef0002  close()
//!   0xbeef0003  getProductId(buf, size)     -> i32
//!   0xbeef0004  getProductTicket(buf, size) -> i32   <- the passport
//!   0xbeef0005  getClientToken(buf, size)   -> i32
//!   0xbeef0006  stub(buf, size)             -> i32
//!
//! Ticket hand-off, in order of preference:
//!   1. the Nexon SDK pipe: `init` asks the launcher's pipe server (the stand-in
//!      for `nexon_client.exe`) for `getProductTicket`, which is what the real
//!      `nexon_x64.dll`'s caller does — no side channel touches the game;
//!   2. a per-launch named file mapping `Local\nxl3p.ticket.{GUID}` (DACL:
//!      current user + SYSTEM), laid out [magic "NXL1"][u32 LE len][UTF-8];
//!      its name comes from `NXL3P_TICKET_MAP` or `--nxl3p-map`;
//!   3. a session-long ticket file named by `NXL3P_TICKET_FILE` /
//!      `--nxl3p-ticket-file` (the fallback for a late or second `init`).
//! `init` copies the ticket, zeroes the mapping, clears the env var and sets
//! `<name>.ready`. Nothing ticket-related is ever logged.
//! The old `mabi-patcher`-named env vars, args and mapping prefix are still
//! read, so an older launcher can still drive this build.

/// Env var and command-line flag naming the ticket mapping (see the crate docs).
pub const TICKET_MAP_ENV: &str = "NXL3P_TICKET_MAP";
pub const TICKET_MAP_ARG: &str = "--nxl3p-map";
/// Env var naming the session-long ticket *file*: the fallback for a late or
/// second `init`, when the one-shot mapping is already consumed.
pub const TICKET_FILE_ENV: &str = "NXL3P_TICKET_FILE";
/// Client.exe argument carrying that file's path (elevated starts lose the env).
pub const TICKET_FILE_ARG: &str = "--nxl3p-ticket-file";
const TICKET_MAP_PREFIX: &str = r"Local\nxl3p.ticket.";
/// Names older builds used; still accepted so an older launcher keeps working.
const LEGACY_MAP_ENV: &str = "MABI_PATCHER_TICKET_MAP";
const LEGACY_FILE_ENV: &str = "MABI_PATCHER_TICKET_FILE";
const LEGACY_MAP_ARG: &str = "--mabi-map";
const LEGACY_FILE_ARG: &str = "--mabi-ticket-file";
const LEGACY_MAP_PREFIX: &str = r"Local\mabi-patcher.ticket.";
pub const TICKET_MAP_CAPACITY: usize = 4096;
pub const TICKET_MAP_MAGIC: u32 = u32::from_le_bytes(*b"NXL1");
const LEGACY_TICKET_MAP_MAGIC: u32 = u32::from_le_bytes(*b"MPT1");
/// The fixed Nexon SDK pipe name the launcher serves (src/launcher/launch.rs).
pub const NEXON_PIPE_NAME: &str = r"\\.\pipe\{79d303ac-af79-46c3-9ae0-6cd4ff4805ad}";
/// Longest ticket accepted, in UTF-16 units.
pub const TICKET_MAX_CHARS: usize = 1023;

fn is_braced_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && b[1..37].iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// True if `name` is a mabi-patcher ticket mapping name.
pub fn is_ticket_map_name(name: &str) -> bool {
    name.strip_prefix(TICKET_MAP_PREFIX)
        .or_else(|| name.strip_prefix(LEGACY_MAP_PREFIX))
        .is_some_and(is_braced_guid)
}

/// The mapping name from a `--mabi-map <name>` pair in a command line, if valid.
pub fn map_name_from_command_line(cmdline: &str) -> Option<&str> {
    let mut it = cmdline.split_whitespace();
    while let Some(tok) = it.next() {
        if tok == TICKET_MAP_ARG || tok == LEGACY_MAP_ARG {
            return it.next().map(|n| n.trim_matches('"')).filter(|n| is_ticket_map_name(n));
        }
    }
    None
}

/// The ticket file path from a `--mabi-ticket-file <path>` pair in a command line.
/// A path may contain spaces, so a quoted value is taken up to its closing quote;
/// only the shape is checked here, the file itself is validated when it is read.
pub fn ticket_file_from_command_line(cmdline: &str) -> Option<String> {
    // New name first; an older launcher appends the legacy spelling instead.
    let (idx, arg) = [TICKET_FILE_ARG, LEGACY_FILE_ARG]
        .iter()
        .filter_map(|a| cmdline.find(a).map(|i| (i, *a)))
        .min_by_key(|(i, _)| *i)?;
    // The token has to start a word, not sit inside another argument.
    if idx > 0 && !cmdline[..idx].ends_with(char::is_whitespace) {
        return None;
    }
    let rest = cmdline[idx + arg.len()..].trim_start();
    let value = match rest.strip_prefix('"') {
        Some(quoted) => &quoted[..quoted.find('"')?],
        None => rest.split_whitespace().next()?,
    };
    (!value.is_empty()).then(|| value.to_string())
}

/// The ticket in a mapping view, if the view holds a valid one.
pub fn decode_ticket(view: &[u8]) -> Option<String> {
    let magic = u32::from_le_bytes(view.get(..4)?.try_into().ok()?);
    if view.len() < 8 || (magic != TICKET_MAP_MAGIC && magic != LEGACY_TICKET_MAP_MAGIC) {
        return None;
    }
    let n = u32::from_le_bytes(view[4..8].try_into().ok()?) as usize;
    if n == 0 || n > view.len() - 8 {
        return None;
    }
    let t = std::str::from_utf8(&view[8..8 + n]).ok()?;
    (t.encode_utf16().count() <= TICKET_MAX_CHARS && !t.contains('\0')).then(|| t.to_string())
}

#[cfg(windows)]
pub mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::sync::Mutex;
    use winapi::um::handleapi::CloseHandle;

    struct State {
        ticket: Vec<u16>,
        product_id: Vec<u16>,
        ok: bool,
    }

    static STATE: Mutex<State> = Mutex::new(State { ticket: Vec::new(), product_id: Vec::new(), ok: false });

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn log(msg: &str) {
        use std::io::Write;
        let path = std::env::temp_dir().join("nxl3p_shim.log");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{}", msg);
        }
    }

    fn wipe_u16(v: &mut [u16]) {
        for x in v.iter_mut() {
            unsafe { std::ptr::write_volatile(x, 0) };
        }
    }

    fn wipe_string(mut s: String) {
        for b in unsafe { s.as_bytes_mut() } {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }

    /// Copy `src` into the caller's WCHAR buffer (NUL-terminated). A buffer too
    /// small for all of it gets -1 and is left untouched: a truncated ticket or
    /// product id would only fail later, less clearly.
    unsafe fn copy_out(src: &[u16], buf: *mut u16, size: u32) -> i32 {
        if buf.is_null() || src.len() >= size as usize {
            return -1;
        }
        std::ptr::copy_nonoverlapping(src.as_ptr(), buf, src.len());
        *buf.add(src.len()) = 0;
        0
    }

    /// The mapping name: env var first (then cleared so nothing the game starts
    /// inherits it), else the command-line fallback.
    fn mapping_name() -> Option<(String, &'static str)> {
        use winapi::um::processenv::SetEnvironmentVariableW;
        let from_env = std::env::var(TICKET_MAP_ENV)
            .ok()
            .or_else(|| std::env::var(LEGACY_MAP_ENV).ok());
        // Clear both spellings: nothing the game starts may inherit the name.
        for key in [TICKET_MAP_ENV, LEGACY_MAP_ENV] {
            unsafe { SetEnvironmentVariableW(wide_z(key).as_ptr(), std::ptr::null()) };
        }
        if let Some(n) = from_env.filter(|n| is_ticket_map_name(n)) {
            return Some((n, "env"));
        }
        let cl = command_line()?;
        map_name_from_command_line(&cl).map(|n| (n.to_string(), "command line"))
    }

    /// The raw command line, or None when it cannot be read.
    fn command_line() -> Option<String> {
        use winapi::um::processenv::GetCommandLineW;
        unsafe {
            let p = GetCommandLineW();
            if p.is_null() {
                return None;
            }
            let mut len = 0;
            while *p.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)))
        }
    }

    /// The ticket file path: env var first (never cleared, so a late init still
    /// finds it), else the command-line fallback.
    fn ticket_file() -> Option<(String, &'static str)> {
        if let Ok(p) = std::env::var(TICKET_FILE_ENV).or_else(|_| std::env::var(LEGACY_FILE_ENV)) {
            if !p.is_empty() {
                return Some((p, "env"));
            }
        }
        command_line().and_then(|cl| ticket_file_from_command_line(&cl)).map(|p| (p, "command line"))
    }

    /// Read the ticket from the session-long file. Unlike the mapping it is NOT
    /// deleted and the env var is NOT cleared: a second or late init must still be
    /// able to read it.
    fn read_ticket_file(path: &str) -> Option<String> {
        use std::io::Read;
        let mut f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                log(&format!("init: ticket file not readable ({})", e));
                return None;
            }
        };
        let mut buf = vec![0u8; TICKET_MAP_CAPACITY];
        let mut len = 0usize;
        while len < buf.len() {
            match f.read(&mut buf[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) => {
                    log(&format!("init: ticket file read failed ({})", e));
                    for b in buf.iter_mut() {
                        unsafe { std::ptr::write_volatile(b, 0) };
                    }
                    return None;
                }
            }
        }
        let ticket = if len >= 8 { decode_ticket(&buf[..len]) } else { None };
        for b in buf.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        ticket
    }

    /// Install `t` as the in-memory ticket, wiping the plaintext afterwards.
    fn store_ticket(st: &mut State, t: String) {
        wipe_u16(&mut st.ticket);
        st.ticket = wide(&t);
        st.ok = !st.ticket.is_empty();
        wipe_string(t);
    }

    /// Read the ticket from the mapping, then zero the mapping (one-shot).
    fn read_mapping(name: &str, quiet_missing: bool) -> Option<String> {
        use winapi::um::memoryapi::{MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_READ, FILE_MAP_WRITE};
        unsafe {
            let wname = wide_z(name);
            let mut access = FILE_MAP_READ | FILE_MAP_WRITE;
            let mut h = OpenFileMappingW(access, 0, wname.as_ptr());
            if h.is_null() {
                access = FILE_MAP_READ;
                h = OpenFileMappingW(access, 0, wname.as_ptr());
            }
            if h.is_null() {
                if !quiet_missing {
                    log(&format!("init: ticket mapping not found (error {})", std::io::Error::last_os_error()));
                }
                return None;
            }
            let view = MapViewOfFile(h, access, 0, 0, TICKET_MAP_CAPACITY) as *mut u8;
            if view.is_null() {
                CloseHandle(h);
                log("init: ticket mapping could not be mapped");
                return None;
            }
            let mut copy = vec![0u8; TICKET_MAP_CAPACITY];
            std::ptr::copy_nonoverlapping(view, copy.as_mut_ptr(), TICKET_MAP_CAPACITY);
            if access & FILE_MAP_WRITE != 0 {
                for i in 0..TICKET_MAP_CAPACITY {
                    std::ptr::write_volatile(view.add(i), 0);
                }
            }
            UnmapViewOfFile(view as *const _);
            CloseHandle(h);
            let ticket = decode_ticket(&copy);
            for b in copy.iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
            ticket
        }
    }

    fn signal_ready(name: &str) -> bool {
        use winapi::um::synchapi::{OpenEventW, SetEvent};
        const EVENT_MODIFY_STATE: u32 = 0x0002;
        unsafe {
            let ev = OpenEventW(EVENT_MODIFY_STATE, 0, wide_z(&format!("{}.ready", name)).as_ptr());
            if ev.is_null() {
                return false;
            }
            SetEvent(ev);
            CloseHandle(ev);
            true
        }
    }

    /// Ask the launcher's SDK pipe for this client's product ticket. This is the same
    /// request the real nexon_x64.dll's caller makes. Returns None on any failure so the
    /// mapping/file fallbacks (older launchers) still work.
    fn ticket_from_pipe(product_id: u64) -> Option<String> {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            match std::fs::OpenOptions::new().read(true).write(true).open(NEXON_PIPE_NAME) {
                Ok(mut pipe) => {
                    let req = format!(
                        "{{\"type\":\"getProductTicket\",\"req\":{{\"productId\":{}}},\"ver\":\"1.0\"}}",
                        product_id
                    );
                    let body = req.into_bytes();
                    let len = (body.len() as u32).to_le_bytes();
                    if pipe.write_all(&len).is_err() || pipe.write_all(&body).is_err() {
                        log("init: SDK pipe write failed");
                        return None;
                    }
                    let mut lenb = [0u8; 4];
                    if pipe.read_exact(&mut lenb).is_err() {
                        log("init: SDK pipe closed before the response");
                        return None;
                    }
                    let n = u32::from_le_bytes(lenb) as usize;
                    if n == 0 || n > TICKET_MAP_CAPACITY {
                        log("init: SDK pipe response length out of range");
                        return None;
                    }
                    let mut buf = vec![0u8; n];
                    if pipe.read_exact(&mut buf).is_err() {
                        log("init: SDK pipe response truncated");
                        return None;
                    }
                    let t = ticket_from_response(&buf)?;
                    log("init: ticket loaded (SDK pipe)");
                    return Some(t);
                }
                Err(_) => {
                    if Instant::now() >= deadline {
                        log("init: SDK pipe not available");
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }

    /// `res.ticket` out of an SDK response frame.
    fn ticket_from_response(buf: &[u8]) -> Option<String> {
        let v: serde_json::Value = serde_json::from_slice(buf).ok()?;
        if v["code"].as_i64().unwrap_or(-1) != 0 {
            log("init: SDK pipe answered with an error code");
            return None;
        }
        let t = v["res"]["ticket"].as_str()?.to_string();
        (!t.is_empty() && !t.contains('\0') && t.encode_utf16().count() <= TICKET_MAX_CHARS).then_some(t)
    }

    extern "system" fn shim_init(param: u64) -> i32 {
        log("init");
        let mut st = STATE.lock().unwrap();
        // param is sometimes a pointer; anything that doesn't look like an id means 10200.
        let pid = if param == 0 || param > 0xFFFF { 10200 } else { param };
        st.product_id = wide(&pid.to_string());

        // The launcher's ready event is named after the mapping it created for this
        // launch; signal it no matter which hand-off below succeeds.
        let ready_name: Option<String> = mapping_name().map(|(name, _)| name);

        // 0. The official hand-off: ask the launcher's SDK pipe server (the stand-in
        //    for nexon_client.exe) for this client's ticket, which is what the real
        //    nexon_x64.dll's caller does. No extra names are needed in the game.
        if let Some(t) = ticket_from_pipe(pid) {
            store_ticket(&mut st, t);
        }

        // 1. One-shot mapping: fallback for launchers that predate the pipe hand-off.
        //    Its name can be missing on a late or second init (the first init clears
        //    the env var), which is why the session-long file below exists.
        if !st.ok {
            match ready_name.as_deref() {
                Some(name) => {
                    let mut first = read_mapping(name, false);
                    if first.is_none() {
                        // A fast second client (multiclient) can reach the shim while the
                        // previous hand-off is still settling.
                        for _ in 0..8 {
                            std::thread::sleep(std::time::Duration::from_millis(250));
                            if let Some(t) = read_mapping(name, true) {
                                first = Some(t);
                                break;
                            }
                        }
                    }
                    match first {
                        Some(t) => {
                            store_ticket(&mut st, t);
                            log("init: ticket loaded (mapping)");
                        }
                        None => log("init: no valid ticket in the mapping"),
                    }
                }
                None => log("init: no ticket mapping name (env or command line)"),
            }
        }

        // 2. Session-long ticket file: redundancy for exactly those cases. It is never
        //    deleted and its env var is never cleared, so it keeps working after the
        //    one-shot mapping has been consumed or closed.
        if !st.ok {
            match ticket_file() {
                Some((path, source)) => match read_ticket_file(&path) {
                    Some(t) => {
                        store_ticket(&mut st, t);
                        log(&format!("init: ticket loaded (file from {})", source));
                    }
                    None => log("init: no valid ticket in the ticket file"),
                },
                None => log("init: no ticket file path (env or command line)"),
            }
        }

        let ok = st.ok;
        drop(st);
        if !ok {
            log("init: no ticket from mapping or file; NXALauncher init will fail");
        }
        if ok {
            if let Some(name) = ready_name {
                if !signal_ready(&name) {
                    log("init: ready event not found");
                }
            }
            0
        } else {
            -1
        }
    }

    extern "system" fn shim_close() {
        let mut st = STATE.lock().unwrap();
        wipe_u16(&mut st.ticket);
        st.ticket.clear();
        st.ok = false;
    }

    extern "system" fn shim_product_id(buf: *mut u16, size: u32) -> i32 {
        let st = STATE.lock().unwrap();
        unsafe { copy_out(&st.product_id, buf, size) }
    }

    extern "system" fn shim_product_ticket(buf: *mut u16, size: u32) -> i32 {
        let st = STATE.lock().unwrap();
        log(&format!("getProductTicket ok={} len={}", st.ok, st.ticket.len()));
        if !st.ok {
            return -2;
        }
        unsafe { copy_out(&st.ticket, buf, size) }
    }

    extern "system" fn shim_empty(buf: *mut u16, size: u32) -> i32 {
        unsafe { copy_out(&[], buf, size) }
    }

    /// Second export of the real DLL. Returning NULL makes the caller fall back to
    /// the `nxapi_get_func_addr` (v1) path.
    #[no_mangle]
    pub extern "system" fn GetDLLInterface() -> *const c_void {
        log("GetDLLInterface");
        std::ptr::null()
    }

    #[no_mangle]
    pub extern "system" fn nxapi_get_func_addr(code: u32) -> *const c_void {
        log(&format!("nxapi_get_func_addr 0x{:08X}", code));
        match code {
            0xBEEF_0001 => shim_init as *const c_void,
            0xBEEF_0002 => shim_close as *const c_void,
            0xBEEF_0003 => shim_product_id as *const c_void,
            0xBEEF_0004 => shim_product_ticket as *const c_void,
            _ => shim_empty as *const c_void,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = r"Local\mabi-patcher.ticket.{01234567-89AB-CDEF-0123-456789ABCDEF}";

    #[test]
    fn map_name_validation() {
        assert!(is_ticket_map_name(MAP));
        assert!(!is_ticket_map_name(r"Local\mabi-patcher.ticket.{nope}"));
        assert!(!is_ticket_map_name(r"Global\mabi-patcher.ticket.{01234567-89AB-CDEF-0123-456789ABCDEF}"));
        assert!(!is_ticket_map_name(""));
    }

    #[test]
    fn command_line_fallback() {
        let cl = format!(r#""C:\Nexon\Mabinogi\Client.exe" code:1622 /P:abc --mabi-map {}"#, MAP);
        assert_eq!(map_name_from_command_line(&cl), Some(MAP));
        assert_eq!(map_name_from_command_line(&format!("x --mabi-map \"{}\"", MAP)), Some(MAP));
        assert_eq!(map_name_from_command_line("Client.exe /P:abc"), None);
        assert_eq!(map_name_from_command_line("Client.exe --mabi-map"), None);
        assert_eq!(map_name_from_command_line(r"Client.exe --mabi-map Local\other"), None);
    }

    #[test]
    fn ticket_file_from_command_line_parses() {
        let cl = r#""C:\Mabi\Client.exe" /P:abc --mabi-ticket-file "C:\Users\A B\ticket.{01234567-89AB-CDEF-0123-456789ABCDEF}.bin""#;
        assert_eq!(
            ticket_file_from_command_line(cl).as_deref(),
            Some(r"C:\Users\A B\ticket.{01234567-89AB-CDEF-0123-456789ABCDEF}.bin")
        );
        assert_eq!(
            ticket_file_from_command_line(r"C:\x.exe --mabi-ticket-file C:\t.bin").as_deref(),
            Some(r"C:\t.bin")
        );
        assert_eq!(ticket_file_from_command_line("Client.exe /P:abc"), None, "absent");
        assert_eq!(ticket_file_from_command_line("Client.exe --mabi-ticket-file"), None, "no value");
        assert_eq!(ticket_file_from_command_line("Client.exe --mabi-ticket-file \"\""), None, "empty value");
        assert_eq!(ticket_file_from_command_line("x--mabi-ticket-file C:\t.bin"), None, "not a token");
    }

    #[test]
    fn decode() {
        let mut v = vec![0u8; TICKET_MAP_CAPACITY];
        v[..4].copy_from_slice(b"MPT1");
        v[4..8].copy_from_slice(&3u32.to_le_bytes());
        v[8..11].copy_from_slice(b"abc");
        assert_eq!(decode_ticket(&v).as_deref(), Some("abc"));
        v[4..8].copy_from_slice(&5000u32.to_le_bytes());
        assert_eq!(decode_ticket(&v), None, "length past the view");
        assert_eq!(decode_ticket(&vec![0u8; TICKET_MAP_CAPACITY]), None, "zeroed");
        assert_eq!(decode_ticket(b"MPT1"), None);
    }
}
