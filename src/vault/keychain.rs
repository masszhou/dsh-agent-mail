//! Use the same Keychain service and opaque account IDs as 0.15. Stdin is
//! private IPC. Never put credentials in the argument vector or diagnostics.
use super::*;

pub fn save(token: &str) -> Result<String> {
    ensure!(valid_token(token), "KEYCHAIN");
    let id = random(16);
    request("save", &id, token)?;
    Ok(id)
}
pub fn forget(entry: &str) -> Result<()> {
    request("forget", entry, "").map(drop)
}
#[cfg(test)]
pub(super) fn read(entry: &str) -> Result<Secret> {
    request("read", entry, "")
}
pub(super) fn read_checked(entry: &str, before: &mut BeforeSpawn<'_>) -> Result<Secret> {
    request_checked("read", entry, "", before)
}

fn request(action: &str, entry: &str, token: &str) -> Result<Secret> {
    request_checked(action, entry, token, &mut || Ok(None))
}
fn request_checked(
    action: &str,
    entry: &str,
    token: &str,
    before: &mut BeforeSpawn<'_>,
) -> Result<Secret> {
    ensure!(
        crate::hex_id(entry, 32) && matches!(action, "read" | "save" | "forget"),
        "INVALID_ENTRY"
    );
    ensure!(
        cfg!(target_os = "macos") && !cfg!(test),
        "KEYCHAIN_UNAVAILABLE"
    );
    let data = Zeroizing::new(serde_json::to_vec(&(action, entry, token))?);
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.current_dir("/")
        .env_clear()
        .env("PATH", PATH)
        .env("HOME", home()?)
        .arg("__host-keychain");
    let bytes = run_checked(cmd, MAX_TOKEN, 60, Some(&data), &mut |_| Ok(()), before).map_err(
        |e| match e.to_string().as_str() {
            "DENIED" | "WINDOW_EXPIRED" => e,
            _ => anyhow!("KEYCHAIN_UNAVAILABLE"),
        },
    )?;
    ensure!(bytes.code == 0, "KEYCHAIN_UNAVAILABLE");
    let value = std::str::from_utf8(&bytes.out).map_err(|_| anyhow!("KEYCHAIN_UNAVAILABLE"))?;
    ensure!(
        if action == "read" {
            valid_token(value)
        } else {
            value.is_empty()
        },
        "KEYCHAIN_UNAVAILABLE"
    );
    Ok(Zeroizing::new(value.to_owned()))
}
pub fn keychain_cli() -> i32 {
    if cfg!(test) || std::env::args_os().len() != 2 {
        return 1;
    }
    #[cfg(target_os = "macos")]
    if darwin::invoke().is_ok() {
        return 0;
    }
    1
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::*;
    use std::{
        ffi::{c_char, c_void, CString},
        ptr::{null, null_mut},
    };
    type Ptr = *const c_void;
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: Ptr;
        static kSecClassGenericPassword: Ptr;
        static kSecAttrService: Ptr;
        static kSecAttrAccount: Ptr;
        static kSecValueData: Ptr;
        static kSecReturnData: Ptr;
        fn SecItemAdd(q: Ptr, result: *mut Ptr) -> i32;
        fn SecItemCopyMatching(q: Ptr, result: *mut Ptr) -> i32;
        fn SecItemDelete(q: Ptr) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFBooleanTrue: Ptr;
        fn CFDictionaryCreateMutable(a: Ptr, n: isize, keys: Ptr, vals: Ptr) -> Ptr;
        fn CFDictionarySetValue(d: Ptr, key: Ptr, value: Ptr);
        fn CFStringCreateWithCString(alloc: Ptr, s: *const c_char, encoding: u32) -> Ptr;
        fn CFDataCreate(alloc: Ptr, bytes: *const u8, n: isize) -> Ptr;
        fn CFDataGetLength(d: Ptr) -> isize;
        fn CFDataGetBytePtr(d: Ptr) -> *const u8;
    }
    pub(super) fn invoke() -> Result<()> {
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::stdin().take(65537).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 65536, "INVALID");
        let (action, entry, token): (String, String, String) = serde_json::from_slice(&bytes)?;
        let token = Zeroizing::new(token);
        ensure!(
            crate::hex_id(&entry, 32)
                && match action.as_str() {
                    "save" => valid_token(&token),
                    "forget" | "read" => token.is_empty(),
                    _ => false,
                },
            "INVALID"
        );
        let account = CString::new(entry)?;
        // SAFETY: this is a single-operation helper. The CF objects passed to
        // the non-retaining dictionary stay alive through the synchronous
        // Security.framework operation, then this process exits immediately.
        unsafe {
            let q = CFDictionaryCreateMutable(null(), 0, null(), null());
            let service =
                CFStringCreateWithCString(null(), c"local.dsh.agent-mail.cli".as_ptr(), 0x08000100);
            let account = CFStringCreateWithCString(null(), account.as_ptr(), 0x08000100);
            ensure!(
                !q.is_null() && !service.is_null() && !account.is_null(),
                "KEYCHAIN_UNAVAILABLE"
            );
            CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
            CFDictionarySetValue(q, kSecAttrService, service);
            CFDictionarySetValue(q, kSecAttrAccount, account);
            match action.as_str() {
                "save" => {
                    let data = CFDataCreate(null(), token.as_ptr(), token.len() as isize);
                    ensure!(!data.is_null(), "KEYCHAIN_UNAVAILABLE");
                    CFDictionarySetValue(q, kSecValueData, data);
                    ensure!(SecItemAdd(q, null_mut()) == 0, "KEYCHAIN_UNAVAILABLE");
                }
                "forget" => {
                    ensure!(
                        matches!(SecItemDelete(q), 0 | -25300),
                        "KEYCHAIN_UNAVAILABLE"
                    );
                }
                "read" => {
                    let mut data = null();
                    CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
                    ensure!(
                        SecItemCopyMatching(q, &mut data) == 0 && !data.is_null(),
                        "KEYCHAIN_UNAVAILABLE"
                    );
                    let size = CFDataGetLength(data);
                    ensure!(
                        (1..=MAX_TOKEN as isize).contains(&size),
                        "KEYCHAIN_UNAVAILABLE"
                    );
                    let ptr = CFDataGetBytePtr(data);
                    ensure!(!ptr.is_null(), "KEYCHAIN_UNAVAILABLE");
                    std::io::stdout().write_all(std::slice::from_raw_parts(ptr, size as usize))?;
                }
                _ => bail!("INVALID"),
            }
        }
        Ok(())
    }
}
