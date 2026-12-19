//! DragonFly's public tcplay_api.h. Never read private libtcplay structures
//! or expose a mapper key to Lurker.
use super::{AppError, AppResult, Credential, Registry, RESERVED};
use libloading::os::unix::{Library, RTLD_GLOBAL, RTLD_NOW};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

pub(super) const LIBRARY: &str = "/usr/lib/libtcplay.so";
const PROFILE: &CStr = c"SHA512-VC";
const MAX_PASSWORD: usize = 64;

type Handle = *mut c_void;
type OptionFn = unsafe extern "C" fn(Handle, *const c_char, ...) -> c_int;

struct Api {
    init: unsafe extern "C" fn(c_int) -> c_int,
    uninit: unsafe extern "C" fn() -> c_int,
    task_init: unsafe extern "C" fn(*const c_char) -> Handle,
    task_uninit: unsafe extern "C" fn(Handle) -> c_int,
    set: OptionFn,
    get: OptionFn,
    run: unsafe extern "C" fn(Handle) -> c_int,
    _libraries: [Library; 5],
}

impl Api {
    fn load() -> Result<Self, libloading::Error> {
        // As with /sbin/tcplay, the caller supplies these base libraries.
        // Load only for VeraCrypt and release libtcplay before its providers.
        unsafe {
            let base = |path: &str| Library::open(Some(path), RTLD_NOW | RTLD_GLOBAL);
            let prop = base("/usr/lib/libprop.so")?;
            let util = base("/usr/lib/libutil.so")?;
            let dm = base("/usr/lib/libdm.so")?;
            let crypto = base("/usr/lib/priv/libprivate_crypto.so")?;
            let tc = Library::open(Some(LIBRARY), RTLD_NOW)?;
            Ok(Self {
                init: *tc.get(b"tc_api_init\0")?,
                uninit: *tc.get(b"tc_api_uninit\0")?,
                task_init: *tc.get(b"tc_api_task_init\0")?,
                task_uninit: *tc.get(b"tc_api_task_uninit\0")?,
                set: *tc.get(b"tc_api_task_set\0")?,
                get: *tc.get(b"tc_api_task_info_get\0")?,
                run: *tc.get(b"tc_api_task_do\0")?,
                _libraries: [tc, crypto, dm, util, prop],
            })
        }
    }
}

enum Input<'a> {
    Password(&'a [u8]),
    Keyfile(File),
}

impl<'a> Input<'a> {
    fn new(credential: &'a Credential) -> AppResult<Self> {
        match credential {
            Credential::Password(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_PASSWORD || bytes.contains(&0) {
                    return Err(AppError::new(
                        "DragonFly VeraCrypt requires 1–64 UTF-8 password bytes without NUL.",
                    ));
                }
                Ok(Self::Password(bytes))
            }
            Credential::Keyfile(path) => {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)
                    .map_err(|e| AppError::io("Open VeraCrypt keyfile", e))?;
                let meta = file
                    .metadata()
                    .map_err(|e| AppError::io("Inspect keyfile", e))?;
                if !meta.is_file() || meta.len() == 0 {
                    return Err(AppError::new(
                        "VeraCrypt requires a nonempty regular keyfile.",
                    ));
                }
                Ok(Self::Keyfile(file))
            }
        }
    }
}

// The BSD registry lock serializes libtcplay's process-global state.
pub(in crate::bsd) struct Tcplay<'a> {
    api: Api,
    credential: Input<'a>,
    _registry: &'a Registry,
}

impl Drop for Tcplay<'_> {
    fn drop(&mut self) {
        unsafe { (self.api.uninit)() };
    }
}

fn check(result: c_int) -> AppResult<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(AppError::new("DragonFly libtcplay rejected the operation."))
    }
}

impl<'a> Tcplay<'a> {
    pub(super) fn new(registry: &'a Registry, credential: &'a Credential) -> AppResult<Self> {
        let credential = Input::new(credential)?;
        let api = Api::load().map_err(|e| AppError::new(format!("Load system libtcplay: {e}")))?;
        // The native library handles credentials and mapper keys in this process.
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
            return Err(AppError::io(
                "Disable VeraCrypt core dumps",
                std::io::Error::last_os_error(),
            ));
        }
        check(unsafe { (api.init)(0) })?;
        Ok(Self {
            api,
            credential,
            _registry: registry,
        })
    }

    fn task(&self, operation: &CStr, device: &str) -> AppResult<Task<'_>> {
        let handle = unsafe { (self.api.task_init)(operation.as_ptr()) };
        if handle.is_null() {
            return Err(AppError::new("Cannot initialize DragonFly libtcplay task."));
        }
        let task = Task {
            api: &self.api,
            handle,
        };
        task.string(c"dev", &cstring(device)?)?;
        task.integer(c"interactive", 0)?;
        task.integer(c"retries", 1)?;
        match &self.credential {
            Input::Password(bytes) => {
                // task_set copies the string into the library's protected memory.
                let mut pass = [0u8; MAX_PASSWORD + 1];
                pass[..bytes.len()].copy_from_slice(bytes);
                let result = task.string(c"passphrase", CStr::from_bytes_until_nul(&pass).unwrap());
                for byte in &mut pass {
                    unsafe { std::ptr::write_volatile(byte, 0) };
                }
                result?;
            }
            Input::Keyfile(file) => {
                // libtcplay seeks and reads the first MiB. Hold the checked file
                // open so no task can reopen a replaced user-controlled path.
                task.string(c"passphrase", c"")?;
                task.string(
                    c"keyfiles",
                    &cstring(&format!("/dev/fd/{}", file.as_raw_fd()))?,
                )?;
            }
        }
        Ok(task)
    }

    pub(super) fn create(&self, device: &str, cipher: &str) -> AppResult<()> {
        let task = self.task(c"create", device)?;
        task.string(c"cipher_chain", &cstring(cipher)?)?;
        task.string(c"prf_algo", PROFILE)?;
        task.integer(c"secure_erase", 0)?; // Lurker already filled and synced the image.
        task.run()
    }

    pub(super) fn authenticate(&self, device: &str, bytes: u64) -> AppResult<()> {
        let task = self.task(c"info", device)?;
        if task.run().is_err() || !task.matches_profile(bytes)? {
            return Err(AppError::new(
                "VeraCrypt authentication failed. Check the credential and use a normal SHA-512, PIM 0 volume with AES, Serpent, or Twofish.",
            ));
        }
        Ok(())
    }

    pub(super) fn map(&self, device: &str, name: &str) -> AppResult<()> {
        let task = self.task(c"map", device)?;
        task.string(c"map_name", &cstring(name)?)?;
        task.run()
    }
}

fn cstring(value: &str) -> AppResult<CString> {
    CString::new(value).map_err(|_| AppError::new("Invalid DragonFly libtcplay argument."))
}

struct Task<'a> {
    api: &'a Api,
    handle: Handle,
}

impl Drop for Task<'_> {
    fn drop(&mut self) {
        unsafe { (self.api.task_uninit)(self.handle) };
    }
}

impl Task<'_> {
    fn run(&self) -> AppResult<()> {
        check(unsafe { (self.api.run)(self.handle) })
    }

    fn string(&self, key: &CStr, value: &CStr) -> AppResult<()> {
        check(unsafe { (self.api.set)(self.handle, key.as_ptr(), value.as_ptr()) })
    }

    fn integer(&self, key: &CStr, value: c_int) -> AppResult<()> {
        check(unsafe { (self.api.set)(self.handle, key.as_ptr(), value) })
    }

    // tcplay(3) takes the buffer size followed by a field-specific pointer.
    fn text(&self, field: &CStr) -> AppResult<[u8; 64]> {
        let mut value = [0u8; 64];
        let output = value.as_mut_ptr().cast::<c_char>();
        check(unsafe { (self.api.get)(self.handle, field.as_ptr(), value.len(), output) })?;
        Ok(value)
    }

    fn bytes(&self, field: &CStr) -> AppResult<i64> {
        let mut value = 0i64;
        let output = &raw mut value;
        check(unsafe { (self.api.get)(self.handle, field.as_ptr(), size_of::<i64>(), output) })?;
        Ok(value)
    }

    fn matches_profile(&self, payload: u64) -> AppResult<bool> {
        let mut bits: c_int = 0;
        let output = &raw mut bits;
        check(unsafe {
            (self.api.get)(
                self.handle,
                c"key_bits".as_ptr(),
                size_of::<c_int>(),
                output,
            )
        })?;
        let cipher = self.text(c"cipher")?;
        Ok(
            CStr::from_bytes_until_nul(&self.text(c"prf")?) == Ok(PROFILE)
                && matches!(
                    cipher.split(|b| *b == 0).next(),
                    Some(b"AES-256-XTS" | b"SERPENT-256-XTS" | b"TWOFISH-256-XTS")
                )
                && bits == 512
                && self.bytes(c"size")? == payload as i64
                && self.bytes(c"iv_offset")? == RESERVED as i64
                && self.bytes(c"block_offset")? == RESERVED as i64,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_password_is_never_truncated() {
        for bytes in [vec![], vec![b'p'; 65], b"left\0right".to_vec()] {
            assert!(Input::new(&Credential::Password(bytes)).is_err());
        }
        assert!(Input::new(&Credential::Password(vec![b'p'; 64])).is_ok());
    }
}
