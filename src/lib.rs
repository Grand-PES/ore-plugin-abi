//! Versioned, mod-agnostic C ABI contract shared by `ore.dll` and native plugins.
//!
//! Zero dependencies so both Rust `cdylib` plugins and C/C++ plugins (via
//! `include/ore_plugin.h`) share a minimal, stable `#[repr(C)]` table.

use std::ffi::c_void;

/// Current host/plugin ABI version.
pub const ORE_PLUGIN_ABI_VERSION: u32 = 2;

/// Log severity accepted by [`OreHostApi::log`].
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OreLogLevel {
    Info = 0,
    Warn = 1,
    Error = 2,
    Debug = 3,
}

/// Exported by every native plugin: `uint32_t ore_plugin_abi_version(void)`.
pub type OrePluginAbiVersionFn = unsafe extern "C" fn() -> u32;

/// Exported by every native plugin: `uint8_t ore_plugin_init(const OreHostApi*)`.
/// Returns non-zero on success.
pub type OrePluginInitFn = unsafe extern "C" fn(host: *const OreHostApi) -> u8;

/// Optional export on native plugins: `void ore_plugin_shutdown(void)`.
pub type OrePluginShutdownFn = unsafe extern "C" fn();

/// Host API table passed by `ore.dll` into `ore_plugin_init`.
///
/// Expansion contract:
/// - New required fields are appended strictly at the end while checking
///   `struct_size >= size_of::<OreHostApi>()` (minor addition), or bump
///   `ORE_PLUGIN_ABI_VERSION` on breaking layout changes.
/// - Optional/subsystem APIs are discovered cleanly via `query_extension`
///   without altering this core table.
#[repr(C)]
pub struct OreHostApi {
    pub abi_version: u32,
    pub struct_size: u32,
    pub game_image_base: u64,
    pub game_image_size: u64,
    pub debug_flags: i64,
    pub sider_dir_utf8: *const u8,
    pub sider_dir_len: usize,
    pub log: unsafe extern "C" fn(level: u32, msg: *const u8, len: usize),
    pub mem_read: unsafe extern "C" fn(addr: u64, dst: *mut u8, len: usize) -> u8,
    pub mem_write: unsafe extern "C" fn(addr: u64, src: *const u8, len: usize) -> u8,
    pub readable_len: unsafe extern "C" fn(addr: u64, max_len: usize) -> usize,
    /// Masked pattern scan.
    ///
    /// - When `start_addr == 0` and `search_len == 0`, scans all committed
    ///   executable sections of the game image.
    /// - Otherwise scans `[start_addr, start_addr + search_len)`.
    /// - `mask` may be null for an exact byte search; when non-null (`len` bytes),
    ///   `b'?'` is wildcard and any other byte requires an exact match.
    pub pattern_scan: unsafe extern "C" fn(
        pattern: *const u8,
        mask: *const u8,
        len: usize,
        start_addr: u64,
        search_len: usize,
    ) -> u64,
    /// Install a relocated inline detour at `site` transferring control to `detour_fn`.
    ///
    /// When `out_trampoline` is non-null, writes the callable original-prologue
    /// trampoline address BEFORE arming `site` (zero race with live threads).
    /// Returns a non-zero hook handle on success, or `0` on failure.
    pub hook_install:
        unsafe extern "C" fn(site: u64, detour_fn: u64, out_trampoline: *mut u64) -> u64,
    /// Uninstall a hook handle returned by `hook_install`. Returns non-zero on success.
    pub hook_remove: unsafe extern "C" fn(handle: u64) -> u8,
    pub bp_resolve: unsafe extern "C" fn() -> u8,
    pub bp_get_base: unsafe extern "C" fn() -> u64,
    pub bp_get: unsafe extern "C" fn(offset: u32) -> u64,
    /// Query a named optional host extension table (UTF-8 identifier such as
    /// `"ore.events.v1"`). Returns non-zero and fills `out_ptr`/`out_size` if supported.
    pub query_extension: unsafe extern "C" fn(
        name_utf8: *const u8,
        name_len: usize,
        out_ptr: *mut *const c_void,
        out_size: *mut usize,
    ) -> u8,
}

/// Safe Rust wrapper around [`OreHostApi`] for native plugins.
pub mod sdk {
    use super::*;

    /// Borrowed, validated reference to the host API table.
    #[derive(Clone, Copy)]
    pub struct HostRef<'a> {
        api: &'a OreHostApi,
    }

    impl<'a> HostRef<'a> {
        /// Validate a raw pointer supplied to `ore_plugin_init`.
        ///
        /// Checks non-null, ABI version equality, and `struct_size` covering
        /// [`OreHostApi`].
        ///
        /// # Safety
        /// If non-null, `ptr` must point to a readable [`OreHostApi`] struct
        /// valid for `'a`.
        #[must_use]
        pub unsafe fn from_raw(ptr: *const OreHostApi) -> Option<Self> {
            if ptr.is_null() {
                return None;
            }
            // SAFETY: caller guarantees `ptr` points to a readable `OreHostApi`.
            let api = unsafe { &*ptr };
            if api.abi_version != ORE_PLUGIN_ABI_VERSION {
                return None;
            }
            if (api.struct_size as usize) < std::mem::size_of::<OreHostApi>() {
                return None;
            }
            Some(Self { api })
        }

        /// Check if all bits in `mask` are set in `debug_flags`.
        #[must_use]
        pub fn debug_enabled(&self, mask: i64) -> bool {
            self.api.debug_flags & mask != 0
        }

        /// Raw `debug_flags` bitmask from configuration.
        #[must_use]
        pub fn debug_flags(&self) -> i64 {
            self.api.debug_flags
        }

        /// Main game executable image base (`0` if unavailable).
        #[must_use]
        pub fn game_image_base(&self) -> u64 {
            self.api.game_image_base
        }

        /// Main game executable image virtual size in bytes (`0` if unavailable).
        #[must_use]
        pub fn game_image_size(&self) -> u64 {
            self.api.game_image_size
        }

        /// Ore/Sider base directory as UTF-8.
        #[must_use]
        pub fn sider_dir(&self) -> &str {
            if self.api.sider_dir_utf8.is_null() || self.api.sider_dir_len == 0 {
                return "";
            }
            // SAFETY: host guarantees `sider_dir_utf8[..sider_dir_len]` is valid UTF-8
            // for the lifetime of `OreHostApi`.
            let bytes = unsafe {
                std::slice::from_raw_parts(self.api.sider_dir_utf8, self.api.sider_dir_len)
            };
            std::str::from_utf8(bytes).unwrap_or("")
        }

        /// Emit a log line via Ore's logger.
        pub fn log(&self, level: OreLogLevel, msg: &str) {
            // SAFETY: `msg.as_ptr()` and `msg.len()` describe a valid UTF-8 slice for the call.
            unsafe { (self.api.log)(level as u32, msg.as_ptr(), msg.len()) };
        }

        /// Emit an `INFO:` log line.
        pub fn log_info(&self, msg: &str) {
            self.log(OreLogLevel::Info, msg);
        }

        /// Emit a `WARN:` log line.
        pub fn log_warn(&self, msg: &str) {
            self.log(OreLogLevel::Warn, msg);
        }

        /// Emit an `ERROR:` log line.
        pub fn log_error(&self, msg: &str) {
            self.log(OreLogLevel::Error, msg);
        }

        /// Emit a debug log line.
        pub fn log_debug(&self, msg: &str) {
            self.log(OreLogLevel::Debug, msg);
        }

        /// Safely copy bytes from `addr` into `dst`. Returns `false` if unreadable.
        pub fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> bool {
            if dst.is_empty() || addr == 0 {
                return false;
            }
            // SAFETY: `dst` is a valid mutable slice of `dst.len()` bytes.
            unsafe { (self.api.mem_read)(addr, dst.as_mut_ptr(), dst.len()) != 0 }
        }

        /// Read a `u8` at `addr`.
        #[must_use]
        pub fn read_u8(&self, addr: u64) -> Option<u8> {
            let mut buf = [0u8; 1];
            self.read_bytes(addr, &mut buf).then_some(buf[0])
        }

        /// Read a little-endian `u16` at `addr`.
        #[must_use]
        pub fn read_u16(&self, addr: u64) -> Option<u16> {
            let mut buf = [0u8; 2];
            self.read_bytes(addr, &mut buf)
                .then(|| u16::from_le_bytes(buf))
        }

        /// Read a little-endian `u32` at `addr`.
        #[must_use]
        pub fn read_u32(&self, addr: u64) -> Option<u32> {
            let mut buf = [0u8; 4];
            self.read_bytes(addr, &mut buf)
                .then(|| u32::from_le_bytes(buf))
        }

        /// Read a little-endian `i32` at `addr`.
        #[must_use]
        pub fn read_i32(&self, addr: u64) -> Option<i32> {
            let mut buf = [0u8; 4];
            self.read_bytes(addr, &mut buf)
                .then(|| i32::from_le_bytes(buf))
        }

        /// Read a little-endian `u64` at `addr`.
        #[must_use]
        pub fn read_u64(&self, addr: u64) -> Option<u64> {
            let mut buf = [0u8; 8];
            self.read_bytes(addr, &mut buf)
                .then(|| u64::from_le_bytes(buf))
        }

        /// Resolve a 64-bit RIP-relative target encoded as a 4-byte signed displacement at `disp_addr`.
        #[must_use]
        pub fn read_rel32_target(&self, disp_addr: u64) -> Option<u64> {
            let rel = self.read_i32(disp_addr)?;
            disp_addr.checked_add(4)?.checked_add_signed(i64::from(rel))
        }

        /// Safely write `src` bytes to `addr`. Returns `false` on failure.
        pub fn write_bytes(&self, addr: u64, src: &[u8]) -> bool {
            if src.is_empty() || addr == 0 {
                return false;
            }
            // SAFETY: `src` is a valid slice of `src.len()` bytes.
            unsafe { (self.api.mem_write)(addr, src.as_ptr(), src.len()) != 0 }
        }

        /// Query longest contiguous committed readable span at `addr`, capped at `max_len`.
        #[must_use]
        pub fn readable_len(&self, addr: u64, max_len: usize) -> usize {
            // SAFETY: host validates readability via `VirtualQuery` without dereferencing.
            unsafe { (self.api.readable_len)(addr, max_len) }
        }

        /// Scan all committed executable sections of the game image for `pattern`
        /// (with optional `mask` where `b'?'` matches any byte).
        #[must_use]
        pub fn pattern_scan_exec(&self, pattern: &[u8], mask: Option<&[u8]>) -> Option<u64> {
            if pattern.is_empty() {
                return None;
            }
            let mask_ptr = match mask {
                Some(m) if m.len() == pattern.len() => m.as_ptr(),
                Some(_) => return None,
                None => std::ptr::null(),
            };
            // SAFETY: `pattern` (and `mask` if non-null) span `pattern.len()` valid bytes.
            let hit =
                unsafe { (self.api.pattern_scan)(pattern.as_ptr(), mask_ptr, pattern.len(), 0, 0) };
            (hit != 0).then_some(hit)
        }

        /// Scan `[start, start + len)` for `pattern` (with optional `mask`).
        #[must_use]
        pub fn pattern_scan_range(
            &self,
            start: u64,
            len: usize,
            pattern: &[u8],
            mask: Option<&[u8]>,
        ) -> Option<u64> {
            if start == 0 || len == 0 || pattern.is_empty() {
                return None;
            }
            let mask_ptr = match mask {
                Some(m) if m.len() == pattern.len() => m.as_ptr(),
                Some(_) => return None,
                None => std::ptr::null(),
            };
            // SAFETY: `pattern` (and `mask` if non-null) span `pattern.len()` valid bytes.
            let hit = unsafe {
                (self.api.pattern_scan)(pattern.as_ptr(), mask_ptr, pattern.len(), start, len)
            };
            (hit != 0).then_some(hit)
        }

        /// Install an inline detour at `site` -> `detour_fn`, writing the callable
        /// trampoline into `out_trampoline` before patching `site`.
        ///
        /// # Safety
        /// `site` must be hookable executable code matching `detour_fn`'s ABI, and
        /// `out_trampoline` must point to writable `u64` storage live before `detour_fn` runs.
        pub unsafe fn hook_install_into(
            &self,
            site: u64,
            detour_fn: u64,
            out_trampoline: *mut u64,
        ) -> Option<u64> {
            if site == 0 || detour_fn == 0 || out_trampoline.is_null() {
                return None;
            }
            // SAFETY: caller guarantees `site`/`detour_fn` compatibility and valid `out_trampoline`.
            let handle = unsafe { (self.api.hook_install)(site, detour_fn, out_trampoline) };
            (handle != 0).then_some(handle)
        }

        /// Install an inline detour at `site` -> `detour_fn`, returning `(handle, trampoline)`.
        ///
        /// # Safety
        /// `site` must be hookable executable code matching `detour_fn`'s ABI; if `detour_fn`
        /// calls the trampoline, prefer [`Self::hook_install_into`] so the global cell is
        /// populated before `site` is armed.
        pub unsafe fn hook_install(&self, site: u64, detour_fn: u64) -> Option<(u64, u64)> {
            let mut tramp = 0u64;
            // SAFETY: stack `tramp` is valid for the duration of `hook_install_into`.
            let handle = unsafe { self.hook_install_into(site, detour_fn, &mut tramp) }?;
            Some((handle, tramp))
        }

        /// Uninstall a previously installed hook handle.
        pub fn hook_remove(&self, handle: u64) -> bool {
            if handle == 0 {
                return false;
            }
            // SAFETY: host validates `handle` inside its hook registry.
            unsafe { (self.api.hook_remove)(handle) != 0 }
        }

        /// Resolve the base-pointer table (`sider-bp`).
        #[must_use]
        pub fn bp_resolve(&self) -> bool {
            // SAFETY: host-owned `sider-bp` resolver.
            unsafe { (self.api.bp_resolve)() != 0 }
        }

        /// Get the base-pointer table address (`0` if unresolved).
        #[must_use]
        pub fn bp_get_base(&self) -> u64 {
            // SAFETY: host-owned `sider-bp` query.
            unsafe { (self.api.bp_get_base)() }
        }

        /// Dereference `*(bp_base + offset)` (`0` if unresolved or unreadable).
        #[must_use]
        pub fn bp_get(&self, offset: u32) -> u64 {
            // SAFETY: host-owned `sider-bp` query.
            unsafe { (self.api.bp_get)(offset) }
        }

        /// Query a named optional host extension table (`(ptr, size)`).
        ///
        /// # Safety
        /// Callers casting the returned pointer must validate `size` matches the
        /// documented `#[repr(C)]` extension table layout.
        #[must_use]
        pub unsafe fn query_extension(&self, name: &str) -> Option<(*const c_void, usize)> {
            if name.is_empty() {
                return None;
            }
            let mut ptr: *const c_void = std::ptr::null();
            let mut size: usize = 0;
            // SAFETY: `name` is valid UTF-8 and out pointers are stack locals.
            let ok = unsafe {
                (self.api.query_extension)(name.as_ptr(), name.len(), &mut ptr, &mut size)
            };
            (ok != 0 && !ptr.is_null()).then_some((ptr, size))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static LOGS: RefCell<Vec<(u32, String)>> = const { RefCell::new(Vec::new()) };
        static REMOVED_HANDLE: RefCell<Option<u64>> = const { RefCell::new(None) };
    }

    unsafe extern "C" fn stub_log(level: u32, msg: *const u8, len: usize) {
        // SAFETY: test passes valid UTF-8 slice.
        let slice = unsafe { std::slice::from_raw_parts(msg, len) };
        let s = std::str::from_utf8(slice).unwrap_or("").to_string();
        LOGS.with(|l| l.borrow_mut().push((level, s)));
    }

    unsafe extern "C" fn stub_mem_read(addr: u64, dst: *mut u8, len: usize) -> u8 {
        if addr == 0 || dst.is_null() || len == 0 {
            return 0;
        }
        // SAFETY: test passes valid local buffer addresses.
        unsafe { std::ptr::copy_nonoverlapping(addr as *const u8, dst, len) };
        1
    }

    unsafe extern "C" fn stub_mem_write(addr: u64, src: *const u8, len: usize) -> u8 {
        if addr == 0 || src.is_null() || len == 0 {
            return 0;
        }
        // SAFETY: test passes valid local buffer addresses.
        unsafe { std::ptr::copy_nonoverlapping(src, addr as *mut u8, len) };
        1
    }

    unsafe extern "C" fn stub_readable_len(addr: u64, max_len: usize) -> usize {
        if addr == 0 { 0 } else { max_len }
    }

    unsafe extern "C" fn stub_pattern_scan(
        _pattern: *const u8,
        _mask: *const u8,
        len: usize,
        start_addr: u64,
        _search_len: usize,
    ) -> u64 {
        if len == 0 {
            0
        } else if start_addr == 0 {
            0x0001_4151_0000
        } else {
            start_addr + 4
        }
    }

    unsafe extern "C" fn stub_hook_install(
        site: u64,
        detour_fn: u64,
        out_trampoline: *mut u64,
    ) -> u64 {
        if site == 0 || detour_fn == 0 {
            return 0;
        }
        if !out_trampoline.is_null() {
            // SAFETY: caller provides writable `u64`.
            unsafe { *out_trampoline = site + 0x1000 };
        }
        7
    }

    unsafe extern "C" fn stub_hook_remove(handle: u64) -> u8 {
        REMOVED_HANDLE.with(|r| *r.borrow_mut() = Some(handle));
        u8::from(handle == 7)
    }

    unsafe extern "C" fn stub_bp_resolve() -> u8 {
        1
    }

    unsafe extern "C" fn stub_bp_get_base() -> u64 {
        0x0001_4371_4240
    }

    unsafe extern "C" fn stub_bp_get(offset: u32) -> u64 {
        if offset == 0x48 { 0xDEAD_0048 } else { 0 }
    }

    unsafe extern "C" fn stub_query_extension(
        name_utf8: *const u8,
        name_len: usize,
        out_ptr: *mut *const c_void,
        out_size: *mut usize,
    ) -> u8 {
        // SAFETY: caller passes valid UTF-8 slice for `name_utf8[..name_len]`.
        let name = unsafe { std::slice::from_raw_parts(name_utf8, name_len) };
        if name == b"ore.test.v1" && !out_ptr.is_null() && !out_size.is_null() {
            // SAFETY: out pointers verified non-null.
            unsafe {
                *out_ptr = 0x1234usize as *const c_void;
                *out_size = 64;
            }
            1
        } else {
            0
        }
    }

    #[test]
    fn abi_layout_is_stable_64bit() {
        assert_eq!(std::mem::align_of::<OreHostApi>(), 8);
        assert_eq!(std::mem::offset_of!(OreHostApi, abi_version), 0);
        assert_eq!(std::mem::offset_of!(OreHostApi, struct_size), 4);
        assert_eq!(std::mem::offset_of!(OreHostApi, game_image_base), 8);
        assert_eq!(std::mem::offset_of!(OreHostApi, game_image_size), 16);
        assert_eq!(std::mem::offset_of!(OreHostApi, debug_flags), 24);
        assert_eq!(std::mem::offset_of!(OreHostApi, sider_dir_utf8), 32);
        assert_eq!(std::mem::offset_of!(OreHostApi, sider_dir_len), 40);
        assert_eq!(std::mem::offset_of!(OreHostApi, log), 48);
        assert_eq!(std::mem::offset_of!(OreHostApi, mem_read), 56);
        assert_eq!(std::mem::offset_of!(OreHostApi, mem_write), 64);
        assert_eq!(std::mem::offset_of!(OreHostApi, readable_len), 72);
        assert_eq!(std::mem::offset_of!(OreHostApi, pattern_scan), 80);
        assert_eq!(std::mem::offset_of!(OreHostApi, hook_install), 88);
        assert_eq!(std::mem::offset_of!(OreHostApi, hook_remove), 96);
        assert_eq!(std::mem::offset_of!(OreHostApi, bp_resolve), 104);
        assert_eq!(std::mem::offset_of!(OreHostApi, bp_get_base), 112);
        assert_eq!(std::mem::offset_of!(OreHostApi, bp_get), 120);
        assert_eq!(std::mem::offset_of!(OreHostApi, query_extension), 128);
        assert_eq!(std::mem::size_of::<OreHostApi>(), 136);
    }

    #[test]
    fn host_ref_validates_and_dispatches() {
        let dir = b"C:\\PES2021";
        let mut api = OreHostApi {
            abi_version: ORE_PLUGIN_ABI_VERSION,
            struct_size: std::mem::size_of::<OreHostApi>() as u32,
            game_image_base: 0x0001_4000_0000,
            game_image_size: 0x0400_0000,
            debug_flags: 4096,
            sider_dir_utf8: dir.as_ptr(),
            sider_dir_len: dir.len(),
            log: stub_log,
            mem_read: stub_mem_read,
            mem_write: stub_mem_write,
            readable_len: stub_readable_len,
            pattern_scan: stub_pattern_scan,
            hook_install: stub_hook_install,
            hook_remove: stub_hook_remove,
            bp_resolve: stub_bp_resolve,
            bp_get_base: stub_bp_get_base,
            bp_get: stub_bp_get,
            query_extension: stub_query_extension,
        };

        // Bad version or small size is rejected.
        api.abi_version = 99;
        // SAFETY: `api` is a valid stack struct.
        assert!(unsafe { sdk::HostRef::from_raw(&api) }.is_none());
        api.abi_version = ORE_PLUGIN_ABI_VERSION;
        api.struct_size = 16;
        // SAFETY: `api` is a valid stack struct.
        assert!(unsafe { sdk::HostRef::from_raw(&api) }.is_none());
        api.struct_size = std::mem::size_of::<OreHostApi>() as u32;
        // SAFETY: null pointer test.
        assert!(unsafe { sdk::HostRef::from_raw(std::ptr::null()) }.is_none());

        // SAFETY: `api` is a valid stack struct with matching ABI and size.
        let host = unsafe { sdk::HostRef::from_raw(&api) }.expect("valid host");
        assert!(host.debug_enabled(4096));
        assert_eq!(host.debug_flags(), 4096);
        assert_eq!(host.game_image_base(), 0x0001_4000_0000);
        assert_eq!(host.game_image_size(), 0x0400_0000);
        assert_eq!(host.sider_dir(), "C:\\PES2021");

        LOGS.with(|l| l.borrow_mut().clear());
        host.log_info("hello");
        LOGS.with(|l| assert_eq!(&*l.borrow(), &[(0, "hello".to_string())]));

        let mut val: u64 = 0x1122_3344_5566_7788;
        assert_eq!(host.read_u64(&val as *const u64 as u64), Some(val));
        assert!(host.write_bytes(&mut val as *mut u64 as u64, &0xAAu64.to_le_bytes()));
        assert_eq!(val, 0xAA);
        assert_eq!(host.readable_len(&val as *const u64 as u64, 8), 8);

        // rel32 target resolution: base + 4 + (-8) = base - 4
        let rel: i32 = -8;
        let disp_addr = (&rel as *const i32) as u64;
        assert_eq!(host.read_rel32_target(disp_addr), Some(disp_addr - 4));

        assert_eq!(
            host.pattern_scan_exec(b"\x90\x90", None),
            Some(0x0001_4151_0000)
        );
        assert_eq!(
            host.pattern_scan_range(0x1000, 64, b"\x90", None),
            Some(0x1004)
        );

        let mut tramp = 0u64;
        // SAFETY: test stub only stores `tramp` and returns handle `7`.
        let h = unsafe { host.hook_install_into(0x2000, 0x3000, &mut tramp) }.expect("hook");
        assert_eq!(h, 7);
        assert_eq!(tramp, 0x3000);
        assert!(host.hook_remove(7));
        REMOVED_HANDLE.with(|r| assert_eq!(*r.borrow(), Some(7)));

        assert!(host.bp_resolve());
        assert_eq!(host.bp_get_base(), 0x0001_4371_4240);
        assert_eq!(host.bp_get(0x48), 0xDEAD_0048);

        // SAFETY: test stub returns dummy pointer/size for `"ore.test.v1"`.
        assert_eq!(
            unsafe { host.query_extension("ore.test.v1") },
            Some((0x1234usize as *const c_void, 64))
        );
        // SAFETY: unknown extension yields `None`.
        assert_eq!(unsafe { host.query_extension("unknown") }, None);
    }
}
