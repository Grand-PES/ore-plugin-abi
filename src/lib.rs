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

// ---------------------------------------------------------------------------
// Versioned `query_extension` identifiers & tables (`ore.<name>.v1`)
// ---------------------------------------------------------------------------

/// Extension name for mid-function hooks, call-site hooks, tracked patches, and near allocation.
pub const ORE_EXT_HOOKS_V1: &str = "ore.hooks.v1";

/// Extension name for cursor/uniqueness pattern scanning.
pub const ORE_EXT_SCAN_V1: &str = "ore.scan.v1";

/// Extension name for LiveCPK virtual path resolution.
pub const ORE_EXT_LIVECPK_V1: &str = "ore.livecpk.v1";

/// Extension name for runtime game addresses snapshot.
pub const ORE_EXT_GAME_V1: &str = "ore.game.v1";

/// Extension name for Ore INI configuration queries.
pub const ORE_EXT_CONFIG_V1: &str = "ore.config.v1";

/// Default mid-function hook mode: invoke callback, then execute relocated stolen instructions.
pub const ORE_MIDHOOK_NONE: u32 = 0;

/// Initialize [`OreMidContext::flags`] with [`ORE_MIDCTX_SKIP_STOLEN`] so stolen bytes never run.
pub const ORE_MIDHOOK_SKIP_STOLEN: u32 = 1 << 0;

/// When set on [`OreMidContext::flags`], the gateway skips stolen instructions and jumps to
/// [`OreMidContext::rip`].
pub const ORE_MIDCTX_SKIP_STOLEN: u32 = 1 << 0;

/// [`OreScanExtV1::pattern_scan_unique`] result: no match found.
pub const ORE_SCAN_NOT_FOUND: u32 = 0;

/// [`OreScanExtV1::pattern_scan_unique`] result: exactly one match found.
pub const ORE_SCAN_UNIQUE: u32 = 1;

/// [`OreScanExtV1::pattern_scan_unique`] result: two or more matches found.
pub const ORE_SCAN_AMBIGUOUS: u32 = 2;

/// Full x86-64 register/control snapshot passed to [`OreMidHookCallback`].
///
/// Mutations to `xmm`, general-purpose registers, `rflags`, `rsp`, `rip`, or `flags` take
/// effect when execution resumes after the callback returns.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy)]
pub struct OreMidContext {
    pub xmm: [u128; 16],
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rflags: u64,
    pub rip: u64,
    pub flags: u32,
    pub _pad: u32,
    pub _reserved: u64,
}

/// Mid-function hook callback executed synchronously on the hooked thread.
pub type OreMidHookCallback = unsafe extern "C" fn(ctx: *mut OreMidContext, user_data: *mut c_void);

/// `"ore.hooks.v1"` extension table.
#[repr(C)]
pub struct OreHooksExtV1 {
    pub struct_size: u32,
    pub _pad: u32,
    /// Install a 5-byte-minimum mid-function hook at `site_addr`.
    pub midhook_install: unsafe extern "C" fn(
        site_addr: u64,
        cb: OreMidHookCallback,
        user_data: *mut c_void,
        flags: u32,
    ) -> u64,
    /// Redirect a 5-byte `E8 rel32` call instruction at `call_insn_addr` to `detour_fn`.
    pub callsite_hook_install:
        unsafe extern "C" fn(call_insn_addr: u64, detour_fn: u64, out_orig_target: *mut u64) -> u64,
    /// Apply a reversible, overlap-checked raw byte patch at `addr`.
    pub patch_install: unsafe extern "C" fn(addr: u64, bytes: *const u8, len: usize) -> u64,
    /// Allocate near `anchor` (`±2 GiB`) for relay/scratch usage (`executable != 0` => RWX).
    pub alloc_near: unsafe extern "C" fn(anchor: u64, size: usize, executable: u8) -> u64,
    /// Release tracking for an address returned by `alloc_near`.
    pub free_near: unsafe extern "C" fn(addr: u64) -> u8,
    /// Uninstall any hook, mid-hook, call-site hook, or byte patch handle.
    pub remove: unsafe extern "C" fn(handle: u64) -> u8,
}

/// `"ore.scan.v1"` extension table.
#[repr(C)]
pub struct OreScanExtV1 {
    pub struct_size: u32,
    pub _pad: u32,
    /// Scan executable image sections strictly after `after_addr` (`0` = from start).
    pub pattern_scan_next: unsafe extern "C" fn(
        pattern: *const u8,
        mask: *const u8,
        len: usize,
        after_addr: u64,
    ) -> u64,
    /// Scan executable image sections and report `ORE_SCAN_{NOT_FOUND,UNIQUE,AMBIGUOUS}`.
    /// When at least one match exists and `out_addr` is non-null, writes the first match address.
    pub pattern_scan_unique: unsafe extern "C" fn(
        pattern: *const u8,
        mask: *const u8,
        len: usize,
        out_addr: *mut u64,
    ) -> u32,
}

/// `"ore.livecpk.v1"` extension table.
#[repr(C)]
pub struct OreLivecpkExtV1 {
    pub struct_size: u32,
    pub _pad: u32,
    /// Resolve a CPK-relative UTF-8 path (without Lua lock) into `out_buf`.
    pub resolve_override: unsafe extern "C" fn(
        rel_path: *const u8,
        rel_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_written: *mut usize,
    ) -> u8,
    /// Return `1` if a LiveCPK override currently resolves for `rel_path`, else `0`.
    pub file_exists: unsafe extern "C" fn(rel_path: *const u8, rel_len: usize) -> u8,
}

/// Snapshot of runtime game pointers managed by `sider-core`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OreGameAddrs {
    pub struct_size: u32,
    pub _pad: u32,
    pub mi: u64,
    pub home_team_info: u64,
    pub away_team_info: u64,
    pub ksi: u64,
    pub uniparam_base: u64,
    pub uniparam_len: u64,
    pub epoch: u64,
}

/// `"ore.game.v1"` extension table.
#[repr(C)]
pub struct OreGameExtV1 {
    pub struct_size: u32,
    pub _pad: u32,
    /// Populate `out` with the current game pointer snapshot. Returns `1` on success.
    pub get_addrs: unsafe extern "C" fn(out: *mut OreGameAddrs) -> u8,
}

/// `"ore.config.v1"` extension table.
#[repr(C)]
pub struct OreConfigExtV1 {
    pub struct_size: u32,
    pub _pad: u32,
    /// Read a string key from an INI file using Ore's INI parser. Relative paths resolve strictly
    /// relative to the plugin DLL's own directory; absolute paths are read directly.
    pub read_ini_str: unsafe extern "C" fn(
        ini_path: *const u8,
        ini_path_len: usize,
        section: *const u8,
        section_len: usize,
        key: *const u8,
        key_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_written: *mut usize,
    ) -> u8,
    /// Read a boolean INI key (`1`/`true`/`yes`/`on` vs `0`/`false`/`no`/`off`), returning `0` or `1`.
    pub read_ini_bool: unsafe extern "C" fn(
        ini_path: *const u8,
        ini_path_len: usize,
        section: *const u8,
        section_len: usize,
        key: *const u8,
        key_len: usize,
        default_val: u8,
    ) -> u8,
    /// Read an integer INI key (`i64`), returning `default_val` when absent or invalid.
    pub read_ini_i64: unsafe extern "C" fn(
        ini_path: *const u8,
        ini_path_len: usize,
        section: *const u8,
        section_len: usize,
        key: *const u8,
        key_len: usize,
        default_val: i64,
    ) -> i64,
    /// Resolve the UTF-8 directory containing a plugin DLL. Pass `addr_in_module = NULL` inside
    /// `ore_plugin_init` to get the currently initializing plugin's directory, or pass any address
    /// inside a DLL (`ore_plugin_abi_version as *const c_void`) at any point in its lifetime.
    pub get_plugin_dir: unsafe extern "C" fn(
        addr_in_module: *const c_void,
        out_buf: *mut u8,
        out_cap: usize,
        out_written: *mut usize,
    ) -> u8,
}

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

        /// Return the underlying raw [`OreHostApi`] pointer.
        #[must_use]
        pub fn as_raw(&self) -> *const OreHostApi {
            self.api as *const OreHostApi
        }

        /// Follow a chain of 64-bit pointer dereferences starting at `base`:
        /// `*(base + offsets[0]) -> *(... + offsets[1]) -> ...`.
        ///
        /// Returns `None` if `base == 0`, any intermediate or final pointer is `0`,
        /// address arithmetic overflows, or any read fails. When `offsets` is empty,
        /// returns `Some(base)` if `base != 0`.
        #[must_use]
        pub fn read_ptr_chain(&self, base: u64, offsets: &[u64]) -> Option<u64> {
            let mut cur = base;
            if cur == 0 {
                return None;
            }
            for &off in offsets {
                let target = cur.checked_add(off)?;
                cur = self.read_u64(target)?;
                if cur == 0 {
                    return None;
                }
            }
            Some(cur)
        }

        /// Safely read a NUL-terminated string from `addr`, bounding the read by
        /// `readable_len(addr, max_len)`.
        #[must_use]
        pub fn read_cstr(&self, addr: u64, max_len: usize) -> Option<String> {
            if addr == 0 || max_len == 0 {
                return None;
            }
            let readable = self.readable_len(addr, max_len).min(max_len);
            if readable == 0 {
                return None;
            }
            let mut buf = vec![0u8; readable];
            if !self.read_bytes(addr, &mut buf) {
                return None;
            }
            let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            Some(String::from_utf8_lossy(&buf[..nul_pos]).into_owned())
        }

        /// Resolve a RIP-relative `rel32` branch/reference inside an instruction at `insn_addr`,
        /// where the 4-byte displacement sits at `insn_addr + disp_offset` and the instruction ends
        /// at `insn_addr + insn_len`.
        #[must_use]
        pub fn resolve_rel32_target(
            &self,
            insn_addr: u64,
            disp_offset: u64,
            insn_len: u64,
        ) -> Option<u64> {
            let disp_addr = insn_addr.checked_add(disp_offset)?;
            let next_ip = insn_addr.checked_add(insn_len)?;
            let rel = self.read_i32(disp_addr)?;
            next_ip.checked_add_signed(i64::from(rel))
        }

        /// Verify that `call_insn_addr` begins with a 5-byte near `call rel32` (`0xE8`) and
        /// return its resolved target address.
        #[must_use]
        pub fn resolve_call_target(&self, call_insn_addr: u64) -> Option<u64> {
            if self.read_u8(call_insn_addr)? != 0xE8 {
                return None;
            }
            self.resolve_rel32_target(call_insn_addr, 1, 5)
        }

        /// Query the `"ore.hooks.v1"` extension table if supported by the host.
        #[must_use]
        pub fn hooks_v1(&self) -> Option<HooksExtRef<'a>> {
            // SAFETY: validates non-null pointer and `struct_size >= size_of::<OreHooksExtV1>()`.
            unsafe { self.query_typed_ext::<OreHooksExtV1>(ORE_EXT_HOOKS_V1) }
                .map(|table| HooksExtRef { table })
        }

        /// Query the `"ore.scan.v1"` extension table if supported by the host.
        #[must_use]
        pub fn scan_v1(&self) -> Option<ScanExtRef<'a>> {
            // SAFETY: validates non-null pointer and `struct_size >= size_of::<OreScanExtV1>()`.
            unsafe { self.query_typed_ext::<OreScanExtV1>(ORE_EXT_SCAN_V1) }
                .map(|table| ScanExtRef { table })
        }

        /// Query the `"ore.livecpk.v1"` extension table if supported by the host.
        #[must_use]
        pub fn livecpk_v1(&self) -> Option<LivecpkExtRef<'a>> {
            // SAFETY: validates non-null pointer and `struct_size >= size_of::<OreLivecpkExtV1>()`.
            unsafe { self.query_typed_ext::<OreLivecpkExtV1>(ORE_EXT_LIVECPK_V1) }
                .map(|table| LivecpkExtRef { table })
        }

        /// Query the `"ore.game.v1"` extension table if supported by the host.
        #[must_use]
        pub fn game_v1(&self) -> Option<GameExtRef<'a>> {
            // SAFETY: validates non-null pointer and `struct_size >= size_of::<OreGameExtV1>()`.
            unsafe { self.query_typed_ext::<OreGameExtV1>(ORE_EXT_GAME_V1) }
                .map(|table| GameExtRef { table })
        }

        /// Query the `"ore.config.v1"` extension table if supported by the host.
        #[must_use]
        pub fn config_v1(&self) -> Option<ConfigExtRef<'a>> {
            // SAFETY: validates non-null pointer and `struct_size >= size_of::<OreConfigExtV1>()`.
            unsafe { self.query_typed_ext::<OreConfigExtV1>(ORE_EXT_CONFIG_V1) }
                .map(|table| ConfigExtRef { table })
        }

        unsafe fn query_typed_ext<T>(&self, name: &str) -> Option<&'a T> {
            // SAFETY: caller ensures `T` starts with `struct_size: u32` matching `name`.
            let (ptr, size) = unsafe { self.query_extension(name) }?;
            if size < std::mem::size_of::<u32>() || size < std::mem::size_of::<T>() {
                return None;
            }
            // SAFETY: `size >= size_of::<u32>()`, so reading the leading `struct_size` is valid.
            let reported = unsafe { *(ptr as *const u32) } as usize;
            if reported < std::mem::size_of::<T>() {
                return None;
            }
            // SAFETY: host guarantees static/session lifetime for extension tables and verified size.
            Some(unsafe { &*(ptr as *const T) })
        }
    }

    /// Thread-safe static storage for the process-lifetime [`OreHostApi`] pointer supplied by
    /// `ore_plugin_init`.
    pub struct GlobalHost {
        ptr: std::sync::atomic::AtomicPtr<OreHostApi>,
    }

    impl GlobalHost {
        /// Create an empty host handle suitable for `static HOST: GlobalHost = GlobalHost::new();`.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                ptr: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
            }
        }

        /// Validate `raw` and store it if valid.
        ///
        /// # Safety
        /// `raw` must be null or point to a valid [`OreHostApi`] table that outlives all
        /// subsequent [`Self::get`] calls until [`Self::clear`].
        pub unsafe fn store(&self, raw: *const OreHostApi) -> Option<HostRef<'static>> {
            // SAFETY: caller guarantees `raw` lifetime until `clear`.
            let host = unsafe { HostRef::from_raw(raw) }?;
            self.ptr
                .store(raw.cast_mut(), std::sync::atomic::Ordering::Release);
            Some(host)
        }

        /// Borrow the currently stored host API table, if initialized.
        #[must_use]
        pub fn get(&self) -> Option<HostRef<'static>> {
            let raw = self.ptr.load(std::sync::atomic::Ordering::Acquire) as *const OreHostApi;
            // SAFETY: `store` validated `raw` and caller keeps it live until `clear`.
            unsafe { HostRef::from_raw(raw) }
        }

        /// Clear the stored host pointer and return its previous value (if valid).
        pub fn clear(&self) -> Option<HostRef<'static>> {
            let prev = self
                .ptr
                .swap(std::ptr::null_mut(), std::sync::atomic::Ordering::AcqRel)
                as *const OreHostApi;
            // SAFETY: `prev` was validated by `store` (or null).
            unsafe { HostRef::from_raw(prev) }
        }
    }

    impl Default for GlobalHost {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Parse a whitespace-separated IDA-style byte signature (e.g. `"48 89 ? 24 ?? 0F"`) into
    /// `(pattern, mask)` where `mask` uses `b'?'` for wildcards and `b'x'` for exact bytes.
    #[must_use]
    pub fn parse_ida_pattern(sig: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut pat = Vec::new();
        let mut mask = Vec::new();
        for tok in sig.split_whitespace() {
            if tok == "?" || tok == "??" {
                pat.push(0);
                mask.push(b'?');
            } else if tok.len() == 2 {
                let byte = u8::from_str_radix(tok, 16).ok()?;
                pat.push(byte);
                mask.push(b'x');
            } else {
                return None;
            }
        }
        (!pat.is_empty()).then_some((pat, mask))
    }

    /// Safe wrapper around `"ore.hooks.v1"` ([`OreHooksExtV1`]).
    #[derive(Clone, Copy)]
    pub struct HooksExtRef<'a> {
        table: &'a OreHooksExtV1,
    }

    impl<'a> HooksExtRef<'a> {
        /// Install a 5-byte-minimum mid-function hook at `site_addr`.
        ///
        /// # Safety
        /// `site_addr` must point to valid executable machine code compatible with `cb`'s context
        /// inspection/mutation, and `user_data` must remain valid while the hook is live.
        pub unsafe fn midhook_install(
            &self,
            site_addr: u64,
            cb: OreMidHookCallback,
            user_data: *mut c_void,
            flags: u32,
        ) -> Option<u64> {
            if site_addr == 0 {
                return None;
            }
            // SAFETY: caller upholds executable site and `user_data` lifetime.
            let h = unsafe { (self.table.midhook_install)(site_addr, cb, user_data, flags) };
            (h != 0).then_some(h)
        }

        /// Redirect a 5-byte `E8 rel32` call instruction at `call_insn_addr` to `detour_fn`.
        /// Writes the original call target into `out_orig_target` before arming and returns a handle.
        ///
        /// # Safety
        /// `call_insn_addr` must be a valid `E8 rel32` instruction, `detour_fn` must match the
        /// callee ABI, and `out_orig_target` must be null or writable storage.
        pub unsafe fn callsite_hook_install_into(
            &self,
            call_insn_addr: u64,
            detour_fn: u64,
            out_orig_target: *mut u64,
        ) -> Option<u64> {
            if call_insn_addr == 0 || detour_fn == 0 {
                return None;
            }
            // SAFETY: caller upholds site ABI and `out_orig_target` writability.
            let h = unsafe {
                (self.table.callsite_hook_install)(call_insn_addr, detour_fn, out_orig_target)
            };
            (h != 0).then_some(h)
        }

        /// Apply a tracked, reversible byte patch at `addr`.
        ///
        /// # Safety
        /// `addr` must point to code/data where overwriting `bytes.len()` bytes preserves invariants.
        pub unsafe fn patch_install(&self, addr: u64, bytes: &[u8]) -> Option<u64> {
            if addr == 0 || bytes.is_empty() {
                return None;
            }
            // SAFETY: `bytes` is a valid slice and caller approves the code/data mutation.
            let h = unsafe { (self.table.patch_install)(addr, bytes.as_ptr(), bytes.len()) };
            (h != 0).then_some(h)
        }

        /// Allocate near `anchor` (`±2 GiB`). Returns `None` if unavailable.
        #[must_use]
        pub fn alloc_near(&self, anchor: u64, size: usize, executable: bool) -> Option<u64> {
            if size == 0 {
                return None;
            }
            // SAFETY: host owns the shared near slab pool.
            let addr = unsafe { (self.table.alloc_near)(anchor, size, u8::from(executable)) };
            (addr != 0).then_some(addr)
        }

        /// Release near allocation tracking for `addr`.
        pub fn free_near(&self, addr: u64) -> bool {
            if addr == 0 {
                return false;
            }
            // SAFETY: host validates `addr` in its near pool registry.
            unsafe { (self.table.free_near)(addr) != 0 }
        }

        /// Remove any detour, mid-hook, call-site hook, or tracked patch handle.
        pub fn remove(&self, handle: u64) -> bool {
            if handle == 0 {
                return false;
            }
            // SAFETY: host validates `handle` inside its hook/patch registry.
            unsafe { (self.table.remove)(handle) != 0 }
        }
    }

    /// Outcome of [`ScanExtRef::pattern_scan_unique`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ScanUniqueResult {
        NotFound,
        Unique(u64),
        Ambiguous(u64),
    }

    impl ScanUniqueResult {
        /// Return the matched address whether unique or ambiguous (the first match).
        #[must_use]
        pub fn addr(self) -> Option<u64> {
            match self {
                Self::NotFound => None,
                Self::Unique(a) | Self::Ambiguous(a) => Some(a),
            }
        }
    }

    /// Safe wrapper around `"ore.scan.v1"` ([`OreScanExtV1`]).
    #[derive(Clone, Copy)]
    pub struct ScanExtRef<'a> {
        table: &'a OreScanExtV1,
    }

    impl<'a> ScanExtRef<'a> {
        /// Scan committed executable sections strictly after `after_addr` (`0` = from start).
        #[must_use]
        pub fn pattern_scan_next(
            &self,
            pattern: &[u8],
            mask: Option<&[u8]>,
            after_addr: u64,
        ) -> Option<u64> {
            if pattern.is_empty() {
                return None;
            }
            let mask_ptr = match mask {
                Some(m) if m.len() == pattern.len() => m.as_ptr(),
                Some(_) => return None,
                None => std::ptr::null(),
            };
            // SAFETY: `pattern` and optional `mask` span `pattern.len()` valid bytes.
            let hit = unsafe {
                (self.table.pattern_scan_next)(
                    pattern.as_ptr(),
                    mask_ptr,
                    pattern.len(),
                    after_addr,
                )
            };
            (hit != 0).then_some(hit)
        }

        /// Scan executable sections and report uniqueness (`NotFound`, `Unique`, or `Ambiguous`).
        #[must_use]
        pub fn pattern_scan_unique(&self, pattern: &[u8], mask: Option<&[u8]>) -> ScanUniqueResult {
            if pattern.is_empty() {
                return ScanUniqueResult::NotFound;
            }
            let mask_ptr = match mask {
                Some(m) if m.len() == pattern.len() => m.as_ptr(),
                Some(_) => return ScanUniqueResult::NotFound,
                None => std::ptr::null(),
            };
            let mut addr = 0u64;
            // SAFETY: `pattern` and optional `mask` match `pattern.len()`, `addr` is writable.
            let status = unsafe {
                (self.table.pattern_scan_unique)(
                    pattern.as_ptr(),
                    mask_ptr,
                    pattern.len(),
                    &mut addr,
                )
            };
            match status {
                ORE_SCAN_UNIQUE if addr != 0 => ScanUniqueResult::Unique(addr),
                ORE_SCAN_AMBIGUOUS if addr != 0 => ScanUniqueResult::Ambiguous(addr),
                _ => ScanUniqueResult::NotFound,
            }
        }
    }

    /// Safe wrapper around `"ore.livecpk.v1"` ([`OreLivecpkExtV1`]).
    #[derive(Clone, Copy)]
    pub struct LivecpkExtRef<'a> {
        table: &'a OreLivecpkExtV1,
    }

    impl<'a> LivecpkExtRef<'a> {
        /// Resolve a CPK-relative UTF-8 path to its overriding on-disk file path.
        #[must_use]
        pub fn resolve_override(&self, rel_path: &str) -> Option<String> {
            if rel_path.is_empty() {
                return None;
            }
            let mut buf = vec![0u8; 512];
            let mut written = 0usize;
            // SAFETY: `rel_path` and `buf` are valid byte buffers; `written` is a stack local.
            let ok = unsafe {
                (self.table.resolve_override)(
                    rel_path.as_ptr(),
                    rel_path.len(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut written,
                )
            };
            if ok != 0 {
                let n = written.min(buf.len());
                return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
            if written > buf.len() && written <= 32768 {
                buf.resize(written, 0);
                // SAFETY: resized buffer fits the required `written` bytes reported above.
                let ok2 = unsafe {
                    (self.table.resolve_override)(
                        rel_path.as_ptr(),
                        rel_path.len(),
                        buf.as_mut_ptr(),
                        buf.len(),
                        &mut written,
                    )
                };
                if ok2 != 0 {
                    let n = written.min(buf.len());
                    return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
            }
            None
        }

        /// Check whether LiveCPK resolves an override for `rel_path`.
        #[must_use]
        pub fn file_exists(&self, rel_path: &str) -> bool {
            if rel_path.is_empty() {
                return false;
            }
            // SAFETY: `rel_path` is a valid UTF-8 slice for the duration of the call.
            unsafe { (self.table.file_exists)(rel_path.as_ptr(), rel_path.len()) != 0 }
        }
    }

    /// Safe wrapper around `"ore.game.v1"` ([`OreGameExtV1`]).
    #[derive(Clone, Copy)]
    pub struct GameExtRef<'a> {
        table: &'a OreGameExtV1,
    }

    impl<'a> GameExtRef<'a> {
        /// Fetch the current snapshot of Ore-managed game addresses.
        #[must_use]
        pub fn get_addrs(&self) -> Option<OreGameAddrs> {
            let mut out = OreGameAddrs {
                struct_size: std::mem::size_of::<OreGameAddrs>() as u32,
                ..OreGameAddrs::default()
            };
            // SAFETY: `out` is properly aligned and initialized with `struct_size`.
            let ok = unsafe { (self.table.get_addrs)(&mut out) };
            (ok != 0).then_some(out)
        }
    }

    /// Safe wrapper around `"ore.config.v1"` ([`OreConfigExtV1`]).
    #[derive(Clone, Copy)]
    pub struct ConfigExtRef<'a> {
        table: &'a OreConfigExtV1,
    }

    impl<'a> ConfigExtRef<'a> {
        /// Resolve the directory of the plugin DLL currently running `ore_plugin_init`.
        #[must_use]
        pub fn plugin_dir(&self) -> Option<String> {
            self.module_dir(0)
        }

        /// Resolve the containing directory of whichever module owns `addr_in_module`
        /// (pass `0` inside `ore_plugin_init` to query the active plugin DLL).
        #[must_use]
        pub fn module_dir(&self, addr_in_module: u64) -> Option<String> {
            let ptr = addr_in_module as usize as *const c_void;
            let mut buf = vec![0u8; 512];
            let mut written = 0usize;
            // SAFETY: `buf` is valid writable storage for `buf.len()` bytes; `written` is stack local.
            let ok = unsafe {
                (self.table.get_plugin_dir)(ptr, buf.as_mut_ptr(), buf.len(), &mut written)
            };
            if ok != 0 {
                let n = written.min(buf.len());
                return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
            if written > buf.len() && written <= 32768 {
                buf.resize(written, 0);
                // SAFETY: resized buffer fits the byte count reported above.
                let ok2 = unsafe {
                    (self.table.get_plugin_dir)(ptr, buf.as_mut_ptr(), buf.len(), &mut written)
                };
                if ok2 != 0 {
                    let n = written.min(buf.len());
                    return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
            }
            None
        }

        /// Read a UTF-8 string value from a plugin INI file (relative to the plugin DLL directory,
        /// or an absolute path).
        #[must_use]
        pub fn read_ini_str(&self, ini_path: &str, section: &str, key: &str) -> Option<String> {
            if ini_path.is_empty() || section.is_empty() || key.is_empty() {
                return None;
            }
            let mut buf = vec![0u8; 512];
            let mut written = 0usize;
            // SAFETY: input string slices and output buffer are valid for the call.
            let ok = unsafe {
                (self.table.read_ini_str)(
                    ini_path.as_ptr(),
                    ini_path.len(),
                    section.as_ptr(),
                    section.len(),
                    key.as_ptr(),
                    key.len(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut written,
                )
            };
            if ok != 0 {
                let n = written.min(buf.len());
                return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
            if written > buf.len() && written <= 32768 {
                buf.resize(written, 0);
                // SAFETY: resized buffer fits the byte count reported above.
                let ok2 = unsafe {
                    (self.table.read_ini_str)(
                        ini_path.as_ptr(),
                        ini_path.len(),
                        section.as_ptr(),
                        section.len(),
                        key.as_ptr(),
                        key.len(),
                        buf.as_mut_ptr(),
                        buf.len(),
                        &mut written,
                    )
                };
                if ok2 != 0 {
                    let n = written.min(buf.len());
                    return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
            }
            None
        }

        /// Read a boolean setting from a plugin INI file (relative to the plugin DLL directory, or
        /// an absolute path).
        #[must_use]
        pub fn read_ini_bool(
            &self,
            ini_path: &str,
            section: &str,
            key: &str,
            default_val: bool,
        ) -> bool {
            if ini_path.is_empty() || section.is_empty() || key.is_empty() {
                return default_val;
            }
            // SAFETY: all slices are valid UTF-8 byte buffers for this call.
            unsafe {
                (self.table.read_ini_bool)(
                    ini_path.as_ptr(),
                    ini_path.len(),
                    section.as_ptr(),
                    section.len(),
                    key.as_ptr(),
                    key.len(),
                    u8::from(default_val),
                ) != 0
            }
        }

        /// Read a signed 64-bit integer setting from a plugin INI file (relative to the plugin DLL
        /// directory, or an absolute path).
        #[must_use]
        pub fn read_ini_i64(
            &self,
            ini_path: &str,
            section: &str,
            key: &str,
            default_val: i64,
        ) -> i64 {
            if ini_path.is_empty() || section.is_empty() || key.is_empty() {
                return default_val;
            }
            // SAFETY: all slices are valid UTF-8 byte buffers for this call.
            unsafe {
                (self.table.read_ini_i64)(
                    ini_path.as_ptr(),
                    ini_path.len(),
                    section.as_ptr(),
                    section.len(),
                    key.as_ptr(),
                    key.len(),
                    default_val,
                )
            }
        }
    }
}

/// Lightweight zero-dependency host double for unit-testing native plugins without `ore.dll`.
pub mod test_support {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Mutex, MutexGuard};

    static MOCK_SERIAL: Mutex<()> = Mutex::new(());
    static MOCK_STATE: Mutex<Option<MockInner>> = Mutex::new(None);

    #[derive(Default)]
    struct MockInner {
        regions: Vec<(u64, Vec<u8>)>,
        logs: Vec<(OreLogLevel, String)>,
        ini: HashMap<(String, String, String), String>,
        livecpk: HashMap<String, String>,
        game_addrs: OreGameAddrs,
        plugin_dir: Option<String>,
    }

    impl MockInner {
        fn find_region(&self, addr: u64) -> Option<(&Vec<u8>, usize)> {
            for (base, data) in &self.regions {
                let end = base.saturating_add(data.len() as u64);
                if addr >= *base && addr < end {
                    return Some((data, (addr - *base) as usize));
                }
            }
            None
        }

        fn find_region_mut(&mut self, addr: u64) -> Option<(&mut Vec<u8>, usize)> {
            for (base, data) in &mut self.regions {
                let end = base.saturating_add(data.len() as u64);
                if addr >= *base && addr < end {
                    return Some((data, (addr - *base) as usize));
                }
            }
            None
        }
    }

    fn with_mock<R>(f: impl FnOnce(&mut MockInner) -> R) -> R {
        let mut guard = MOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let inner = guard.get_or_insert_with(MockInner::default);
        f(inner)
    }

    unsafe extern "C" fn mock_log(level: u32, msg: *const u8, len: usize) {
        if msg.is_null() {
            return;
        }
        // SAFETY: caller provides `msg[..len]`.
        let slice = unsafe { std::slice::from_raw_parts(msg, len) };
        let lvl = match level {
            0 => OreLogLevel::Info,
            1 => OreLogLevel::Warn,
            2 => OreLogLevel::Error,
            _ => OreLogLevel::Debug,
        };
        let text = String::from_utf8_lossy(slice).into_owned();
        with_mock(|m| m.logs.push((lvl, text)));
    }

    unsafe extern "C" fn mock_mem_read(addr: u64, dst: *mut u8, len: usize) -> u8 {
        if addr == 0 || dst.is_null() || len == 0 {
            return 0;
        }
        with_mock(|m| {
            let Some((data, off)) = m.find_region(addr) else {
                return 0;
            };
            if off + len > data.len() {
                return 0;
            }
            // SAFETY: caller provides `dst[..len]` non-overlapping with `data`.
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr().add(off), dst, len) };
            1
        })
    }

    unsafe extern "C" fn mock_mem_write(addr: u64, src: *const u8, len: usize) -> u8 {
        if addr == 0 || src.is_null() || len == 0 {
            return 0;
        }
        with_mock(|m| {
            let Some((data, off)) = m.find_region_mut(addr) else {
                return 0;
            };
            if off + len > data.len() {
                return 0;
            }
            // SAFETY: caller provides `src[..len]`.
            let src_slice = unsafe { std::slice::from_raw_parts(src, len) };
            data[off..off + len].copy_from_slice(src_slice);
            1
        })
    }

    unsafe extern "C" fn mock_readable_len(addr: u64, max_len: usize) -> usize {
        if addr == 0 || max_len == 0 {
            return 0;
        }
        with_mock(|m| {
            m.find_region(addr)
                .map(|(data, off)| (data.len() - off).min(max_len))
                .unwrap_or(0)
        })
    }

    fn scan_bytes(
        hay: &[u8],
        base: u64,
        pat: &[u8],
        mask: Option<&[u8]>,
        after: u64,
    ) -> Option<u64> {
        if pat.is_empty() || hay.len() < pat.len() {
            return None;
        }
        let start_idx = if after >= base {
            ((after - base) as usize).saturating_add(1)
        } else {
            0
        };
        if start_idx + pat.len() > hay.len() {
            return None;
        }
        for i in start_idx..=(hay.len() - pat.len()) {
            let matched = match mask {
                Some(m) => (0..pat.len()).all(|j| m[j] == b'?' || hay[i + j] == pat[j]),
                None => &hay[i..i + pat.len()] == pat,
            };
            if matched {
                return Some(base + i as u64);
            }
        }
        None
    }

    unsafe extern "C" fn mock_pattern_scan(
        pattern: *const u8,
        mask: *const u8,
        len: usize,
        start_addr: u64,
        search_len: usize,
    ) -> u64 {
        if pattern.is_null() || len == 0 {
            return 0;
        }
        // SAFETY: `pattern[..len]` is valid for the duration of this call.
        let pat = unsafe { std::slice::from_raw_parts(pattern, len) };
        let mask_slice = if mask.is_null() {
            None
        } else {
            // SAFETY: non-null `mask` matches `len`.
            Some(unsafe { std::slice::from_raw_parts(mask, len) })
        };
        with_mock(|m| {
            if start_addr != 0 && search_len != 0 {
                let Some((data, off)) = m.find_region(start_addr) else {
                    return 0;
                };
                let slice = &data[off..(off + search_len).min(data.len())];
                return scan_bytes(slice, start_addr, pat, mask_slice, 0).unwrap_or(0);
            }
            let mut sorted: BTreeMap<u64, &[u8]> = BTreeMap::new();
            for (b, d) in &m.regions {
                sorted.insert(*b, d.as_slice());
            }
            for (b, d) in sorted {
                if let Some(hit) = scan_bytes(d, b, pat, mask_slice, 0) {
                    return hit;
                }
            }
            0
        })
    }

    unsafe extern "C" fn mock_hook_install(_: u64, _: u64, _: *mut u64) -> u64 {
        0
    }

    unsafe extern "C" fn mock_hook_remove(_: u64) -> u8 {
        0
    }

    unsafe extern "C" fn mock_bp_resolve() -> u8 {
        0
    }

    unsafe extern "C" fn mock_bp_get_base() -> u64 {
        0
    }

    unsafe extern "C" fn mock_bp_get(_: u32) -> u64 {
        0
    }

    unsafe extern "C" fn mock_scan_next(
        pattern: *const u8,
        mask: *const u8,
        len: usize,
        after_addr: u64,
    ) -> u64 {
        if pattern.is_null() || len == 0 {
            return 0;
        }
        // SAFETY: `pattern[..len]` is valid for this call.
        let pat = unsafe { std::slice::from_raw_parts(pattern, len) };
        let mask_slice = if mask.is_null() {
            None
        } else {
            // SAFETY: non-null `mask` matches `len`.
            Some(unsafe { std::slice::from_raw_parts(mask, len) })
        };
        with_mock(|m| {
            let mut sorted: BTreeMap<u64, &[u8]> = BTreeMap::new();
            for (b, d) in &m.regions {
                sorted.insert(*b, d.as_slice());
            }
            for (b, d) in sorted {
                if let Some(hit) = scan_bytes(d, b, pat, mask_slice, after_addr) {
                    return hit;
                }
            }
            0
        })
    }

    unsafe extern "C" fn mock_scan_unique(
        pattern: *const u8,
        mask: *const u8,
        len: usize,
        out_addr: *mut u64,
    ) -> u32 {
        // SAFETY: forwards caller-validated pattern buffers.
        let first = unsafe { mock_scan_next(pattern, mask, len, 0) };
        if first == 0 {
            return ORE_SCAN_NOT_FOUND;
        }
        if !out_addr.is_null() {
            // SAFETY: `out_addr` is caller-provided writable storage.
            unsafe { *out_addr = first };
        }
        // SAFETY: forwards caller-validated pattern buffers.
        let second = unsafe { mock_scan_next(pattern, mask, len, first) };
        if second != 0 {
            ORE_SCAN_AMBIGUOUS
        } else {
            ORE_SCAN_UNIQUE
        }
    }

    unsafe extern "C" fn mock_livecpk_resolve(
        rel_path: *const u8,
        rel_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_written: *mut usize,
    ) -> u8 {
        if rel_path.is_null() || rel_len == 0 {
            return 0;
        }
        // SAFETY: `rel_path[..rel_len]` is valid for this call.
        let key = String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(rel_path, rel_len) })
            .into_owned();
        with_mock(|m| {
            let Some(val) = m.livecpk.get(&key) else {
                return 0;
            };
            let bytes = val.as_bytes();
            if !out_written.is_null() {
                // SAFETY: caller-provided writable `out_written`.
                unsafe { *out_written = bytes.len() };
            }
            if !out_buf.is_null() && bytes.len() <= out_cap {
                // SAFETY: `out_buf` has at least `bytes.len()` bytes.
                unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len()) };
                1
            } else {
                0
            }
        })
    }

    unsafe extern "C" fn mock_livecpk_exists(rel_path: *const u8, rel_len: usize) -> u8 {
        if rel_path.is_null() || rel_len == 0 {
            return 0;
        }
        // SAFETY: `rel_path[..rel_len]` is valid for this call.
        let key = String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(rel_path, rel_len) })
            .into_owned();
        with_mock(|m| u8::from(m.livecpk.contains_key(&key)))
    }

    unsafe extern "C" fn mock_game_get_addrs(out: *mut OreGameAddrs) -> u8 {
        if out.is_null() {
            return 0;
        }
        // SAFETY: `out` points to a writable `OreGameAddrs`.
        let reported = unsafe { (*out).struct_size } as usize;
        if reported != 0 && reported < std::mem::size_of::<OreGameAddrs>() {
            return 0;
        }
        with_mock(|m| {
            let mut snap = m.game_addrs;
            snap.struct_size = std::mem::size_of::<OreGameAddrs>() as u32;
            // SAFETY: `out` is aligned and writable for `OreGameAddrs`.
            unsafe { *out = snap };
            1
        })
    }

    unsafe extern "C" fn mock_config_read_str(
        rel_ini_path: *const u8,
        rel_ini_len: usize,
        section: *const u8,
        section_len: usize,
        key: *const u8,
        key_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_written: *mut usize,
    ) -> u8 {
        if rel_ini_path.is_null() || section.is_null() || key.is_null() {
            return 0;
        }
        // SAFETY: caller provides valid UTF-8 byte slices for path, section, and key.
        let (p, s, k) = unsafe {
            (
                String::from_utf8_lossy(std::slice::from_raw_parts(rel_ini_path, rel_ini_len))
                    .into_owned(),
                String::from_utf8_lossy(std::slice::from_raw_parts(section, section_len))
                    .into_owned(),
                String::from_utf8_lossy(std::slice::from_raw_parts(key, key_len)).into_owned(),
            )
        };
        with_mock(|m| {
            let Some(val) = m.ini.get(&(p, s, k)) else {
                return 0;
            };
            let bytes = val.as_bytes();
            if !out_written.is_null() {
                // SAFETY: caller-provided writable `out_written`.
                unsafe { *out_written = bytes.len() };
            }
            if !out_buf.is_null() && bytes.len() <= out_cap {
                // SAFETY: `out_buf` accommodates `bytes.len()`.
                unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len()) };
                1
            } else {
                0
            }
        })
    }

    unsafe extern "C" fn mock_config_read_bool(
        rel_ini_path: *const u8,
        rel_ini_len: usize,
        section: *const u8,
        section_len: usize,
        key: *const u8,
        key_len: usize,
        default_val: u8,
    ) -> u8 {
        let mut buf = [0u8; 32];
        let mut written = 0usize;
        // SAFETY: delegates to `mock_config_read_str` with stack buffer.
        let ok = unsafe {
            mock_config_read_str(
                rel_ini_path,
                rel_ini_len,
                section,
                section_len,
                key,
                key_len,
                buf.as_mut_ptr(),
                buf.len(),
                &mut written,
            )
        };
        if ok == 0 {
            return u8::from(default_val != 0);
        }
        let s = String::from_utf8_lossy(&buf[..written]);
        match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => 1,
            "0" | "false" | "no" | "off" => 0,
            _ => u8::from(default_val != 0),
        }
    }

    unsafe extern "C" fn mock_config_read_i64(
        rel_ini_path: *const u8,
        rel_ini_len: usize,
        section: *const u8,
        section_len: usize,
        key: *const u8,
        key_len: usize,
        default_val: i64,
    ) -> i64 {
        let mut buf = [0u8; 64];
        let mut written = 0usize;
        // SAFETY: delegates to `mock_config_read_str` with stack buffer.
        let ok = unsafe {
            mock_config_read_str(
                rel_ini_path,
                rel_ini_len,
                section,
                section_len,
                key,
                key_len,
                buf.as_mut_ptr(),
                buf.len(),
                &mut written,
            )
        };
        if ok == 0 {
            return default_val;
        }
        String::from_utf8_lossy(&buf[..written])
            .trim()
            .parse::<i64>()
            .unwrap_or(default_val)
    }

    static MOCK_SCAN_EXT: OreScanExtV1 = OreScanExtV1 {
        struct_size: std::mem::size_of::<OreScanExtV1>() as u32,
        _pad: 0,
        pattern_scan_next: mock_scan_next,
        pattern_scan_unique: mock_scan_unique,
    };

    static MOCK_LIVECPK_EXT: OreLivecpkExtV1 = OreLivecpkExtV1 {
        struct_size: std::mem::size_of::<OreLivecpkExtV1>() as u32,
        _pad: 0,
        resolve_override: mock_livecpk_resolve,
        file_exists: mock_livecpk_exists,
    };

    static MOCK_GAME_EXT: OreGameExtV1 = OreGameExtV1 {
        struct_size: std::mem::size_of::<OreGameExtV1>() as u32,
        _pad: 0,
        get_addrs: mock_game_get_addrs,
    };

    unsafe extern "C" fn mock_config_get_plugin_dir(
        _addr_in_module: *const c_void,
        out_buf: *mut u8,
        out_cap: usize,
        out_written: *mut usize,
    ) -> u8 {
        with_mock(|m| {
            let Some(dir) = &m.plugin_dir else {
                return 0;
            };
            let bytes = dir.as_bytes();
            if !out_written.is_null() {
                // SAFETY: caller provides writable `out_written`.
                unsafe { *out_written = bytes.len() };
            }
            if !out_buf.is_null() && bytes.len() <= out_cap {
                // SAFETY: `out_buf` accommodates `bytes.len()`.
                unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len()) };
                1
            } else {
                0
            }
        })
    }

    static MOCK_CONFIG_EXT: OreConfigExtV1 = OreConfigExtV1 {
        struct_size: std::mem::size_of::<OreConfigExtV1>() as u32,
        _pad: 0,
        read_ini_str: mock_config_read_str,
        read_ini_bool: mock_config_read_bool,
        read_ini_i64: mock_config_read_i64,
        get_plugin_dir: mock_config_get_plugin_dir,
    };

    unsafe extern "C" fn mock_query_extension(
        name_utf8: *const u8,
        name_len: usize,
        out_ptr: *mut *const c_void,
        out_size: *mut usize,
    ) -> u8 {
        if name_utf8.is_null() {
            return 0;
        }
        // SAFETY: `name_utf8[..name_len]` is valid for the duration of this call.
        let name = unsafe { std::slice::from_raw_parts(name_utf8, name_len) };
        let matched: Option<(*const c_void, usize)> = if name == ORE_EXT_SCAN_V1.as_bytes() {
            Some((
                (&raw const MOCK_SCAN_EXT).cast(),
                std::mem::size_of::<OreScanExtV1>(),
            ))
        } else if name == ORE_EXT_LIVECPK_V1.as_bytes() {
            Some((
                (&raw const MOCK_LIVECPK_EXT).cast(),
                std::mem::size_of::<OreLivecpkExtV1>(),
            ))
        } else if name == ORE_EXT_GAME_V1.as_bytes() {
            Some((
                (&raw const MOCK_GAME_EXT).cast(),
                std::mem::size_of::<OreGameExtV1>(),
            ))
        } else if name == ORE_EXT_CONFIG_V1.as_bytes() {
            Some((
                (&raw const MOCK_CONFIG_EXT).cast(),
                std::mem::size_of::<OreConfigExtV1>(),
            ))
        } else {
            None
        };
        if let Some((ptr, size)) = matched {
            if !out_ptr.is_null() {
                // SAFETY: caller provides writable `out_ptr`.
                unsafe { *out_ptr = ptr };
            }
            if !out_size.is_null() {
                // SAFETY: caller provides writable `out_size`.
                unsafe { *out_size = size };
            }
            1
        } else {
            0
        }
    }

    /// Serialized, RAII-reset mock host backing [`sdk::HostRef`] for plugin unit tests.
    pub struct MockHost {
        _serial: MutexGuard<'static, ()>,
        _dir: Box<[u8]>,
        api: Box<OreHostApi>,
    }

    impl MockHost {
        /// Create a fresh isolated mock host environment (serialized across parallel test threads).
        #[must_use]
        pub fn new(sider_dir: &str) -> Self {
            let serial = MOCK_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            {
                let mut state = MOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
                *state = Some(MockInner::default());
            }
            let dir: Box<[u8]> = sider_dir.as_bytes().into();
            let api = Box::new(OreHostApi {
                abi_version: ORE_PLUGIN_ABI_VERSION,
                struct_size: std::mem::size_of::<OreHostApi>() as u32,
                game_image_base: 0x0001_4000_0000,
                game_image_size: 0x0400_0000,
                debug_flags: 0,
                sider_dir_utf8: dir.as_ptr(),
                sider_dir_len: dir.len(),
                log: mock_log,
                mem_read: mock_mem_read,
                mem_write: mock_mem_write,
                readable_len: mock_readable_len,
                pattern_scan: mock_pattern_scan,
                hook_install: mock_hook_install,
                hook_remove: mock_hook_remove,
                bp_resolve: mock_bp_resolve,
                bp_get_base: mock_bp_get_base,
                bp_get: mock_bp_get,
                query_extension: mock_query_extension,
            });
            Self {
                _serial: serial,
                _dir: dir,
                api,
            }
        }

        /// Map a virtual address region initialized with `bytes`.
        pub fn add_region(&mut self, base: u64, bytes: &[u8]) {
            with_mock(|m| {
                m.regions.push((base, bytes.to_vec()));
            });
        }

        /// Write a little-endian `u64` into an existing mapped region.
        pub fn write_u64(&mut self, addr: u64, val: u64) {
            with_mock(|m| {
                if let Some((data, off)) = m.find_region_mut(addr)
                    && off + 8 <= data.len()
                {
                    data[off..off + 8].copy_from_slice(&val.to_le_bytes());
                }
            });
        }

        /// Set the plugin DLL directory returned by `"ore.config.v1"` (`get_plugin_dir`).
        pub fn set_plugin_dir(&mut self, dir: &str) {
            with_mock(|m| {
                m.plugin_dir = Some(dir.to_string());
            });
        }

        /// Register a mock INI value served via `"ore.config.v1"`.
        pub fn set_ini(&mut self, rel_path: &str, section: &str, key: &str, value: &str) {
            with_mock(|m| {
                m.ini.insert(
                    (rel_path.to_string(), section.to_string(), key.to_string()),
                    value.to_string(),
                );
            });
        }

        /// Register a mock LiveCPK override served via `"ore.livecpk.v1"`.
        pub fn set_livecpk_override(&mut self, rel_path: &str, resolved_disk_path: &str) {
            with_mock(|m| {
                m.livecpk
                    .insert(rel_path.to_string(), resolved_disk_path.to_string());
            });
        }

        /// Set the snapshot returned by `"ore.game.v1"`.
        pub fn set_game_addrs(&mut self, addrs: OreGameAddrs) {
            with_mock(|m| {
                m.game_addrs = addrs;
            });
        }

        /// Snapshot captured log lines emitted through [`sdk::HostRef`].
        #[must_use]
        pub fn logs(&self) -> Vec<(OreLogLevel, String)> {
            with_mock(|m| m.logs.clone())
        }

        /// Raw pointer suitable for passing directly to `ore_plugin_init`.
        #[must_use]
        pub fn as_ptr(&self) -> *const OreHostApi {
            self.api.as_ref() as *const OreHostApi
        }

        /// Borrow a validated [`sdk::HostRef`] backed by this mock host.
        #[must_use]
        pub fn host_ref(&self) -> sdk::HostRef<'_> {
            // SAFETY: `self.api` lives as long as `&self` and satisfies ABI v2 invariants.
            unsafe { sdk::HostRef::from_raw(self.as_ptr()) }.expect("mock OreHostApi is valid")
        }
    }

    impl Drop for MockHost {
        fn drop(&mut self) {
            let mut state = MOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
            *state = None;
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

    #[test]
    fn extension_abi_layouts_are_stable_64bit() {
        assert_eq!(std::mem::align_of::<OreMidContext>(), 16);
        assert_eq!(std::mem::offset_of!(OreMidContext, xmm), 0x00);
        assert_eq!(std::mem::offset_of!(OreMidContext, rax), 0x100);
        assert_eq!(std::mem::offset_of!(OreMidContext, rbx), 0x108);
        assert_eq!(std::mem::offset_of!(OreMidContext, rcx), 0x110);
        assert_eq!(std::mem::offset_of!(OreMidContext, rdx), 0x118);
        assert_eq!(std::mem::offset_of!(OreMidContext, rsi), 0x120);
        assert_eq!(std::mem::offset_of!(OreMidContext, rdi), 0x128);
        assert_eq!(std::mem::offset_of!(OreMidContext, rbp), 0x130);
        assert_eq!(std::mem::offset_of!(OreMidContext, rsp), 0x138);
        assert_eq!(std::mem::offset_of!(OreMidContext, r8), 0x140);
        assert_eq!(std::mem::offset_of!(OreMidContext, r15), 0x178);
        assert_eq!(std::mem::offset_of!(OreMidContext, rflags), 0x180);
        assert_eq!(std::mem::offset_of!(OreMidContext, rip), 0x188);
        assert_eq!(std::mem::offset_of!(OreMidContext, flags), 0x190);
        assert_eq!(std::mem::size_of::<OreMidContext>(), 0x1A0);

        assert_eq!(std::mem::size_of::<OreHooksExtV1>(), 56);
        assert_eq!(std::mem::size_of::<OreScanExtV1>(), 24);
        assert_eq!(std::mem::size_of::<OreLivecpkExtV1>(), 24);
        assert_eq!(std::mem::size_of::<OreGameAddrs>(), 64);
        assert_eq!(std::mem::size_of::<OreGameExtV1>(), 16);
        assert_eq!(std::mem::size_of::<OreConfigExtV1>(), 40);
    }

    #[test]
    fn sdk_helpers_and_mock_host_work() {
        let mut mock = test_support::MockHost::new(r"C:\PES2021");

        // Map a pointer chain: [0x1000 + 0x10] -> 0x2000, [0x2000 + 0x08] -> 0x3000,
        // and a C-string at 0x3000.
        mock.add_region(0x1000, &[0u8; 32]);
        mock.write_u64(0x1010, 0x2000);
        mock.add_region(0x2000, &[0u8; 32]);
        mock.write_u64(0x2008, 0x3000);
        mock.add_region(0x3000, b"/Assets/pes16/\0junk");

        // Map code region at 0x4000 with an `E8` call at 0x4000 targeting 0x4100 (disp = 0xFB)
        // plus two pattern occurrences at 0x4010 and 0x4020.
        let mut code = vec![0x90u8; 64];
        code[0] = 0xE8;
        code[1..5].copy_from_slice(&(0xFB_i32).to_le_bytes());
        code[0x10..0x14].copy_from_slice(&[0x48, 0x89, 0x5C, 0x24]);
        code[0x20..0x24].copy_from_slice(&[0x48, 0x89, 0x77, 0x24]);
        mock.add_region(0x4000, &code);

        mock.set_plugin_dir(r"D:\Mods\test_plugin");
        mock.set_ini("test.ini", "test", "enabled", "true");
        mock.set_ini("test.ini", "test", "limit", "42");
        mock.set_ini("test.ini", "test", "label", "hello");
        mock.set_livecpk_override("common/test.bin", r"C:\PES2021\livecpk\mod\common\test.bin");
        mock.set_game_addrs(OreGameAddrs {
            struct_size: 0,
            _pad: 0,
            mi: 0xAAAA,
            home_team_info: 0xBBBB,
            away_team_info: 0xCCCC,
            ksi: 0xDDDD,
            uniparam_base: 0xEEEE,
            uniparam_len: 0x1000,
            epoch: 3,
        });

        let host = mock.host_ref();
        assert_eq!(host.as_raw(), mock.as_ptr());

        static GLOBAL: sdk::GlobalHost = sdk::GlobalHost::new();
        assert!(GLOBAL.get().is_none());
        // SAFETY: `mock` outlives `GLOBAL.clear()` at end of test.
        let g = unsafe { GLOBAL.store(host.as_raw()) }.expect("stored");
        assert_eq!(g.sider_dir(), r"C:\PES2021");

        assert_eq!(g.read_ptr_chain(0x1000, &[0x10, 0x08]), Some(0x3000));
        assert_eq!(g.read_ptr_chain(0, &[0x10]), None);
        assert_eq!(g.read_cstr(0x3000, 64), Some("/Assets/pes16/".to_string()));
        assert_eq!(g.resolve_call_target(0x4000), Some(0x4100));
        assert_eq!(g.resolve_call_target(0x4005), None);

        let (pat, mask) = sdk::parse_ida_pattern("48 89 ? 24").expect("valid ida");
        assert_eq!(pat, vec![0x48, 0x89, 0x00, 0x24]);
        assert_eq!(mask, vec![b'x', b'x', b'?', b'x']);
        assert!(sdk::parse_ida_pattern("48 ZZ").is_none());
        assert!(sdk::parse_ida_pattern("").is_none());

        let scan = g.scan_v1().expect("scan_v1");
        assert_eq!(scan.pattern_scan_next(&pat, Some(&mask), 0), Some(0x4010));
        assert_eq!(
            scan.pattern_scan_next(&pat, Some(&mask), 0x4010),
            Some(0x4020)
        );
        assert_eq!(
            scan.pattern_scan_unique(&pat, Some(&mask)),
            sdk::ScanUniqueResult::Ambiguous(0x4010)
        );
        assert_eq!(
            scan.pattern_scan_unique(&[0x48, 0x89, 0x77, 0x24], None),
            sdk::ScanUniqueResult::Unique(0x4020)
        );
        assert_eq!(
            scan.pattern_scan_unique(&[0xCC, 0xCC, 0xCC], None),
            sdk::ScanUniqueResult::NotFound
        );

        let cfg = g.config_v1().expect("config_v1");
        assert_eq!(cfg.plugin_dir().as_deref(), Some(r"D:\Mods\test_plugin"));
        assert!(cfg.read_ini_bool("test.ini", "test", "enabled", false));
        assert!(cfg.read_ini_bool("test.ini", "test", "missing", true));
        assert_eq!(cfg.read_ini_i64("test.ini", "test", "limit", -1), 42);
        assert_eq!(
            cfg.read_ini_str("test.ini", "test", "label"),
            Some("hello".to_string())
        );

        let cpk = g.livecpk_v1().expect("livecpk_v1");
        assert!(cpk.file_exists("common/test.bin"));
        assert!(!cpk.file_exists("common/missing.bin"));
        assert_eq!(
            cpk.resolve_override("common/test.bin"),
            Some(r"C:\PES2021\livecpk\mod\common\test.bin".to_string())
        );

        let game = g.game_v1().expect("game_v1");
        let addrs = game.get_addrs().expect("addrs");
        assert_eq!(addrs.mi, 0xAAAA);
        assert_eq!(addrs.epoch, 3);

        g.log_info("mock-log");
        assert_eq!(
            mock.logs(),
            vec![(OreLogLevel::Info, "mock-log".to_string())]
        );
        GLOBAL.clear();
    }
}
