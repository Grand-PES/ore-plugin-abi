#ifndef ORE_PLUGIN_H
#define ORE_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ORE_PLUGIN_ABI_VERSION 2u

typedef enum OreLogLevel {
    ORE_LOG_INFO = 0,
    ORE_LOG_WARN = 1,
    ORE_LOG_ERROR = 2,
    ORE_LOG_DEBUG = 3
} OreLogLevel;

/* Core host service table passed by ore.dll to ore_plugin_init.
 *
 * Expansion rules:
 *  - Minor additive capabilities append fields to the end of OreHostApi and
 *    plugins check `host->struct_size >= sizeof(OreHostApi)`.
 *  - Breaking layout changes bump `ORE_PLUGIN_ABI_VERSION`.
 *  - Optional or subsystem-specific interfaces are fetched dynamically via
 *    `query_extension("ore.<name>.v1", ...)` without touching this struct.
 */
typedef struct OreHostApi {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t game_image_base;
    uint64_t game_image_size;
    int64_t debug_flags;
    const uint8_t *sider_dir_utf8;
    size_t sider_dir_len;
    void (*log)(uint32_t level, const uint8_t *msg, size_t len);
    uint8_t (*mem_read)(uint64_t addr, uint8_t *dst, size_t len);
    uint8_t (*mem_write)(uint64_t addr, const uint8_t *src, size_t len);
    size_t (*readable_len)(uint64_t addr, size_t max_len);
    uint64_t (*pattern_scan)(
        const uint8_t *pattern,
        const uint8_t *mask,
        size_t len,
        uint64_t start_addr,
        size_t search_len);
    uint64_t (*hook_install)(uint64_t site, uint64_t detour_fn, uint64_t *out_trampoline);
    uint8_t (*hook_remove)(uint64_t handle);
    uint8_t (*bp_resolve)(void);
    uint64_t (*bp_get_base)(void);
    uint64_t (*bp_get)(uint32_t offset);
    uint8_t (*query_extension)(
        const uint8_t *name_utf8,
        size_t name_len,
        const void **out_ptr,
        size_t *out_size);
} OreHostApi;

/* Every native Ore plugin DLL exports these functions:
 *   __declspec(dllexport) uint32_t ore_plugin_abi_version(void);
 *   __declspec(dllexport) uint8_t  ore_plugin_init(const OreHostApi *host);
 *   __declspec(dllexport) void     ore_plugin_shutdown(void); // optional
 */
typedef uint32_t (*OrePluginAbiVersionFn)(void);
typedef uint8_t (*OrePluginInitFn)(const OreHostApi *host);
typedef void (*OrePluginShutdownFn)(void);

/* ------------------------------------------------------------------------- */
/* Versioned query_extension tables ("ore.<name>.v1")                        */
/* ------------------------------------------------------------------------- */

#define ORE_EXT_HOOKS_V1   "ore.hooks.v1"
#define ORE_EXT_SCAN_V1    "ore.scan.v1"
#define ORE_EXT_LIVECPK_V1 "ore.livecpk.v1"
#define ORE_EXT_GAME_V1    "ore.game.v1"
#define ORE_EXT_CONFIG_V1  "ore.config.v1"

#define ORE_MIDHOOK_NONE        0u
#define ORE_MIDHOOK_SKIP_STOLEN (1u << 0)
#define ORE_MIDCTX_SKIP_STOLEN  (1u << 0)

#define ORE_SCAN_NOT_FOUND 0u
#define ORE_SCAN_UNIQUE    1u
#define ORE_SCAN_AMBIGUOUS 2u

#if defined(_MSC_VER)
#define ORE_ALIGN16 __declspec(align(16))
#else
#define ORE_ALIGN16 __attribute__((aligned(16)))
#endif

typedef struct ORE_ALIGN16 OreMidContext {
    struct {
        uint64_t lo;
        uint64_t hi;
    } xmm[16];
    uint64_t rax;
    uint64_t rbx;
    uint64_t rcx;
    uint64_t rdx;
    uint64_t rsi;
    uint64_t rdi;
    uint64_t rbp;
    uint64_t rsp;
    uint64_t r8;
    uint64_t r9;
    uint64_t r10;
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t rflags;
    uint64_t rip;
    uint32_t flags;
    uint32_t _pad;
    uint64_t _reserved;
} OreMidContext;

typedef void (*OreMidHookCallback)(OreMidContext *ctx, void *user_data);

typedef struct OreHooksExtV1 {
    uint32_t struct_size;
    uint32_t _pad;
    uint64_t (*midhook_install)(
        uint64_t site_addr,
        OreMidHookCallback cb,
        void *user_data,
        uint32_t flags);
    uint64_t (*callsite_hook_install)(
        uint64_t call_insn_addr,
        uint64_t detour_fn,
        uint64_t *out_orig_target);
    uint64_t (*patch_install)(uint64_t addr, const uint8_t *bytes, size_t len);
    uint64_t (*alloc_near)(uint64_t anchor, size_t size, uint8_t executable);
    uint8_t (*free_near)(uint64_t addr);
    uint8_t (*remove)(uint64_t handle);
} OreHooksExtV1;

typedef struct OreScanExtV1 {
    uint32_t struct_size;
    uint32_t _pad;
    uint64_t (*pattern_scan_next)(
        const uint8_t *pattern,
        const uint8_t *mask,
        size_t len,
        uint64_t after_addr);
    uint32_t (*pattern_scan_unique)(
        const uint8_t *pattern,
        const uint8_t *mask,
        size_t len,
        uint64_t *out_addr);
} OreScanExtV1;

typedef struct OreLivecpkExtV1 {
    uint32_t struct_size;
    uint32_t _pad;
    uint8_t (*resolve_override)(
        const uint8_t *rel_path,
        size_t rel_len,
        uint8_t *out_buf,
        size_t out_cap,
        size_t *out_written);
    uint8_t (*file_exists)(const uint8_t *rel_path, size_t rel_len);
} OreLivecpkExtV1;

typedef struct OreGameAddrs {
    uint32_t struct_size;
    uint32_t _pad;
    uint64_t mi;
    uint64_t home_team_info;
    uint64_t away_team_info;
    uint64_t ksi;
    uint64_t uniparam_base;
    uint64_t uniparam_len;
    uint64_t epoch;
} OreGameAddrs;

typedef struct OreGameExtV1 {
    uint32_t struct_size;
    uint32_t _pad;
    uint8_t (*get_addrs)(OreGameAddrs *out);
} OreGameExtV1;

typedef struct OreConfigExtV1 {
    uint32_t struct_size;
    uint32_t _pad;
    uint8_t (*read_ini_str)(
        const uint8_t *ini_path,
        size_t ini_path_len,
        const uint8_t *section,
        size_t section_len,
        const uint8_t *key,
        size_t key_len,
        uint8_t *out_buf,
        size_t out_cap,
        size_t *out_written);
    uint8_t (*read_ini_bool)(
        const uint8_t *ini_path,
        size_t ini_path_len,
        const uint8_t *section,
        size_t section_len,
        const uint8_t *key,
        size_t key_len,
        uint8_t default_val);
    int64_t (*read_ini_i64)(
        const uint8_t *ini_path,
        size_t ini_path_len,
        const uint8_t *section,
        size_t section_len,
        const uint8_t *key,
        size_t key_len,
        int64_t default_val);
    uint8_t (*get_plugin_dir)(
        const void *addr_in_module,
        uint8_t *out_buf,
        size_t out_cap,
        size_t *out_written);
} OreConfigExtV1;

#ifdef __cplusplus
}
#endif

#endif /* ORE_PLUGIN_H */
