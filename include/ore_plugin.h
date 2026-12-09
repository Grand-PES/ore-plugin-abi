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

#ifdef __cplusplus
}
#endif

#endif /* ORE_PLUGIN_H */
