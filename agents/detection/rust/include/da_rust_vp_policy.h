#ifndef DA_RUST_VP_POLICY_H
#define DA_RUST_VP_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum da_vp_mode {
    DA_VP_DEFAULT = 0,
    DA_VP_MONITOR = 1,
    DA_VP_ENFORCE = 2,
};

// Each call replaces the entire assignment. True means accepted for processing.
// Use ListInstances to check the observed mode and any removal errors.
bool da_rust_vp_set_policy(const char *const *packages, size_t count);
// Pass one byte per package, or NULL to use all package defaults.
bool da_rust_vp_set_policy_with_modes(const char *const *packages,
                                     const uint8_t *modes, size_t count);

#ifdef __cplusplus
}
#endif
#endif
