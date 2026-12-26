#ifndef DA_RUST_H
#define DA_RUST_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// Rust copies the storage path during initialization. Call once before start.
bool da_rust_init(const char *storage);
bool da_rust_start(void);
void da_rust_stop(void);

// The C host provides these callbacks for the Rust logger.
void da_rust_log_emit(int level, const char *line);
bool da_rust_log_debug_enabled(void);

#ifdef __cplusplus
}
#endif
#endif
