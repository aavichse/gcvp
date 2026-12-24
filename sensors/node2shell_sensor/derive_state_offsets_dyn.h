/* Dynamic (CPU-execution-based) deriver for BrotliDecoderState field
 * offsets.  See derive_state_offsets_dyn.c for the full rationale and
 * mechanism; interface is one function that writes offsets into the
 * caller's struct, or fills *err and returns -1. */

#ifndef DERIVE_STATE_OFFSETS_DYN_H
#define DERIVE_STATE_OFFSETS_DYN_H

#include <stddef.h>
#include <stdint.h>

struct dyn_state_offsets {
    uint32_t state_offset;
    uint32_t num_block_types_offset;
    uint32_t block_length_offset;
    uint32_t block_type_rb_offset;
};

/* Returns 0 on success, -1 on failure (err populated). */
int derive_state_offsets_dyn(const char *binary_path,
                             struct dyn_state_offsets *out,
                             char *err, size_t errlen);

#endif
