/* derive_state_offsets_dyn.c -- recover BrotliDecoderState field offsets
 * by executing BrotliDecoderStateMetablockBegin in-process against a
 * scratch buffer, then scanning the resulting memory for a known
 * fingerprint.
 *
 * Why dynamic instead of static objdump+regex:
 *   The sibling derive_offsets() in node2shell_sensor.c pattern-matches
 *   specific instruction forms (`movq $0x1000000, 0xOFF(%rdi)`) in the
 *   objdump text.  It has already needed two separate codegen handlers
 *   -- the SIMD+scalar split emitted by GCC on apt/alpine builds, and
 *   now the in-register XMM construction (`movq %rax,%xmm0;
 *   punpcklqdq`) that Node 26.8.2 uses.  Each new compiler/flag
 *   variation needs a new pattern.
 *
 * This file takes the complementary approach: let the host CPU execute
 * the actual bytes the Node linker emitted, then look at what the
 * function leaves in memory.  No instruction decoding on our side at
 * all; any legal x86-64 sequence that initialises the state struct gets
 * handled, by definition, because the CPU already knows how to run it.
 *
 * Mechanism:
 *   1. mmap() the Node binary read-only, parse program headers.
 *   2. For every PT_LOAD segment, mmap a private RW copy at the
 *      segment's own p_vaddr (MAP_FIXED_NOREPLACE so we fail-closed
 *      instead of clobbering our own libc), memcpy the file bytes in,
 *      then mprotect executable segments to R+X.  This matters when
 *      the function uses RIP-relative addressing to reach .rodata --
 *      the displacement is valid only at the linked VA.
 *   3. Resolve BrotliDecoderStateMetablockBegin in .symtab (or
 *      .dynsym on a stripped build) and cast its st_value to a
 *      function pointer.
 *   4. Call fn(&scratch) with a zeroed 4 KB scratch.  The function is
 *      a leaf init routine (no external calls, no TLS access, no
 *      stack canary -- verified on the three brotli bundles we've
 *      seen).
 *   5. Scan scratch at 8-byte-aligned offsets for the 13-uint64
 *      fingerprint:
 *        [CAP, CAP, CAP, *, 1, 1, 1, 1, 0, 1, 0, 1, 0]
 *      block_length[0..2] at off, num_block_types[0..2] at off+32,
 *      block_type_rb[0..5] at off+56.
 *
 * Caveats:
 *   - If a future compiler inlines a __stack_chk_guard read, the
 *     function will dereference fs:0x28 and crash.  We cheaply guard
 *     this by running inside sigsetjmp(): if the call segfaults we
 *     return failure and the caller falls back to the objdump path.
 *   - PIE binaries (ET_DYN) and ET_EXEC are both supported by using
 *     p_vaddr verbatim.  Node builds we've seen are ET_EXEC with
 *     vaddrs well above the deriver's own text, so MAP_FIXED_NOREPLACE
 *     succeeds; if a bundle collides with our address space the call
 *     fails cleanly (EEXIST) and the fallback deriver runs.
 */

#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "derive_state_offsets_dyn.h"

#define BL_CAP (1UL << 24)               /* BROTLI_BLOCK_SIZE_CAP   */
#define PAGE_MASK (~(uintptr_t)0xFFF)
#define PAGE_UP(x)  (((x) + 0xFFF) & PAGE_MASK)

/* Track mmap'd ranges so we can unmap on return (keeps the process
 * address space clean if the caller wants to try again on another
 * binary later). */
#define MAX_MAPS 16
struct maps {
    void *addr;
    size_t len;
    int n;
};

static void unmap_all(struct maps *m) {
    for (int i = 0; i < m->n; i++)
        munmap(m->addr, m->len);  /* each entry independent */
    (void)m;
}

/* Guard against fs-based stack-canary reads or any other segfault
 * inside the called function.  sigjmp_buf is thread-local-ish; this
 * file is single-threaded from the loader. */
static sigjmp_buf jmp_segv;
static volatile int guarded_call_failed;

static void on_segv(int sig) {
    (void)sig;
    guarded_call_failed = 1;
    siglongjmp(jmp_segv, 1);
}

int derive_state_offsets_dyn(const char *binary_path,
                             struct dyn_state_offsets *out,
                             char *err, size_t errlen)
{
    int fd = -1;
    uint8_t *elf = MAP_FAILED;
    struct stat st;
    int rc = -1;
    struct sigaction prev_segv, prev_bus, new_sa = {0};

    /* Track maps for cleanup */
    void  *map_addrs[MAX_MAPS];
    size_t map_lens[MAX_MAPS];
    int    n_maps = 0;
    int    exec_maps_used = 0;

    fd = open(binary_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { snprintf(err, errlen, "open: %s", strerror(errno)); goto done; }
    if (fstat(fd, &st) != 0) {
        snprintf(err, errlen, "fstat: %s", strerror(errno)); goto done;
    }
    elf = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (elf == MAP_FAILED) {
        snprintf(err, errlen, "mmap elf: %s", strerror(errno)); goto done;
    }

    /* Validate ELF64 */
    if (st.st_size < (off_t)sizeof(Elf64_Ehdr) ||
        memcmp(elf, ELFMAG, SELFMAG) != 0 ||
        elf[EI_CLASS] != ELFCLASS64) {
        snprintf(err, errlen, "not ELF64"); goto done;
    }
    Elf64_Ehdr *eh = (Elf64_Ehdr *)elf;
    Elf64_Phdr *ph = (Elf64_Phdr *)(elf + eh->e_phoff);

    /* Map each PT_LOAD at its own p_vaddr.  Store maps for unmapping
     * and for the later mprotect-to-exec pass. */
    struct { void *addr; size_t len; int is_x; } loads[MAX_MAPS];
    int n_loads = 0;

    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD) continue;
        if (n_loads >= MAX_MAPS) {
            snprintf(err, errlen, "too many PT_LOAD segments"); goto done;
        }
        uintptr_t va  = ph[i].p_vaddr & PAGE_MASK;
        uintptr_t end = PAGE_UP(ph[i].p_vaddr + ph[i].p_memsz);
        size_t len = end - va;
        void *p = mmap((void *)va, len, PROT_READ | PROT_WRITE,
                       MAP_FIXED_NOREPLACE | MAP_ANONYMOUS | MAP_PRIVATE,
                       -1, 0);
        if (p == MAP_FAILED || (uintptr_t)p != va) {
            snprintf(err, errlen,
                "mmap vaddr 0x%lx (seg %d) failed: %s",
                (unsigned long)va, i, strerror(errno));
            goto done;
        }
        map_addrs[n_maps] = p;
        map_lens[n_maps]  = len;
        n_maps++;
        memcpy((void *)(uintptr_t)ph[i].p_vaddr,
               elf + ph[i].p_offset, ph[i].p_filesz);
        loads[n_loads].addr = p;
        loads[n_loads].len  = len;
        loads[n_loads].is_x = (ph[i].p_flags & PF_X) ? 1 : 0;
        n_loads++;
    }
    /* Second pass: flip executable segments to R+X after the copy. */
    for (int i = 0; i < n_loads; i++) {
        if (!loads[i].is_x) continue;
        if (mprotect(loads[i].addr, loads[i].len, PROT_READ | PROT_EXEC) != 0) {
            snprintf(err, errlen, "mprotect RX: %s", strerror(errno));
            goto done;
        }
        exec_maps_used++;
    }
    if (exec_maps_used == 0) {
        snprintf(err, errlen, "no executable segments"); goto done;
    }

    /* Resolve BrotliDecoderStateMetablockBegin in .symtab (preferred;
     * it's what carries the internal brotli symbols for statically-
     * linked Node) or .dynsym (for stripped builds that kept the
     * public API visible). */
    Elf64_Shdr *sh = (Elf64_Shdr *)(elf + eh->e_shoff);
    uint64_t fn_va = 0;
    for (int i = 0; i < eh->e_shnum && !fn_va; i++) {
        if (sh[i].sh_type != SHT_SYMTAB && sh[i].sh_type != SHT_DYNSYM)
            continue;
        if (sh[i].sh_link >= eh->e_shnum) continue;
        Elf64_Sym *syms = (Elf64_Sym *)(elf + sh[i].sh_offset);
        const char *strs =
            (const char *)(elf + sh[sh[i].sh_link].sh_offset);
        uint64_t n = sh[i].sh_size / sizeof(Elf64_Sym);
        for (uint64_t k = 0; k < n; k++) {
            const char *nm = strs + syms[k].st_name;
            if (strcmp(nm, "BrotliDecoderStateMetablockBegin") == 0) {
                fn_va = syms[k].st_value;
                break;
            }
        }
    }
    if (!fn_va) {
        snprintf(err, errlen,
            "BrotliDecoderStateMetablockBegin not found");
        goto done;
    }

    /* Arm segfault handler, then call the function. */
    new_sa.sa_handler = on_segv;
    sigemptyset(&new_sa.sa_mask);
    new_sa.sa_flags = SA_NODEFER | SA_RESETHAND;
    sigaction(SIGSEGV, &new_sa, &prev_segv);
    sigaction(SIGBUS,  &new_sa, &prev_bus);

    uint64_t scratch[512];
    memset(scratch, 0, sizeof scratch);
    guarded_call_failed = 0;
    if (sigsetjmp(jmp_segv, 1) == 0) {
        void (*fn)(void *) = (void (*)(void *))(uintptr_t)fn_va;
        fn(scratch);
    }
    sigaction(SIGSEGV, &prev_segv, NULL);
    sigaction(SIGBUS,  &prev_bus,  NULL);

    if (guarded_call_failed) {
        snprintf(err, errlen,
            "segfault inside BrotliDecoderStateMetablockBegin "
            "(stack canary? TLS access?)");
        goto done;
    }

    /* Scan for the 13-uint64 fingerprint. */
    enum { N = sizeof(scratch) / sizeof(uint64_t) };
    for (size_t idx = 0; idx + 13 <= N; idx++) {
        if (scratch[idx + 0] == BL_CAP && scratch[idx + 1] == BL_CAP &&
            scratch[idx + 2] == BL_CAP &&
            scratch[idx + 4] == 1 && scratch[idx + 5] == 1 &&
            scratch[idx + 6] == 1 &&
            scratch[idx + 7] == 1 && scratch[idx + 8] == 0 &&
            scratch[idx + 9] == 1 && scratch[idx +10] == 0 &&
            scratch[idx +11] == 1 && scratch[idx +12] == 0)
        {
            out->block_length_offset    = (uint32_t)(idx * 8);
            out->num_block_types_offset = (uint32_t)(idx * 8 + 32);
            out->block_type_rb_offset   = (uint32_t)(idx * 8 + 56);
            /* state is the first field of BrotliDecoderStateStruct. */
            out->state_offset = 0;
            rc = 0;
            goto done;
        }
    }
    snprintf(err, errlen,
        "MetablockBegin ran but fingerprint not found in scratch; "
        "struct layout changed?");

done:
    if (rc != 0) {
        /* Not strictly necessary -- out is caller-owned -- but zero so
         * the caller can't accidentally use stale values after a
         * failed call. */
        memset(out, 0, sizeof(*out));
    }
    /* Unmap everything we created.  Leaving these mapped would
     * squat on real Node VAs forever, blocking any future dyn
     * derivation on a different binary at overlapping addresses. */
    for (int i = 0; i < n_maps; i++) munmap(map_addrs[i], map_lens[i]);
    if (elf != MAP_FAILED) munmap(elf, st.st_size);
    if (fd >= 0) close(fd);
    (void)loads; (void)exec_maps_used;
    return rc;
}
