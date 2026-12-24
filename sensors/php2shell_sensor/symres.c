/* symres.c -- resolve php_session_rfc1867_callback's file offset in libphp.so.
 *
 * Preference order:
 *   1. Direct ELF symbol lookup (works on unstripped builds; falls through on stripped)
 *   2. Dispatch-pointer read: php_rfc1867_callback is a GLOBAL exported variable
 *      (visible in .dynsym even after `strip --strip-unneeded`).  At runtime it
 *      holds the callback function's address (set at session MINIT).  We read
 *      it from any live apache worker's /proc/<pid>/mem and compute the file
 *      offset.
 *
 * Returns file offset on success, 0 on failure.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <libelf.h>
#include <gelf.h>

#include "symres.h"

/* Return file offset of `name` in ELF's .symtab OR .dynsym (searches both). */
static unsigned long find_symbol_offset(const char *path, const char *name,
                                         unsigned char *out_bind, unsigned char *out_type)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;

    elf_version(EV_CURRENT);
    Elf *e = elf_begin(fd, ELF_C_READ, NULL);
    if (!e) { close(fd); return 0; }

    unsigned long result = 0;
    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    while ((scn = elf_nextscn(e, scn)) && !result) {
        if (gelf_getshdr(scn, &shdr) != &shdr) continue;
        if (shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM) continue;

        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data) continue;
        size_t count = shdr.sh_size / shdr.sh_entsize;

        for (size_t i = 0; i < count; i++) {
            GElf_Sym sym;
            if (!gelf_getsym(data, i, &sym)) continue;
            const char *sname = elf_strptr(e, shdr.sh_link, sym.st_name);
            if (!sname) continue;
            if (!strcmp(sname, name)) {
                result = sym.st_value;
                if (out_bind) *out_bind = GELF_ST_BIND(sym.st_info);
                if (out_type) *out_type = GELF_ST_TYPE(sym.st_info);
                break;
            }
        }
    }
    elf_end(e);
    close(fd);
    return result;
}

/* For each PID with libphp mapped, return pid + mapping-base of this libphp.
 * `path` is the libphp path we care about.  Returns 0 if nothing found. */
static int find_libphp_mapping(const char *path, int *out_pid, unsigned long *out_base)
{
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *de;
    int found = 0;
    while ((de = readdir(d)) && !found) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        int pid = atoi(de->d_name);
        char mpath[64];
        snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
        FILE *f = fopen(mpath, "r");
        if (!f) continue;
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (!strstr(line, path)) continue;
            /* First mapping of this path */
            unsigned long base;
            if (sscanf(line, "%lx-", &base) == 1) {
                *out_pid = pid;
                *out_base = base;
                found = 1;
            }
            break;
        }
        fclose(f);
    }
    closedir(d);
    return found;
}

unsigned long resolve_callback_file_offset(const char *libphp_path)
{
    /* Path 1: direct ELF symbol lookup (works on unstripped) */
    unsigned char bind, type;
    unsigned long callback_off = find_symbol_offset(
        libphp_path, "php_session_rfc1867_callback", &bind, &type);
    if (callback_off && type == STT_FUNC) {
        fprintf(stderr, "symres: direct symbol → file offset 0x%lx\n", callback_off);
        return callback_off;
    }

    /* Path 2: dispatch-pointer read */
    unsigned long dispatch_off = find_symbol_offset(
        libphp_path, "php_rfc1867_callback", NULL, NULL);
    if (!dispatch_off) {
        fprintf(stderr, "symres: no php_rfc1867_callback dispatch variable in dynsym\n");
        return 0;
    }
    fprintf(stderr, "symres: dispatch var at file offset 0x%lx\n", dispatch_off);

    /* Find a live process with libphp mapped */
    int pid = 0;
    unsigned long base = 0;
    if (!find_libphp_mapping(libphp_path, &pid, &base)) {
        fprintf(stderr, "symres: no live process has %s mapped\n", libphp_path);
        return 0;
    }
    fprintf(stderr, "symres: reading dispatch value from pid=%d base=0x%lx\n", pid, base);

    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", pid);
    int fd = open(mem_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "symres: open %s: %s\n", mem_path, strerror(errno));
        return 0;
    }
    unsigned long ptr_value = 0;
    ssize_t n = pread(fd, &ptr_value, sizeof(ptr_value), base + dispatch_off);
    close(fd);
    if (n != sizeof(ptr_value)) {
        fprintf(stderr, "symres: pread dispatch failed: %s\n", strerror(errno));
        return 0;
    }
    if (!ptr_value) {
        fprintf(stderr, "symres: dispatch pointer is NULL (session extension not loaded?)\n");
        return 0;
    }
    unsigned long func_off = ptr_value - base;
    fprintf(stderr, "symres: dispatch resolved → file offset 0x%lx\n", func_off);
    return func_off;
}
