/* symres.c -- resolve BrotliDecoderDecompressStream's file offset in a
 * Node binary.
 *
 * Node statically links Brotli as deps/brotli, but exports the public
 * Brotli API symbols in .dynsym on every build we have checked (apt/
 * nodesource 20.x, official nodejs.org 24.x, Budibase Alpine 22.x).  A
 * direct ELF symbol lookup covers all of them.  If a future build ships
 * with Brotli symbols stripped, add a per-build-offset fallback here.
 *
 * Returns file offset on success, 0 on failure.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <libelf.h>
#include <gelf.h>

#include "symres.h"

static unsigned long find_symbol_offset(const char *path, const char *name)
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
            if (GELF_ST_TYPE(sym.st_info) != STT_FUNC) continue;
            if (!strcmp(sname, name)) {
                result = sym.st_value;
                break;
            }
        }
    }
    elf_end(e);
    close(fd);
    return result;
}

unsigned long resolve_brotli_decompress_stream_offset(const char *node_path)
{
    unsigned long off = find_symbol_offset(node_path,
                                           "BrotliDecoderDecompressStream");
    if (off) {
        fprintf(stderr,
                "node2shell_sensor: BrotliDecoderDecompressStream @ "
                "file offset 0x%lx in %s\n", off, node_path);
    } else {
        fprintf(stderr,
                "node2shell_sensor: BrotliDecoderDecompressStream not found "
                "in %s (symbol stripped? see PLAN.md §10.1)\n", node_path);
    }
    return off;
}
