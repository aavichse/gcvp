#ifndef SYMRES_H
#define SYMRES_H
/* Returns file offset of BrotliDecoderDecompressStream inside a Node binary,
 * 0 if not resolvable.  The symbol is exported in .dynsym on vanilla Node
 * (apt nodesource, official nodejs.org, Budibase bundle), so a direct ELF
 * lookup suffices -- no dispatch-pointer fallback needed. */
unsigned long resolve_brotli_decompress_stream_offset(const char *node_path);
#endif
