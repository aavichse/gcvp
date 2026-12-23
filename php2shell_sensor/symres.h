#ifndef SYMRES_H
#define SYMRES_H
/* Returns file offset of php_session_rfc1867_callback, 0 if not resolvable. */
unsigned long resolve_callback_file_offset(const char *libphp_path);
#endif
