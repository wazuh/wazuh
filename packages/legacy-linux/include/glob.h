#include_next <glob.h>

/* musl does not expand braces. Only the configuration of rpm uses them, and the agent just reads the RPM database. */
#ifndef GLOB_BRACE
#define GLOB_BRACE 0
#endif
