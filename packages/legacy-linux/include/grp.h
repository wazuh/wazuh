#include_next <grp.h>

#ifndef LEGACY_GRP_H
#define LEGACY_GRP_H

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif
int getgrent_r(struct group* grp, char* buf, size_t size, struct group** result);
int fgetgrent_r(FILE* stream, struct group* grp, char* buf, size_t size, struct group** result);
#ifdef __cplusplus
}
#endif
#endif
