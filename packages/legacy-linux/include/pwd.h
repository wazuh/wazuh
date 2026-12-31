#include_next <pwd.h>

#ifndef LEGACY_PWD_H
#define LEGACY_PWD_H

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif
int getpwent_r(struct passwd* pwd, char* buf, size_t size, struct passwd** result);
int fgetpwent_r(FILE* stream, struct passwd* pwd, char* buf, size_t size, struct passwd** result);
#ifdef __cplusplus
}
#endif
#endif
