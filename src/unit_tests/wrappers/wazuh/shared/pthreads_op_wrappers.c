/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "pthreads_op_wrappers.h"
#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>
#include <cmocka.h>

void * (*__wrap_CreateThread_last_function)(void *) = NULL;
void *__wrap_CreateThread_last_data = NULL;

int __wrap_CreateThread(void * (*function_pointer)(void *), void *data) {
    __wrap_CreateThread_last_function = function_pointer;
    __wrap_CreateThread_last_data = data;
    return 1;
}
