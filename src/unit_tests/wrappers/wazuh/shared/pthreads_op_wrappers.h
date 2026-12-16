/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */


#ifndef PTHREADS_OP_WRAPPERS_H
#define PTHREADS_OP_WRAPPERS_H

/* The last thread asked for, which the wrapper never starts: a test can run
 * it itself, or free what it was handed. */
extern void * (*__wrap_CreateThread_last_function)(void *);
extern void *__wrap_CreateThread_last_data;

int __wrap_CreateThread(void * (*function_pointer)(void *), void *data);

#endif
