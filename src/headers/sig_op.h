/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Functions to handle signal manipulation */

#ifndef SIG_H
#define SIG_H

void HandleSIG(int sig);
void HandleSIGPIPE(int sig);
void HandleExit();

/* Start signal manipulation */
void StartSIG(const char *process_name) __attribute__((nonnull));

/* Start signal manipulation -- function as an argument */
void StartSIG2(const char *process_name, void (*func)(int)) __attribute__((nonnull));

/* Make HandleSIG() only signal a thread that ends the process outside signal context.
 * Call it after StartSIG() and after goDaemon(): threads don't survive its fork. */
void StartSIGShutdownThread();

/* Callback run by the shutdown thread before the process ends. The atexit handlers are skipped on that path, so it must cover their work. */
void SetSIGShutdownFunc(void (*func)(void));

/* Seconds the callback of SetSIGShutdownFunc() gets. If it is still running then, the process exits without waiting
 * for it, the way it would have after the callback. 0, the default, is no limit. */
void SetSIGShutdownTimeLimit(unsigned int seconds);

/* Whether HandleSIG() got a termination signal for the shutdown thread, so the process is about to end.
 * Set in the handler, before a call the signal interrupts (EINTR) returns. */
bool SIGShutdownRequested(void);

#endif /* SIG_H */
