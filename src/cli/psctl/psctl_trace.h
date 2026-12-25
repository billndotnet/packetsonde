/*
 * psctl_trace.h -- read the outcome of a traceroute.complete payload.
 */
#ifndef PSCTL_TRACE_H
#define PSCTL_TRACE_H

#include <stdio.h>
#include <string.h>

/* If the completion is a failure ("reason":"error"), copy its "error" cause
 * (or "unknown") into out and return 1. Any other completion returns 0. */
static inline int psctl_trace_error(const char *payload, char *out, size_t cap)
{
    if (!payload || !out || cap == 0) return 0;
    out[0] = '\0';
    if (!strstr(payload, "\"reason\":\"error\"")) return 0;
    const char *p = strstr(payload, "\"error\":\"");
    if (!p) { snprintf(out, cap, "unknown"); return 1; }
    p += 9;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) out[i++] = *p++;
    out[i] = '\0';
    if (i == 0) snprintf(out, cap, "unknown");
    return 1;
}

#endif
