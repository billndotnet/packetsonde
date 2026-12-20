/*
 * traceroute_fail.h -- shared failure completion for traceroute requests.
 *
 * A request that cannot run (the module that claimed it failed to start it,
 * no module supports the method, the destination is missing) must still end
 * on the standard channel. Otherwise the client waits forever for a
 * traceroute.complete that never comes.
 *
 * Payload matches the normal completion plus an "error" string:
 *   {"job_id":..,"destination":..,"reached_destination":false,
 *    "hop_count":0,"reason":"error","error":"<what>"}
 */
#ifndef PS_TRACEROUTE_FAIL_H
#define PS_TRACEROUTE_FAIL_H

#include <string.h>
#include "packetsonde/module_api.h"
#include "json.h"

/* Worst case: a 255-byte destination plus a 63-byte job id where every byte is
 * a control character (6 bytes each once JSON-escaped), about 2 KB. */
#define PS_TR_FAILURE_BUF 4096

/* Build the failure payload into buf. Returns its length, or 0 if buf is too
 * small (never a truncated payload). */
static inline int ps_tr_build_failure(char *buf, size_t cap, const char *job_id,
                                      const char *destination, const char *error)
{
    struct ps_json j;
    ps_json_init(&j, buf, cap);
    ps_json_object_begin(&j);
    ps_json_key_string(&j, "job_id",              job_id ? job_id : "");
    ps_json_key_string(&j, "destination",         destination ? destination : "");
    ps_json_key_bool  (&j, "reached_destination", 0);
    ps_json_key_int   (&j, "hop_count",           0);
    ps_json_key_string(&j, "reason",              "error");
    ps_json_key_string(&j, "error",               error ? error : "");
    ps_json_object_end(&j);
    int n = ps_json_finish(&j);
    return n > 0 ? n : 0;
}

static inline void ps_tr_publish_failure(ps_module_ctx_t *ctx, const struct ps_job *job,
                                         const char *error)
{
    if (!ctx || !ctx->publish || !job) return;
    char buf[PS_TR_FAILURE_BUF];
    int n = ps_tr_build_failure(buf, sizeof(buf), job->job_id, job->destination, error);
    if (n > 0) ctx->publish(ctx, "traceroute.complete", buf, (uint32_t)n);
}

/* Which module runs a traceroute.request method? NULL if none does. An absent
 * or empty method means plain icmp. Names are exact: the modules compare with
 * strcmp. Keep in step with each module's on_job method check. */
static inline const char *ps_tr_method_module(const char *method)
{
    if (!method || !*method) return "icmp_traceroute";
    static const char *const icmp[] = { "icmp", "icmp4", "icmp6", "paris", "paris4", "paris6" };
    for (size_t i = 0; i < sizeof(icmp) / sizeof(icmp[0]); i++)
        if (strcmp(method, icmp[i]) == 0) return "icmp_traceroute";
    if (strcmp(method, "tcp")    == 0) return "tcp_traceroute";
    if (strcmp(method, "udp")    == 0) return "udp_traceroute";
    if (strcmp(method, "dublin") == 0) return "dublin_traceroute";
    return NULL;
}

#endif /* PS_TRACEROUTE_FAIL_H */
