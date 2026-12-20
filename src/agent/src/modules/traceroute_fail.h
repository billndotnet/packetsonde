/*
 * traceroute_fail.h -- shared failure completion for the traceroute modules.
 *
 * A module that claims a traceroute.request but cannot start it (DNS failure,
 * no free slot, missing socket, unsupported family) must still end the job on
 * the standard channel. Otherwise the client waits forever for a
 * traceroute.complete that never comes.
 *
 * Payload matches the normal completion plus an "error" string:
 *   {"job_id":..,"destination":..,"reached_destination":false,
 *    "hop_count":0,"reason":"error","error":"<what>"}
 */
#ifndef PS_TRACEROUTE_FAIL_H
#define PS_TRACEROUTE_FAIL_H

#include "packetsonde/module_api.h"
#include "json.h"

static inline void ps_tr_publish_failure(ps_module_ctx_t *ctx, const struct ps_job *job,
                                         const char *error)
{
    if (!ctx || !ctx->publish || !job) return;
    /* Worst case: a 255-byte destination plus a 63-byte job id where every
     * byte is a control character (6 bytes each once JSON-escaped), ~2 KB. */
    char buf[4096];
    struct ps_json j;
    ps_json_init(&j, buf, sizeof(buf));
    ps_json_object_begin(&j);
    ps_json_key_string(&j, "job_id",              job->job_id);
    ps_json_key_string(&j, "destination",         job->destination);
    ps_json_key_bool  (&j, "reached_destination", 0);
    ps_json_key_int   (&j, "hop_count",           0);
    ps_json_key_string(&j, "reason",              "error");
    ps_json_key_string(&j, "error",               error);
    ps_json_object_end(&j);
    if (ps_json_finish(&j) > 0)
        ctx->publish(ctx, "traceroute.complete", buf, (uint32_t)j.len);
}

#endif /* PS_TRACEROUTE_FAIL_H */
