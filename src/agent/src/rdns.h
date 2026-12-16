#ifndef PS_RDNS_H
#define PS_RDNS_H

#include <stddef.h>

/*
 * Non-blocking reverse DNS for traceroute hop names (review H4).
 *
 * getnameinfo() on the single-threaded event loop could block for seconds per
 * hop (slow resolver, lame PTR zone), stalling every concurrent trace: replies
 * queued in the priv pipe went unread, windows timed out as silent and RTTs
 * were inflated. Lookups now run on one background thread with a cache.
 *
 * ps_rdns_lookup() never blocks in the default "async" mode:
 *   returns 1 -> out holds the cached PTR name
 *   returns 0 -> no name (yet): out holds the numeric address (the same
 *                fallback the modules always used on lookup failure) and a
 *                lookup is queued, so later hops/traces get the name.
 *
 * Mode from env PS_TRACEROUTE_RDNS:
 *   "async" (default)  background resolver + cache
 *   "off"              never resolve; out = numeric address
 *   "sync"             legacy blocking getnameinfo on the caller's thread
 */
int ps_rdns_lookup(int af, const char *addr, char *out, size_t outlen);

/* Test hooks. The resolver has getnameinfo-like semantics: return 0 and fill
 * out with a name, or non-zero for "no name". NULL restores getnameinfo. */
typedef int (*ps_rdns_resolver_fn)(int af, const char *addr, char *out, size_t outlen);
void ps_rdns_set_resolver(ps_rdns_resolver_fn fn);
/* Drop all cached entries and pending work (tests). */
void ps_rdns_reset(void);

#endif
