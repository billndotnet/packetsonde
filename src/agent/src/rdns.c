#include "rdns.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define RDNS_CACHE_SIZE   1024
#define RDNS_QUEUE_SIZE   256
#define RDNS_POS_TTL_SEC  3600
#define RDNS_NEG_TTL_SEC  600
#define RDNS_ADDR_MAX     64
#define RDNS_NAME_MAX     256

enum { E_EMPTY = 0, E_PENDING, E_DONE };

struct rdns_entry {
    int     state;
    int     af;
    int     has_name;
    time_t  expires;
    char    addr[RDNS_ADDR_MAX];
    char    name[RDNS_NAME_MAX];
};

static struct rdns_entry g_cache[RDNS_CACHE_SIZE];
static struct { int af; char addr[RDNS_ADDR_MAX]; } g_queue[RDNS_QUEUE_SIZE];
static int g_q_head, g_q_len;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cv = PTHREAD_COND_INITIALIZER;
static int             g_thread_started;
static ps_rdns_resolver_fn g_resolver;

static int default_resolver(int af, const char *addr, char *out, size_t outlen)
{
    struct sockaddr_storage ss;
    socklen_t len;
    memset(&ss, 0, sizeof(ss));
    if (af == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        s6->sin6_family = AF_INET6;
        if (inet_pton(AF_INET6, addr, &s6->sin6_addr) != 1) return -1;
        len = sizeof(*s6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        if (inet_pton(AF_INET, addr, &s4->sin_addr) != 1) return -1;
        len = sizeof(*s4);
    }
    return getnameinfo((struct sockaddr *)&ss, len, out, (socklen_t)outlen,
                       NULL, 0, NI_NAMEREQD);
}

static void copy_numeric(const char *addr, char *out, size_t outlen)
{
    if (!outlen) return;
    strncpy(out, addr, outlen - 1);
    out[outlen - 1] = '\0';
}

static uint32_t hash_key(int af, const char *addr)
{
    uint32_t h = 2166136261u ^ (uint32_t)af;
    for (const char *p = addr; *p; p++) { h ^= (uint8_t)*p; h *= 16777619u; }
    return h;
}

/* Caller holds g_mu. Returns the slot for (af, addr): the existing entry if
 * cached, else the (possibly evicted) slot it hashes to. Direct-mapped. */
static struct rdns_entry *slot_for(int af, const char *addr)
{
    return &g_cache[hash_key(af, addr) % RDNS_CACHE_SIZE];
}

static void *resolver_thread(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&g_mu);
    for (;;) {
        while (g_q_len == 0) pthread_cond_wait(&g_cv, &g_mu);
        int  af = g_queue[g_q_head].af;
        char addr[RDNS_ADDR_MAX];
        memcpy(addr, g_queue[g_q_head].addr, sizeof(addr));
        g_q_head = (g_q_head + 1) % RDNS_QUEUE_SIZE;
        g_q_len--;
        ps_rdns_resolver_fn fn = g_resolver ? g_resolver : default_resolver;
        pthread_mutex_unlock(&g_mu);

        char name[RDNS_NAME_MAX];
        name[0] = '\0';
        int rc = fn(af, addr, name, sizeof(name));

        pthread_mutex_lock(&g_mu);
        struct rdns_entry *e = slot_for(af, addr);
        /* Only fill the slot if it still belongs to this address (it may
         * have been evicted or reset while we were resolving). */
        if (e->state == E_PENDING && e->af == af && strcmp(e->addr, addr) == 0) {
            e->state    = E_DONE;
            e->has_name = (rc == 0 && name[0] != '\0');
            if (e->has_name) {
                strncpy(e->name, name, sizeof(e->name) - 1);
                e->name[sizeof(e->name) - 1] = '\0';
            }
            e->expires = time(NULL) + (e->has_name ? RDNS_POS_TTL_SEC : RDNS_NEG_TTL_SEC);
        }
    }
    return NULL;
}

static int mode_from_env(void)
{
    const char *m = getenv("PS_TRACEROUTE_RDNS");
    if (!m || !*m || strcmp(m, "async") == 0) return 0;
    if (strcmp(m, "off") == 0) return 1;
    if (strcmp(m, "sync") == 0) return 2;
    return 0;
}

int ps_rdns_lookup(int af, const char *addr, char *out, size_t outlen)
{
    if (!addr || !*addr || strlen(addr) >= RDNS_ADDR_MAX) {
        copy_numeric(addr ? addr : "", out, outlen);
        return 0;
    }

    int mode = mode_from_env();
    if (mode == 1) { copy_numeric(addr, out, outlen); return 0; }
    if (mode == 2) {
        ps_rdns_resolver_fn fn = g_resolver ? g_resolver : default_resolver;
        if (fn(af, addr, out, outlen) == 0 && out[0]) return 1;
        copy_numeric(addr, out, outlen);
        return 0;
    }

    int result = 0;
    pthread_mutex_lock(&g_mu);
    struct rdns_entry *e = slot_for(af, addr);
    int same = (e->state != E_EMPTY && e->af == af && strcmp(e->addr, addr) == 0);
    time_t now = time(NULL);

    if (same && e->state == E_DONE && now < e->expires) {
        if (e->has_name) { copy_numeric(e->name, out, outlen); result = 1; }
        else             { copy_numeric(addr, out, outlen); }
    } else if (same && e->state == E_PENDING) {
        copy_numeric(addr, out, outlen);
    } else {
        /* Miss or expired: (re)claim the slot and queue a lookup. */
        copy_numeric(addr, out, outlen);
        if (g_q_len < RDNS_QUEUE_SIZE) {
            memset(e, 0, sizeof(*e));
            e->state = E_PENDING;
            e->af    = af;
            strncpy(e->addr, addr, sizeof(e->addr) - 1);
            int tail = (g_q_head + g_q_len) % RDNS_QUEUE_SIZE;
            g_queue[tail].af = af;
            memcpy(g_queue[tail].addr, e->addr, sizeof(g_queue[tail].addr));
            g_q_len++;
            if (!g_thread_started) {
                pthread_t t;
                pthread_attr_t at;
                pthread_attr_init(&at);
                pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
                if (pthread_create(&t, &at, resolver_thread, NULL) == 0)
                    g_thread_started = 1;
                pthread_attr_destroy(&at);
            }
            pthread_cond_signal(&g_cv);
        }
        /* Queue full: just return numeric; a later call will retry. */
    }
    pthread_mutex_unlock(&g_mu);
    return result;
}

void ps_rdns_set_resolver(ps_rdns_resolver_fn fn)
{
    pthread_mutex_lock(&g_mu);
    g_resolver = fn;
    pthread_mutex_unlock(&g_mu);
}

void ps_rdns_reset(void)
{
    pthread_mutex_lock(&g_mu);
    memset(g_cache, 0, sizeof(g_cache));
    g_q_head = g_q_len = 0;
    pthread_mutex_unlock(&g_mu);
}
