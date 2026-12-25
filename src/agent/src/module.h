#ifndef PS_MODULE_H
#define PS_MODULE_H

#include <packetsonde/module_api.h>

#define PS_MAX_MODULES 32

struct ps_module_instance {
    const ps_module_t  *module;
    ps_module_ctx_t     ctx;
    int                 enabled;
    uint64_t            event_count;
};

#define PS_REG_MAX_HANDLES 16   /* pcap handle ids are privileged-worker slot indices */

struct ps_module_registry {
    struct ps_module_instance instances[PS_MAX_MODULES];
    int count;
    /* pcap handle -> sole recipient of its packets (NULL = shared capture). */
    const ps_module_t *exclusive[PS_REG_MAX_HANDLES];
};

void ps_module_registry_init(struct ps_module_registry *reg);
int  ps_module_registry_add(struct ps_module_registry *reg, const ps_module_t *mod);
const ps_module_t *ps_module_registry_find(const struct ps_module_registry *reg, const char *name);

void ps_module_registry_init_all(struct ps_module_registry *reg);
void ps_module_registry_shutdown_all(struct ps_module_registry *reg);
void ps_module_registry_tick_all(struct ps_module_registry *reg, uint64_t now_usec);

/* The discovery.control "list" reply: {"modules":[{"name":..,"enabled":..},..]}
 * for every passive module, written into buf (cap bytes, NUL-terminated).
 * Bounded: entries that do not fit are left out whole and the reply then
 * carries "truncated":true, so it is always complete JSON. Returns the length
 * written, or -1 if cap cannot hold even the empty reply. */
int ps_module_registry_passive_list_json(const struct ps_module_registry *reg,
                                         char *buf, size_t cap);

/* Make a pcap handle one module's alone (mod != NULL) or shared again (NULL).
 * Out-of-range handle ids are ignored. */
void ps_module_registry_set_exclusive(struct ps_module_registry *reg, int handle_id,
                                      const ps_module_t *mod);

void ps_module_registry_dispatch_packet(struct ps_module_registry *reg,
                                         const uint8_t *pkt, uint32_t len,
                                         uint64_t ts_usec, int handle_id);
void ps_module_registry_dispatch_response(struct ps_module_registry *reg,
                                           const uint8_t *pkt, uint32_t len,
                                           uint64_t ts_usec, int socket_id);

#endif
