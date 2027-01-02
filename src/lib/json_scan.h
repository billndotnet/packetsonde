#ifndef PS_JSON_SCAN_H
#define PS_JSON_SCAN_H
#include <stddef.h>

/*
 * json_scan.h -- read values out of JSON text without building a tree.
 * String-aware and depth-aware: a key is found only at the top level of the
 * object given, never inside a string or a nested value. No allocation.
 * Every function tolerates truncated or malformed text (returns NULL / -1).
 */

/* `obj` points at (or at whitespace before) '{'. Returns a pointer to the
 * first character of the value of `key`, or NULL. */
const char *ps_jscan_key(const char *obj, const char *key);

/* One past the end of the value starting at `v`, or NULL if malformed. */
const char *ps_jscan_skip(const char *v);

/* `v` points at a string value: unescape into out. Returns its length, or
 * -1 (not a string, malformed, or does not fit). */
int ps_jscan_str(const char *v, char *out, size_t cap);
/* Number / boolean values. 0 on success, -1 otherwise. */
int ps_jscan_long(const char *v, long *out);
int ps_jscan_double(const char *v, double *out);
int ps_jscan_bool(const char *v, int *out);

/* `v` points at '['. First element, or NULL if empty / not an array. Then
 * the element after `elem`, or NULL at the end. */
const char *ps_jscan_first(const char *v);
const char *ps_jscan_next(const char *elem);

/* Shorthands on a top-level key. */
int ps_jscan_key_str(const char *obj, const char *key, char *out, size_t cap);
int ps_jscan_key_long(const char *obj, const char *key, long *out);
int ps_jscan_key_bool(const char *obj, const char *key, int *out);

#endif /* PS_JSON_SCAN_H */
