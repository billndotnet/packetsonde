/*
 * json_scan.c -- see json_scan.h.
 */

#include "json_scan.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define MAX_DEPTH 64

static const char *ws(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

/* `p` at the opening quote: one past the closing quote, or NULL. */
static const char *skip_string(const char *p)
{
    if (*p != '"') return NULL;
    for (p++; *p; p++) {
        if (*p == '\\') { if (!p[1]) return NULL; p++; continue; }
        if (*p == '"') return p + 1;
    }
    return NULL;
}

const char *ps_jscan_skip(const char *v)
{
    if (!v) return NULL;
    v = ws(v);
    if (*v == '"') return skip_string(v);
    if (*v == '{' || *v == '[') {
        int depth = 0;
        for (const char *p = v; *p; ) {
            if (*p == '"') { p = skip_string(p); if (!p) return NULL; continue; }
            if (*p == '{' || *p == '[') { if (++depth > MAX_DEPTH) return NULL; }
            else if (*p == '}' || *p == ']') { if (--depth == 0) return p + 1; }
            p++;
        }
        return NULL;
    }
    const char *p = v;
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
    return p == v ? NULL : p;
}

const char *ps_jscan_key(const char *obj, const char *key)
{
    if (!obj || !key) return NULL;
    const char *p = ws(obj);
    if (*p != '{') return NULL;
    const size_t klen = strlen(key);
    p = ws(p + 1);
    while (*p == '"') {
        const char *kend = skip_string(p);
        if (!kend) return NULL;
        const int match = (size_t)(kend - p) == klen + 2 && memcmp(p + 1, key, klen) == 0;
        p = ws(kend);
        if (*p != ':') return NULL;
        p = ws(p + 1);
        if (!*p) return NULL;
        if (match) return p;
        p = ps_jscan_skip(p);
        if (!p) return NULL;
        p = ws(p);
        if (*p != ',') return NULL;
        p = ws(p + 1);
    }
    return NULL;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int ps_jscan_str(const char *v, char *out, size_t cap)
{
    if (!v || !out || cap == 0 || *v != '"') return -1;
    size_t n = 0;
    for (const char *p = v + 1; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"') { out[n] = '\0'; return (int)n; }
        if (c == '\\') {
            p++;
            switch (*p) {
            case '"': c = '"'; break;   case '\\': c = '\\'; break; case '/': c = '/'; break;
            case 'n': c = '\n'; break;  case 'r': c = '\r'; break;  case 't': c = '\t'; break;
            case 'b': c = '\b'; break;  case 'f': c = '\f'; break;
            case 'u': {
                int cp = 0;
                for (int i = 1; i <= 4; i++) {
                    const int h = hexval(p[i]);
                    if (h < 0) return -1;
                    cp = cp * 16 + h;
                }
                p += 4;
                c = cp > 0 && cp < 0x80 ? (unsigned char)cp : '?';   /* non-ASCII: placeholder */
                break;
            }
            default: return -1;
            }
        }
        if (n + 1 >= cap) return -1;
        out[n++] = (char)c;
    }
    return -1;
}

int ps_jscan_long(const char *v, long *out)
{
    if (!v || !out || !(*v == '-' || (*v >= '0' && *v <= '9'))) return -1;
    char *end;
    errno = 0;
    const long n = strtol(v, &end, 10);
    if (end == v || errno != 0) return -1;
    if (*end == '.' || *end == 'e' || *end == 'E') return -1;
    *out = n;
    return 0;
}

int ps_jscan_double(const char *v, double *out)
{
    if (!v || !out || !(*v == '-' || (*v >= '0' && *v <= '9'))) return -1;
    char *end;
    const double d = strtod(v, &end);
    if (end == v) return -1;
    *out = d;
    return 0;
}

int ps_jscan_bool(const char *v, int *out)
{
    if (!v || !out) return -1;
    if (strncmp(v, "true", 4) == 0)  { *out = 1; return 0; }
    if (strncmp(v, "false", 5) == 0) { *out = 0; return 0; }
    return -1;
}

const char *ps_jscan_first(const char *v)
{
    if (!v || *v != '[') return NULL;
    v = ws(v + 1);
    return (*v && *v != ']') ? v : NULL;
}

const char *ps_jscan_next(const char *elem)
{
    const char *p = ps_jscan_skip(elem);
    if (!p) return NULL;
    p = ws(p);
    if (*p != ',') return NULL;
    p = ws(p + 1);
    return (*p && *p != ']') ? p : NULL;
}

int ps_jscan_key_str(const char *obj, const char *key, char *out, size_t cap)
{ return ps_jscan_str(ps_jscan_key(obj, key), out, cap); }
int ps_jscan_key_long(const char *obj, const char *key, long *out)
{ return ps_jscan_long(ps_jscan_key(obj, key), out); }
int ps_jscan_key_bool(const char *obj, const char *key, int *out)
{ return ps_jscan_bool(ps_jscan_key(obj, key), out); }
