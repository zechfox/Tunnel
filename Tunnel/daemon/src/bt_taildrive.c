/*
 * bt_taildrive - see bt_taildrive.h. Taildrive's WebDAV (RFC 4918) server, shares, and the local
 * 100.100.100.100:8080 view. Everything is single-threaded and non-blocking on the daemon's poll.
 */

#define _GNU_SOURCE

#include "bt_taildrive.h"
#include "bt_log.h"
#include "bt_taildrop.h"
#include "ts_netmap.h"
#include "wg_crypto.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define SEC                 1000000000ULL
#define TD_VERBOSE          0

/* --------------------------------------------------------------------- limits and shapes */

#define CONNS_MAX           8           /* peer API HTTP + local quad100 TCP at once */
#define IN_CAP              (32 * 1024)
#define OUT_CAP             (64 * 1024)
#define PROXY_OUT_CAP       (64 * 1024)
#define BODY_MEM_MAX        (64 * 1024)     /* PROPPATCH/LOCK bodies kept; GET/PUT stream */
#define PROPFIND_MAX        (4 * 1024 * 1024)
#define REQ_HEAD_MAX        16384
#define RAW_HEADERS_MAX     8192
#define TD_MSS              1200
#define TD_RTO_NS           (250ULL * 1000000)
#define TD_RTO_MAX          8
#define TD_SEND_MAX         4           /* outgoing Taildrop PUTs at once */
#define TD_SEND_TIMEOUT_NS  (120ULL * SEC)
#define TD_CHUNK_MAX        1024

typedef struct {
    char    method[16];
    char    target[1024];
    char    path[1024];                 /* URL-decoded path, without query */
    char    host[256];
    char    destination[1024];
    char    content_type[128];
    char    range[128];
    char    if_hdr[1024];
    char    lock_token[128];
    char    depth[16];
    char    overwrite[8];
    long long content_length;           /* -1: absent */
    int     chunked;
    int     expect_continue;
    char    headers[RAW_HEADERS_MAX];   /* raw header lines as received (for the proxy) */
    size_t  headers_len;
    size_t  head_len;
} http_req;

enum { RB_NONE = 0, RB_MEM, RB_FILE };
enum { BK_NONE = 0, BK_DISCARD, BK_MEM, BK_PUT, BK_PROXY, BK_TD };
enum { PS_NONE = 0, PS_CONNECT, PS_SEND, PS_READ, PS_PROP_BUF };
enum { TS_FREE = 0, TS_SYN_RCVD, TS_ESTABLISHED, TS_FIN_WAIT, TS_CLOSE_WAIT, TS_CLOSING };

typedef struct td_conn {
    int           used, kind;           /* 1 server fd, 2 local quad100 TCP */
    int           fd;                   /* server socket; -1 for local */
    int           src_family, local_family;
    uint8_t       src_addr[16], local_addr[16];
    uint16_t      peer_port;

    /* HTTP input */
    char          in[IN_CAP];
    size_t        in_len;
    int           head_done;
    http_req      req;
    int           body_mode;
    size_t        body_left;
    char*         body;
    size_t        body_len, body_cap;
    int           put_fd;
    int           put_existed;
    char          put_dst[BT_DRIVE_PATH_MAX * 2 + 64];
    char          put_tmp[BT_DRIVE_PATH_MAX * 2 + 96];
    int           req_complete;
    /* Taildrop: PUT /v0/put/<name>, streamed into td_recv (known length or chunked). */
    int           is_taildrop;
    bt_taildrop_recv td_recv;
    int           td_chunked;
    int           td_chunk_state;       /* 0 size line, 1 data, 2 CRLF after data, 3 trailers */
    size_t        td_chunk_left;
    char          peer_name[TS_NODE_NAME_MAX + 1];
    char          share[BT_DRIVE_NAME_MAX + 1];
    char          rel[BT_DRIVE_PATH_MAX + 64];
    int           perm;
    int           is_drive_root;
    int           local_proxy;          /* local connection sent to a peer */
    int           local_virtual;        /* 1 root, 2 domain: answered locally */
    char          local_domain[256];
    char          local_peer[256];

    /* HTTP response producer */
    int           resp_started;
    int           resp_done;
    int           resp_body;
    char*         resp_mem;
    size_t        resp_mem_len, resp_mem_off;
    int           resp_file;
    uint64_t      resp_file_left;
    int           close_after;
    int           failed;

    /* output stream: from `out`; `out_off` bytes sent (server: to fd; local: in TCP sequence) */
    char*         out;
    size_t        out_len, out_off;

    /* local proxy (for local quad100 connections) */
    int           proxy_fd;
    int           proxy_state;
    char*         pout;
    size_t        pout_len, pout_off;
    char*         presp;
    size_t        presp_len, presp_cap;
    int           proxy_req_done;
    int           proxy_rewrite;
    int           proxy_status;
    char          proxy_prefix[512];

    /* local TCP endpoint */
    int           tcp_state;
    uint32_t      snd_una, snd_nxt, rcv_nxt, syn_seq;
    int           our_fin, peer_fin, ack_pending, fin_sent;
    uint32_t      fin_seq;
    uint16_t      peer_wnd, peer_mss;
    int           retries;
    uint64_t      rto_at;
    uint64_t      last_activity;
} td_conn;

typedef struct td_listener {
    int fd;
    int family;
    uint16_t port;
} td_listener;

typedef struct td_send {
    int      used;
    int      fd;                        /* -1 when none */
    int      state;                     /* 0 connecting, 1 sending, 2 reading response */
    int      file_fd;                   /* -1 when none */
    char     peer[TS_NODE_NAME_MAX + 1];
    char     name[BT_TAILDROP_NAME_MAX + 1];
    char     path[BT_TAILDROP_DIR_MAX + BT_TAILDROP_NAME_MAX + 64];
    char     err[96];
    char     hdr[2048];
    size_t   hdr_len, hdr_off;
    uint64_t file_size, file_left;
    char     buf[8192];
    size_t   buf_len, buf_off;
    char     resp[1024];
    size_t   resp_len;
    int      status;
    uint64_t last_activity;
} td_send;

struct bt_drive {
    bt_store*      store;
    char           id[BT_ID_LEN + 1];
    char           tag[32];
    bt_drive_io_hooks io;
    const ts_netmap* nm;
    bt_taildrop_cfg td_cfg;

    bt_drive_share shares[BT_DRIVE_SHARES_MAX];
    size_t         n_shares;

    td_listener    l4, l6;
    td_conn        conns[CONNS_MAX];
    td_send        sends[TD_SEND_MAX];
    uint16_t       seq_id;
};

/* --------------------------------------------------------------------- small helpers */

static int ci_equal(const char* a, const char* b)
{
    while (*a && *b) {
        int ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
        if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
        if (ca != cb) return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int ci_prefix(const char* s, const char* pfx)
{
    while (*pfx) {
        int ca = (unsigned char)*s++, cb = (unsigned char)*pfx++;
        if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
        if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
        if (ca != cb) return 0;
    }
    return 1;
}

static size_t b_append(char* dst, size_t cap, size_t len, const char* s, size_t n)
{
    if (len >= cap) return len;
    if (n > cap - 1 - len) n = cap - 1 - len;
    memcpy(dst + len, s, n);
    dst[len + n] = '\0';
    return len + n;
}

static size_t b_puts(char* dst, size_t cap, size_t len, const char* s)
{
    return b_append(dst, cap, len, s, strlen(s));
}

typedef struct {
    char*  p;
    size_t len, cap;
    int    failed;
} sbuf;

static void sb_init(sbuf* b)
{
    b->p = NULL;
    b->len = b->cap = 0;
    b->failed = 0;
}

static void sb_free(sbuf* b)
{
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
}

static void sb_need(sbuf* b, size_t extra)
{
    size_t ncap;
    char* np;
    if (b->failed) return;
    if (b->len + extra + 1 <= b->cap) return;
    ncap = b->cap ? b->cap : 1024;
    while (ncap < b->len + extra + 1) ncap *= 2;
    np = (char*)realloc(b->p, ncap);
    if (!np) {
        b->failed = 1;
        return;
    }
    b->p = np;
    b->cap = ncap;
}

static void sb_mem(sbuf* b, const char* s, size_t n)
{
    sb_need(b, n);
    if (b->failed) return;
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void sb_puts(sbuf* b, const char* s)
{
    sb_mem(b, s, strlen(s));
}

static void sb_printf(sbuf* b, const char* fmt, ...)
{
    char tmp[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        b->failed = 1;
        return;
    }
    if ((size_t)n < sizeof(tmp)) {
        sb_mem(b, tmp, (size_t)n);
        return;
    }
    sb_need(b, (size_t)n);
    if (b->failed) return;
    va_start(ap, fmt);
    vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}

/* --------------------------------------------------------------------- shares on disk */

int bt_drive_name_normalize(const char* in, char* out, size_t cap)
{
    size_t i = 0, j = 0;
    const char* s = in;
    const char* e;

    if (!in || !out || !cap) return 0;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\n' || e[-1] == '\r')) e--;
    for (; s < e; s++) {
        unsigned char c = (unsigned char)*s;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == ' ' ||
              c == '(' || c == ')'))
            return 0;
        if (j + 1 >= cap || j >= BT_DRIVE_NAME_MAX) return 0;
        out[j++] = (char)c;
        i++;
    }
    (void)i;
    if (!j) return 0;
    out[j] = '\0';
    return 1;
}

static int path_text_ok(const char* p)
{
    size_t i, n;
    if (!p) return 0;
    n = strlen(p);
    if (!n || n > BT_DRIVE_PATH_MAX) return 0;
    for (i = 0; i < n; i++)
        if ((unsigned char)p[i] < 0x20 || p[i] == 0x7f) return 0;
    return 1;
}

/* bt_store's own file names are [a-z_] only: a profile id's 8 hex nibbles become 8 letters. */
static void drive_file_key(const char* id, char* out, size_t cap)
{
    size_t i, o = 0;
    if (cap < 15) {
        if (cap) out[0] = '\0';
        return;
    }
    memcpy(out, "drive_", 6);
    o = 6;
    for (i = 0; i < BT_ID_LEN && id[i]; i++) {
        char c = id[i];
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : 0;
        out[o++] = (char)('a' + v);
    }
    out[o] = '\0';
}

int bt_drive_shares_load(bt_store* s, const char* id, bt_drive_share* out, size_t cap, size_t* n)
{
    char key[32];
    char* text;
    size_t len, i;
    static bt_block b;
    int ok = 1;

    *n = 0;
    if (!s || !bt_id_valid(id)) return 0;
    drive_file_key(id, key, sizeof(key));
    text = bt_store_get(s, key, &len);
    if (!text) return 1;
    if (!bt_block_parse(&b, text, len, NULL, 0) || b.n < 1 || !bt_block_kind(&b) ||
        strcmp(bt_block_kind(&b), "drive") != 0 || strcmp(b.kv[0].val, "1") != 0) {
        free(text);
        return 0;
    }
    for (i = bt_find(&b, "share", 0); i < b.n; i = bt_find(&b, "share", i + 1)) {
        const char* v = b.kv[i].val;
        const char* tab = strchr(v, '\t');
        char name[BT_DRIVE_NAME_MAX + 1];
        if (!tab || tab - v > BT_DRIVE_NAME_MAX) {
            ok = 0;
            continue;
        }
        memcpy(name, v, (size_t)(tab - v));
        name[tab - v] = '\0';
        if (!path_text_ok(tab + 1)) {
            ok = 0;
            continue;
        }
        if (*n < cap) {
            memset(&out[*n], 0, sizeof(out[*n]));
            snprintf(out[*n].name, sizeof(out[*n].name), "%s", name);
            snprintf(out[*n].path, sizeof(out[*n].path), "%s", tab + 1);
        }
        (*n)++;
    }
    free(text);
    if (*n > cap) {
        *n = cap;
        ok = 0;
    }
    return ok;
}

int bt_drive_shares_clear(bt_store* s, const char* id)
{
    char key[32];
    if (!s || !bt_id_valid(id)) return 0;
    drive_file_key(id, key, sizeof(key));
    return bt_store_remove(s, key);
}

static int shares_save(bt_store* s, const char* id, const bt_drive_share* list, size_t n)
{
    char data[BT_DRIVE_SHARES_MAX * (BT_DRIVE_NAME_MAX + BT_DRIVE_PATH_MAX + 32) + 64];
    char key[32];
    bt_writer w;
    size_t i;

    drive_file_key(id, key, sizeof(key));
    bt_writer_init(&w, data, sizeof(data));
    bt_put(&w, "drive", "1");
    for (i = 0; i < n; i++) {
        char line[BT_DRIVE_NAME_MAX + BT_DRIVE_PATH_MAX + 4];
        snprintf(line, sizeof(line), "%s\t%s", list[i].name, list[i].path);
        bt_put(&w, "share", line);
    }
    if (w.failed) return 0;
    return bt_store_put(s, key, data, w.len);
}

int bt_drive_share_add(bt_store* s, const char* id, const char* name, const char* path,
                       char* norm, size_t normcap, char* err, size_t errlen)
{
    bt_drive_share list[BT_DRIVE_SHARES_MAX];
    char resolved[PATH_MAX];
    struct stat st;
    size_t n = 0, i;
    char nm[BT_DRIVE_NAME_MAX + 1];
    int replaced = 0, ok = 0;

    if (err && errlen) err[0] = '\0';
    if (!bt_id_valid(id)) {
        snprintf(err, errlen, "no such profile");
        return 0;
    }
    if (!bt_drive_name_normalize(name, nm, sizeof(nm))) {
        snprintf(err, errlen, "share name may only contain a-z, 0-9, _, ( ), space (1-%d)", BT_DRIVE_NAME_MAX);
        return 0;
    }
    if (!path || !path[0] || strlen(path) >= BT_DRIVE_PATH_MAX) {
        snprintf(err, errlen, "path is missing or too long");
        return 0;
    }
    if (!realpath(path, resolved)) {
        snprintf(err, errlen, "%s: %s", path, strerror(errno));
        return 0;
    }
    if (!path_text_ok(resolved)) {
        snprintf(err, errlen, "path holds control characters or is too long");
        return 0;
    }
    if (stat(resolved, &st) < 0 || !S_ISDIR(st.st_mode)) {
        snprintf(err, errlen, "%s is not a directory", resolved);
        return 0;
    }
    if (!bt_drive_shares_load(s, id, list, BT_DRIVE_SHARES_MAX, &n)) {
        snprintf(err, errlen, "the shares file cannot be read");
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (strcmp(list[i].name, nm) == 0) {
            snprintf(list[i].path, sizeof(list[i].path), "%s", resolved);
            replaced = 1;
            break;
        }
    }
    if (!replaced) {
        if (n == BT_DRIVE_SHARES_MAX) {
            snprintf(err, errlen, "too many shares (%d)", BT_DRIVE_SHARES_MAX);
            return 0;
        }
        memset(&list[n], 0, sizeof(list[n]));
        snprintf(list[n].name, sizeof(list[n].name), "%s", nm);
        snprintf(list[n].path, sizeof(list[n].path), "%s", resolved);
        n++;
    }
    ok = shares_save(s, id, list, n);
    if (!ok) snprintf(err, errlen, "cannot save shares: %s", strerror(errno));
    if (ok && norm && normcap) snprintf(norm, normcap, "%s", nm);
    return ok;
}

int bt_drive_share_remove(bt_store* s, const char* id, const char* name, char* err, size_t errlen)
{
    bt_drive_share list[BT_DRIVE_SHARES_MAX];
    char nm[BT_DRIVE_NAME_MAX + 1];
    size_t n = 0, i, j = 0;
    int found = 0;

    if (err && errlen) err[0] = '\0';
    if (!bt_id_valid(id)) {
        snprintf(err, errlen, "no such profile");
        return 0;
    }
    if (!bt_drive_name_normalize(name, nm, sizeof(nm))) {
        snprintf(err, errlen, "invalid share name");
        return 0;
    }
    if (!bt_drive_shares_load(s, id, list, BT_DRIVE_SHARES_MAX, &n)) {
        snprintf(err, errlen, "the shares file cannot be read");
        return 0;
    }
    for (i = 0; i < n && i < BT_DRIVE_SHARES_MAX; i++) {
        if (strcmp(list[i].name, nm) == 0) {
            found = 1;
            continue;
        }
        if (j != i) list[j] = list[i];
        j++;
    }
    if (!found) {
        snprintf(err, errlen, "no such share");
        return 0;
    }
    if (!shares_save(s, id, list, j)) {
        snprintf(err, errlen, "cannot save shares: %s", strerror(errno));
        return 0;
    }
    return 1;
}

/* --------------------------------------------------------------------- URL / XML helpers */

static int hexv(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decodes `in` into out; 1 on success (valid escapes, no NUL). */
static int url_decode(const char* in, size_t len, char* out, size_t cap)
{
    size_t i = 0, o = 0;

    while (i < len) {
        int c = (unsigned char)in[i++];
        if (c == '%') {
            int a, b;
            if (i + 1 >= len + 1 || i + 2 > len) return 0;
            a = hexv((unsigned char)in[i]);
            b = hexv((unsigned char)in[i + 1]);
            if (a < 0 || b < 0) return 0;
            c = (a << 4) | b;
            i += 2;
        }
        if (c == 0) return 0;
        if (o + 1 >= cap) return 0;
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return 1;
}

/* Percent-encodes a path segment (keeps unreserved and some path-safe bytes). */
static size_t url_encode_seg(const char* s, size_t len, char* out, size_t cap)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t i, o = 0;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        int keep = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                   c == '-' || c == '.' || c == '_' || c == '~';
        if (keep) {
            if (o + 1 >= cap) return 0;
            out[o++] = (char)c;
        } else {
            if (o + 3 >= cap) return 0;
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    if (o < cap) out[o] = '\0';
    return o;
}

/* Percent-encodes a whole path, keeping '/'. */
static size_t url_encode_path(const char* s, char* out, size_t cap)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t i, o = 0, n = strlen(s);

    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        int keep = c == '/' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
        if (keep) {
            if (o + 1 >= cap) return 0;
            out[o++] = (char)c;
        } else {
            if (o + 3 >= cap) return 0;
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    if (o < cap) out[o] = '\0';
    return o;
}

static void xml_escape(sbuf* b, const char* s)
{
    for (; *s; s++) {
        switch (*s) {
        case '&': sb_puts(b, "&amp;"); break;
        case '<': sb_puts(b, "&lt;"); break;
        case '>': sb_puts(b, "&gt;"); break;
        case '"': sb_puts(b, "&quot;"); break;
        case '\'': sb_puts(b, "&apos;"); break;
        default: sb_mem(b, s, 1); break;
        }
    }
}

static const char* http_date(time_t t, char* out, size_t cap)
{
    static const char* const wd[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static const char* const mo[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    gmtime_r(&t, &tm);
    snprintf(out, cap, "%s, %02d %s %04d %02d:%02d:%02d GMT", wd[tm.tm_wday % 7], tm.tm_mday,
             mo[tm.tm_mon % 12], tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return out;
}

static const char* status_text(int s)
{
    switch (s) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 207: return "Multi-Status";
    case 207 + 1: return "Already Reported";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 411: return "Length Required";
    case 412: return "Precondition Failed";
    case 413: return "Payload Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 423: return "Locked";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 507: return "Insufficient Storage";
    default: return "Error";
    }
}

/* --------------------------------------------------------------------- HTTP request parsing */

static void hdr_set(char* dst, size_t cap, const char* v, size_t len)
{
    while (len && (*v == ' ' || *v == '\t')) { v++; len--; }
    while (len && (v[len - 1] == ' ' || v[len - 1] == '\t')) len--;
    if (len >= cap) len = cap - 1;
    memcpy(dst, v, len);
    dst[len] = '\0';
}

static int parse_i64(const char* s, long long* out)
{
    long long v = 0;
    size_t i;
    if (!s[0]) return 0;
    for (i = 0; s[i]; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        if (v > (1000000000000LL - (s[i] - '0')) / 10) return 0;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return 1;
}

/* 1 complete head parsed, 0 need more, -1 bad */
static int http_req_parse(const char* data, size_t len, http_req* r)
{
    size_t he = 0, pos, line_end;
    int found = 0;

    memset(r, 0, sizeof(*r));
    r->content_length = -1;
    r->overwrite[0] = 'T';
    r->overwrite[1] = '\0';
    r->depth[0] = '0';
    r->depth[1] = '\0';
    for (pos = 0; pos + 3 < len; pos++) {
        if (data[pos] == '\r' && data[pos + 1] == '\n' && data[pos + 2] == '\r' && data[pos + 3] == '\n') {
            he = pos + 4;
            found = 1;
            break;
        }
    }
    if (!found) {
        if (len > REQ_HEAD_MAX) return -1;
        return 0;
    }
    if (he > REQ_HEAD_MAX) return -1;
    r->head_len = he;

    /* request line */
    line_end = 0;
    while (line_end < he && !(data[line_end] == '\r' && data[line_end + 1] == '\n')) line_end++;
    {
        const char* line = data;
        size_t ll = line_end, i = 0, mlen = 0, tlen = 0;
        while (i < ll && line[i] != ' ') {
            if (mlen + 1 >= sizeof(r->method)) return -1;
            r->method[mlen++] = line[i++];
        }
        r->method[mlen] = '\0';
        if (!mlen) return -1;
        for (i = 0; i < mlen; i++)
            if (!((r->method[i] >= 'A' && r->method[i] <= 'Z') || (r->method[i] >= 'a' && r->method[i] <= 'z')))
                return -1;
        while (i < ll && line[i] == ' ') i++;
        while (i < ll && line[i] != ' ') {
            if (tlen + 1 >= sizeof(r->target)) return -1;
            r->target[tlen++] = line[i++];
        }
        r->target[tlen] = '\0';
        if (!tlen || r->target[0] != '/') return -1;
        while (i < ll && line[i] == ' ') i++;
        if (ll - i < 8 || memcmp(line + i, "HTTP/1.", 7) != 0) return -1;
    }
    /* headers */
    pos = line_end + 2;
    while (pos < he - 2) {
        size_t le = pos;
        size_t nlen;
        const char* val;
        size_t vlen;
        char low[64];
        size_t k;

        while (le < he && !(data[le] == '\r' && data[le + 1] == '\n')) le++;
        if (le == pos) break;
        if (r->headers_len + (le - pos) + 2 >= sizeof(r->headers)) return -1;
        memcpy(r->headers + r->headers_len, data + pos, le - pos);
        r->headers[r->headers_len + (le - pos)] = '\0';
        r->headers_len += (le - pos) + 0;
        if (r->headers_len + 2 < sizeof(r->headers)) {
            memcpy(r->headers + r->headers_len, "\r\n", 2);
            r->headers_len += 2;
            r->headers[r->headers_len] = '\0';
        }
        if (le - pos > 63) return -1;
        memcpy(low, data + pos, le - pos);
        low[le - pos] = '\0';
        {
            const char* colon = (const char*)memchr(data + pos, ':', le - pos);
            if (!colon) return -1;
            nlen = (size_t)(colon - (data + pos));
            val = colon + 1;
            vlen = le - (size_t)(val - data);
        }
        if (!nlen || nlen > 60) return -1;
        for (k = 0; k < nlen; k++) {
            char c = data[pos + k];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 'a' - 'A');
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return -1;
            low[k] = c;
        }
        low[nlen] = '\0';
        if (strcmp(low, "host") == 0) hdr_set(r->host, sizeof(r->host), val, vlen);
        else if (strcmp(low, "destination") == 0) hdr_set(r->destination, sizeof(r->destination), val, vlen);
        else if (strcmp(low, "content-type") == 0) hdr_set(r->content_type, sizeof(r->content_type), val, vlen);
        else if (strcmp(low, "range") == 0) hdr_set(r->range, sizeof(r->range), val, vlen);
        else if (strcmp(low, "if") == 0) hdr_set(r->if_hdr, sizeof(r->if_hdr), val, vlen);
        else if (strcmp(low, "lock-token") == 0) hdr_set(r->lock_token, sizeof(r->lock_token), val, vlen);
        else if (strcmp(low, "depth") == 0) hdr_set(r->depth, sizeof(r->depth), val, vlen);
        else if (strcmp(low, "overwrite") == 0) hdr_set(r->overwrite, sizeof(r->overwrite), val, vlen);
        else if (strcmp(low, "expect") == 0) {
            char tmp[64];
            hdr_set(tmp, sizeof(tmp), val, vlen);
            if (ci_prefix(tmp, "100-continue")) r->expect_continue = 1;
        } else if (strcmp(low, "content-length") == 0) {
            char tmp[32];
            long long cl;
            hdr_set(tmp, sizeof(tmp), val, vlen);
            if (!parse_i64(tmp, &cl)) return -1;
            if (r->content_length >= 0 && r->content_length != cl) return -1;
            r->content_length = cl;
        } else if (strcmp(low, "transfer-encoding") == 0) {
            char tmp[64];
            hdr_set(tmp, sizeof(tmp), val, vlen);
            if (ci_prefix(tmp, "chunked")) r->chunked = 1;
            else return -1;
        }
        pos = le + 2;
    }
    /* path: target without query, percent-decoded */
    {
        char raw[1024];
        size_t tl = strlen(r->target), q = 0;
        while (q < tl && r->target[q] != '?') q++;
        if (q >= sizeof(raw)) return -1;
        memcpy(raw, r->target, q);
        raw[q] = '\0';
        if (!url_decode(raw, q, r->path, sizeof(r->path))) return -1;
    }
    if (r->chunked && r->content_length >= 0) return -1;
    return 1;
}

/* --------------------------------------------------------------------- connection stream */

static td_conn* conn_by_fd(bt_drive* d, int fd)
{
    int i;
    if (fd < 0) return NULL;
    if (fd == d->l4.fd || fd == d->l6.fd) return NULL;
    for (i = 0; i < CONNS_MAX; i++) {
        td_conn* c = &d->conns[i];
        if (!c->used) continue;
        if (c->kind == 1 && c->fd == fd) return c;
        if (c->kind == 2 && c->proxy_fd == fd) return c;
    }
    return NULL;
}

static void conn_close(td_conn* c)
{
    if (!c->used) return;
    if (c->is_taildrop) bt_taildrop_recv_abort(&c->td_recv);
    if (c->fd >= 0) close(c->fd);
    if (c->put_fd >= 0) close(c->put_fd);
    if (c->put_tmp[0]) unlink(c->put_tmp);
    if (c->resp_file >= 0) close(c->resp_file);
    if (c->proxy_fd >= 0) close(c->proxy_fd);
    free(c->out);
    free(c->pout);
    free(c->presp);
    free(c->body);
    free(c->resp_mem);
    memset(c, 0, sizeof(*c));
    c->fd = c->put_fd = c->resp_file = c->proxy_fd = -1;
    c->td_recv.fd = -1;
}

/* `out` allocation is lazily done at conn init; keep the io inaccessible marker out of the struct. */
static int conn_init(td_conn* c, int kind)
{
    memset(c, 0, sizeof(*c));
    c->kind = kind;
    c->fd = c->put_fd = c->resp_file = c->proxy_fd = -1;
    c->td_recv.fd = -1;
    c->out = (char*)malloc(OUT_CAP);
    if (!c->out) return 0;
    c->used = 1;
    return 1;
}

static void out_append(td_conn* c, const char* data, size_t len)
{
    if (c->failed) return;
    if (len > OUT_CAP - c->out_len) {
        c->failed = 1;
        return;
    }
    memcpy(c->out + c->out_len, data, len);
    c->out_len += len;
}

static void out_appendf(td_conn* c, const char* fmt, ...)
{
    char tmp[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        c->failed = 1;
        return;
    }
    out_append(c, tmp, (size_t)n);
}

static size_t out_space(const td_conn* c)
{
    return c->out_len < OUT_CAP ? OUT_CAP - c->out_len : 0;
}

static void conn_close_soon(td_conn* c)
{
    c->close_after = 1;
}

static void conn_fail(td_conn* c, int status, const char* text)
{
    char body[256];
    size_t bl;
    bl = (size_t)snprintf(body, sizeof(body), "%s: %s\n", status_text(status), text ? text : "");
    if (bl >= sizeof(body)) bl = sizeof(body) - 1;
    c->resp_body = RB_NONE;
    c->resp_started = 0;
    out_appendf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\n"
                   "Content-Length: %lu\r\nConnection: close\r\n\r\n",
                status, status_text(status), (unsigned long)bl);
    if (bl && out_space(c) >= bl) out_append(c, body, bl);
    else if (bl) c->failed = 1;
    c->resp_started = 1;
    c->resp_done = 1;
    c->close_after = 1;
}

/* Fill `out` from the response body producer, as room allows. */
static void conn_http_fill(td_conn* c)
{
    while (!c->failed && c->resp_started && !c->resp_done) {
        size_t room = out_space(c);
        if (!room) break;
        if (c->resp_body == RB_MEM) {
            size_t n = c->resp_mem_len - c->resp_mem_off;
            if (n > room) n = room;
            if (n) {
                out_append(c, c->resp_mem + c->resp_mem_off, n);
                c->resp_mem_off += n;
            }
            if (c->resp_mem_off >= c->resp_mem_len) {
                c->resp_done = 1;
                c->close_after = 1;
            }
        } else if (c->resp_body == RB_FILE) {
            char tmp[8192];
            size_t want = sizeof(tmp);
            ssize_t n;
            if (c->resp_file_left && want > c->resp_file_left) want = (size_t)c->resp_file_left;
            if (want > room) want = room;
            if (!want) break;
            n = read(c->resp_file, tmp, want);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                /* file shorter than stat: end now */
                c->resp_done = 1;
                c->close_after = 1;
                break;
            }
            out_append(c, tmp, (size_t)n);
            c->resp_file_left -= (uint64_t)n;
            if (c->resp_file_left == 0) {
                close(c->resp_file);
                c->resp_file = -1;
                c->resp_done = 1;
                c->close_after = 1;
            }
        } else {
            c->resp_done = 1;
            c->close_after = 1;
        }
    }
}

/* Queue headers and start a body (`body` memory owned when own != 0; file fd owned). */
static void conn_respond_mem(td_conn* c, int status, const char* ctype, const char* extra,
                             char* body, size_t blen, int own)
{
    if (c->failed) {
        if (own) free(body);
        return;
    }
    c->resp_started = 1;
    out_appendf(c, "HTTP/1.1 %d %s\r\n", status, status_text(status));
    if (ctype && ctype[0]) out_appendf(c, "Content-Type: %s\r\n", ctype);
    if (extra && extra[0]) out_append(c, extra, strlen(extra));
    out_appendf(c, "Content-Length: %lu\r\nConnection: close\r\n\r\n", (unsigned long)blen);
    if (!own) {
        c->resp_mem = (char*)malloc(blen ? blen : 1);
        if (!c->resp_mem) {
            c->failed = 1;
            return;
        }
        if (blen) memcpy(c->resp_mem, body, blen);
        c->resp_mem_len = blen;
    } else {
        c->resp_mem = body;
        c->resp_mem_len = blen;
    }
    c->resp_mem_off = 0;
    c->resp_body = blen ? RB_MEM : RB_NONE;
    if (!blen) {
        c->resp_done = 1;
        c->close_after = 1;
    }
    conn_http_fill(c);
}

static void conn_respond_file(td_conn* c, int status, const char* ctype, const char* extra,
                              int fd, uint64_t len)
{
    c->resp_started = 1;
    out_appendf(c, "HTTP/1.1 %d %s\r\n", status, status_text(status));
    if (ctype && ctype[0]) out_appendf(c, "Content-Type: %s\r\n", ctype);
    if (extra && extra[0]) out_append(c, extra, strlen(extra));
    out_appendf(c, "Content-Length: %llu\r\nConnection: close\r\n\r\n", (unsigned long long)len);
    c->resp_file = fd;
    c->resp_file_left = len;
    c->resp_body = RB_FILE;
    conn_http_fill(c);
}

static void conn_respond_empty(td_conn* c, int status, const char* extra)
{
    conn_respond_mem(c, status, NULL, extra, NULL, 0, 0);
}

/* --------------------------------------------------------------------- Unicode normalization */

/*
 * WebDAV clients on macOS ask for names in NFD while the phone's disk holds NFC (or the other way):
 * names are compared in a decomposed form, and an existing entry that matches is used as it is on
 * disk. This is not the whole Unicode database: Latin-1 Supplement, the voiced/semi-voiced kana
 * (Japanese filenames) and the combining marks themselves.
 */
static int utf8_get(const char* s, size_t len, size_t* i, uint32_t* cp)
{
    unsigned char c;
    if (*i >= len) return 0;
    c = (unsigned char)s[*i];
    if (c < 0x80) {
        *cp = c;
        (*i)++;
        return 1;
    }
    if ((c & 0xe0) == 0xc0 && *i + 1 < len) {
        *cp = ((uint32_t)(c & 0x1f) << 6) | ((unsigned char)s[*i + 1] & 0x3f);
        *i += 2;
        return 1;
    }
    if ((c & 0xf0) == 0xe0 && *i + 2 < len) {
        *cp = ((uint32_t)(c & 0x0f) << 12) | (((unsigned char)s[*i + 1] & 0x3f) << 6) |
              ((unsigned char)s[*i + 2] & 0x3f);
        *i += 3;
        return 1;
    }
    if ((c & 0xf8) == 0xf0 && *i + 3 < len) {
        *cp = ((uint32_t)(c & 0x07) << 18) | (((unsigned char)s[*i + 1] & 0x3f) << 12) |
              (((unsigned char)s[*i + 2] & 0x3f) << 6) | ((unsigned char)s[*i + 3] & 0x3f);
        *i += 4;
        return 1;
    }
    *cp = 0xfffd;
    (*i)++;
    return 1;
}

static size_t utf8_put(uint32_t cp, char* out, size_t cap)
{
    if (cp < 0x80) {
        if (cap < 1) return 0;
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        if (cap < 2) return 0;
        out[0] = (char)(0xc0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp < 0x10000) {
        if (cap < 3) return 0;
        out[0] = (char)(0xe0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[2] = (char)(0x80 | (cp & 0x3f));
        return 3;
    }
    if (cap < 4) return 0;
    out[0] = (char)(0xf0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
    out[3] = (char)(0x80 | (cp & 0x3f));
    return 4;
}

static int kana_decomp(uint32_t cp, uint32_t* base, uint32_t* mark)
{
    static const uint16_t kat_voiced[][2] = {
        { 0x30a6, 0x30f4 }, { 0x30ab, 0x30ac }, { 0x30ad, 0x30ae }, { 0x30af, 0x30b0 },
        { 0x30b1, 0x30b2 }, { 0x30b3, 0x30b4 }, { 0x30b5, 0x30b6 }, { 0x30b7, 0x30b8 },
        { 0x30b9, 0x30ba }, { 0x30bb, 0x30bc }, { 0x30bd, 0x30be }, { 0x30bf, 0x30c0 },
        { 0x30c1, 0x30c2 }, { 0x30c4, 0x30c5 }, { 0x30c6, 0x30c7 }, { 0x30c8, 0x30c9 },
        { 0x30cf, 0x30d0 }, { 0x30d2, 0x30d3 }, { 0x30d5, 0x30d6 }, { 0x30d8, 0x30d9 },
        { 0x30db, 0x30dc }, { 0x30ef, 0x30f7 }, { 0x30f0, 0x30f8 }, { 0x30f1, 0x30f9 },
        { 0x30f2, 0x30fa }, { 0x3046, 0x3094 }, { 0x304b, 0x304c }, { 0x304d, 0x304e },
        { 0x304f, 0x3050 }, { 0x3051, 0x3052 }, { 0x3053, 0x3054 }, { 0x3055, 0x3056 },
        { 0x3057, 0x3058 }, { 0x3059, 0x305a }, { 0x305b, 0x305c }, { 0x305d, 0x305e },
        { 0x305f, 0x3060 }, { 0x3061, 0x3062 }, { 0x3064, 0x3065 }, { 0x3066, 0x3067 },
        { 0x3068, 0x3069 }, { 0x306f, 0x3070 }, { 0x3072, 0x3073 }, { 0x3075, 0x3076 },
        { 0x3078, 0x3079 }, { 0x307b, 0x307c }
    };
    static const uint16_t kana_semi[][2] = {
        { 0x30cf, 0x30d1 }, { 0x30d2, 0x30d4 }, { 0x30d5, 0x30d7 }, { 0x30d8, 0x30da },
        { 0x30db, 0x30dd }, { 0x306f, 0x3071 }, { 0x3072, 0x3074 }, { 0x3075, 0x3077 },
        { 0x3078, 0x307a }, { 0x307b, 0x307d }
    };
    size_t i;
    for (i = 0; i < sizeof(kat_voiced) / sizeof(kat_voiced[0]); i++)
        if (kat_voiced[i][1] == cp) {
            *base = kat_voiced[i][0];
            *mark = 0x3099;
            return 1;
        }
    for (i = 0; i < sizeof(kana_semi) / sizeof(kana_semi[0]); i++)
        if (kana_semi[i][1] == cp) {
            *base = kana_semi[i][0];
            *mark = 0x309a;
            return 1;
        }
    return 0;
}

/* One base + one mark (Latin-1 Supplement), or 0 when no canonical decomposition is known. */
static int latin1_decomp(uint32_t cp, uint32_t* base, uint32_t* mark)
{
    static const uint16_t tab[64][2] = {
        { 'A', 0x300 }, { 'A', 0x301 }, { 'A', 0x302 }, { 'A', 0x303 }, { 'A', 0x308 }, { 'A', 0x30a },
        { 0, 0 }, { 'C', 0x327 }, { 'E', 0x300 }, { 'E', 0x301 }, { 'E', 0x302 }, { 'E', 0x308 },
        { 'I', 0x300 }, { 'I', 0x301 }, { 'I', 0x302 }, { 'I', 0x308 }, { 0, 0 }, { 'N', 0x303 },
        { 'O', 0x300 }, { 'O', 0x301 }, { 'O', 0x302 }, { 'O', 0x303 }, { 'O', 0x308 }, { 0, 0 },
        { 0, 0 }, { 'U', 0x300 }, { 'U', 0x301 }, { 'U', 0x302 }, { 'U', 0x308 }, { 'Y', 0x301 },
        { 0, 0 }, { 0, 0 },
        { 'a', 0x300 }, { 'a', 0x301 }, { 'a', 0x302 }, { 'a', 0x303 }, { 'a', 0x308 }, { 'a', 0x30a },
        { 0, 0 }, { 'c', 0x327 }, { 'e', 0x300 }, { 'e', 0x301 }, { 'e', 0x302 }, { 'e', 0x308 },
        { 'i', 0x300 }, { 'i', 0x301 }, { 'i', 0x302 }, { 'i', 0x308 }, { 0, 0 }, { 'n', 0x303 },
        { 'o', 0x300 }, { 'o', 0x301 }, { 'o', 0x302 }, { 'o', 0x303 }, { 'o', 0x308 }, { 0, 0 },
        { 0, 0 }, { 'u', 0x300 }, { 'u', 0x301 }, { 'u', 0x302 }, { 'u', 0x308 }, { 'y', 0x301 },
        { 0, 0 }, { 'y', 0x308 }
    };
    if (cp < 0xc0 || cp > 0xff) return 0;
    if (tab[cp - 0xc0][0] == 0) return 0;
    *base = tab[cp - 0xc0][0];
    *mark = tab[cp - 0xc0][1];
    return 1;
}

/* Decomposed UTF-8 key of a name, for comparing NFD and NFC spellings. 0 when it does not fit. */
static int norm_key(const char* in, char* out, size_t cap)
{
    size_t i = 0, o = 0, len = strlen(in);
    while (i < len) {
        uint32_t cp, base, mark;
        if (!utf8_get(in, len, &i, &cp)) break;
        if (kana_decomp(cp, &base, &mark) || latin1_decomp(cp, &base, &mark)) {
            size_t n = utf8_put(base, out + o, cap - o);
            if (!n) return 0;
            o += n;
            n = utf8_put(mark, out + o, cap - o);
            if (!n) return 0;
            o += n;
        } else {
            size_t n = utf8_put(cp, out + o, cap - o);
            if (!n) return 0;
            o += n;
        }
    }
    if (o >= cap) return 0;
    out[o] = '\0';
    return 1;
}

/* The entry of `dirpath` whose name is canonically equivalent to `want`; 1 and its disk name. */
static int find_norm_entry(const char* dirpath, const char* want, char* out, size_t cap)
{
    char wk[1024], ek[1024];
    DIR* dir;
    struct dirent* de;

    if (!norm_key(want, wk, sizeof(wk))) return 0;
    dir = opendir(dirpath);
    if (!dir) return 0;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (!norm_key(de->d_name, ek, sizeof(ek))) continue;
        if (strcmp(ek, wk) == 0) {
            snprintf(out, cap, "%s", de->d_name);
            closedir(dir);
            return 1;
        }
    }
    closedir(dir);
    return 0;
}

/* --------------------------------------------------------------------- safe filesystem paths */

/*
 * Joins share root `root` and a decoded WebDAV path `rel` into out. Rejects "..", NULs, and any
 * existing symlink on the way (a share is a jail; root daemon serves it). `parent_must_exist` says
 * intermediate components must exist (for PUT/MKCOL); the last may be missing. Returns 0 on
 * success, errno-like code otherwise (ENOENT, EPERM for symlink, ENOTDIR, ENAMETOOLONG).
 */
static int safe_path(const char* root, const char* rel, char* out, size_t cap, int parent_must_exist)
{
    char tmp[BT_DRIVE_PATH_MAX * 2 + 64];
    char seg[256];
    size_t rl = strlen(root), o, pos = 0, sl, i;
    const char* p = rel;
    int comps = 0;

    if (rl + 2 >= cap) return ENAMETOOLONG;
    memcpy(out, root, rl);
    o = rl;
    if (o && out[o - 1] == '/') o--;
    out[o] = '\0';
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        sl = 0;
        while (p[sl] && p[sl] != '/') {
            if (sl + 1 >= sizeof(seg)) return ENAMETOOLONG;
            seg[sl] = p[sl];
            sl++;
        }
        seg[sl] = '\0';
        p += sl;
        if (strcmp(seg, ".") == 0) continue;
        if (strcmp(seg, "..") == 0) return EPERM;
        {
            size_t old_o = o;
            struct stat st;
            if (o + 1 + sl >= cap) return ENAMETOOLONG;
            out[o++] = '/';
            memcpy(out + o, seg, sl + 1);
            o += sl;
            comps++;
            /* Check existing intermediate components for symlinks / non-directories. */
            {
                int is_last = 1;
                const char* q = p;
                char actual[256];
                const char* parent;
                while (*q == '/') q++;
                if (*q) is_last = 0;
                if (lstat(out, &st) != 0 && errno == ENOENT) {
                    /* NFD on the wire, NFC on disk (or the other way): use the disk's name */
                    if (old_o) {
                        out[old_o] = '\0';
                        parent = out;
                    } else {
                        parent = "/";
                    }
                    if (find_norm_entry(parent, seg, actual, sizeof(actual))) {
                        o = old_o;
                        if (o + 1 + strlen(actual) >= cap) return ENAMETOOLONG;
                        out[o++] = '/';
                        memcpy(out + o, actual, strlen(actual) + 1);
                        o += strlen(actual);
                        if (lstat(out, &st) != 0) {
                            if (errno != ENOENT) return errno;
                        }
                    } else {
                        /* restore the requested name */
                        o = old_o;
                        out[o++] = '/';
                        memcpy(out + o, seg, sl + 1);
                        o += sl;
                    }
                }
                if (lstat(out, &st) == 0) {
                    if (S_ISLNK(st.st_mode)) return EPERM;
                    if ((!is_last || parent_must_exist) && !S_ISDIR(st.st_mode) && !is_last) return ENOTDIR;
                } else if (errno != ENOENT) {
                    return errno;
                } else if (!is_last) {
                    /* creation needs its parent; a request for a nonexistent target just 404s later */
                    return ENOENT;
                }
            }
        }
    }
    (void)tmp; (void)pos; (void)comps; (void)i;
    return 0;
}

static int child_path(const char* base, const char* name, char* out, size_t cap)
{
    size_t bl = strlen(base), nl = strlen(name);
    if (bl + 1 + nl + 1 > cap) return 0;
    memcpy(out, base, bl);
    out[bl] = '/';
    memcpy(out + bl + 1, name, nl + 1);
    return 1;
}

static int path_status(int e)
{
    switch (e) {
    case 0: return 200;
    case ENOENT: return 404;
    case EACCES: case EPERM: case ELOOP: return 403;
    case ENOTDIR: return 409;
    case EEXIST: return 405;
    case ENOSPC: case EDQUOT: return 507;
    default: return 500;
    }
}

/* --------------------------------------------------------------------- WebDAV */

static int is_write_method(const char* m)
{
    return ci_equal(m, "PUT") || ci_equal(m, "POST") || ci_equal(m, "DELETE") || ci_equal(m, "MKCOL") ||
           ci_equal(m, "PROPPATCH") || ci_equal(m, "COPY") || ci_equal(m, "MOVE") || ci_equal(m, "LOCK");
}

/* A decoded full WebDAV path: base plus rel, one '/' between, no trailing slash forced. */
static void href_of(const char* base, const char* rel, char* out, size_t cap)
{
    size_t bl = strlen(base), rl;
    const char* r = rel ? rel : "";
    while (bl > 1 && base[bl - 1] == '/') bl--;
    while (*r == '/') r++;
    rl = strlen(r);
    if (bl + (rl ? 1 + rl : 0) + 1 > cap) {
        if (cap) snprintf(out, cap, "/");
        return;
    }
    if (!bl) {
        out[0] = '/';
        bl = 1;
    }
    memcpy(out, base, bl);
    if (rl && bl == 1 && out[0] == '/') {
        memcpy(out + 1, r, rl + 1);
    } else if (rl) {
        out[bl++] = '/';
        memcpy(out + bl, r, rl + 1);
    } else {
        out[bl] = '\0';
    }
}

static void prop_response(sbuf* b, const char* href, const struct stat* st, int is_dir, const char* name)
{
    char date[64];
    char enc[BT_DRIVE_PATH_MAX * 2 + 256];
    size_t n;
    n = url_encode_path(href, enc, sizeof(enc));
    if (!n) snprintf(enc, sizeof(enc), "/");
    if (is_dir) {
        n = strlen(enc);
        if (n && enc[n - 1] != '/' && n + 1 < sizeof(enc)) {
            enc[n++] = '/';
            enc[n] = '\0';
        }
    }
    sb_puts(b, "<D:response><D:href>");
    xml_escape(b, enc);
    sb_puts(b, "</D:href><D:propstat><D:prop>");
    if (is_dir) {
        sb_puts(b, "<D:resourcetype><D:collection/></D:resourcetype>");
    } else {
        sb_puts(b, "<D:resourcetype/>");
        sb_printf(b, "<D:getcontentlength>%llu</D:getcontentlength>",
                  (unsigned long long)(st ? (uint64_t)st->st_size : 0));
        sb_puts(b, "<D:getcontenttype>application/octet-stream</D:getcontenttype>");
    }
    if (name && name[0]) {
        sb_puts(b, "<D:displayname>");
        xml_escape(b, name);
        sb_puts(b, "</D:displayname>");
    }
    if (st) {
        sb_puts(b, "<D:getlastmodified>");
        xml_escape(b, http_date(st->st_mtime, date, sizeof(date)));
        sb_puts(b, "</D:getlastmodified>");
        sb_printf(b, "<D:creationdate>%llu</D:creationdate>", (unsigned long long)st->st_mtime);
    }
    sb_puts(b, "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
}

static int depth_one(const http_req* r)
{
    if (ci_equal(r->depth, "1") || ci_equal(r->depth, "infinity")) return 1;
    return 0;
}

static char* dav_propfind(const char* root, const char* rel, const char* href_base,
                          const http_req* r, size_t* out_len)
{
    sbuf b;
    char full[BT_DRIVE_PATH_MAX * 2 + 64];
    struct stat st;
    char href[BT_DRIVE_PATH_MAX * 2 + 64];
    int e;

    e = safe_path(root, rel, full, sizeof(full), 0);
    if (e || lstat(full, &st) < 0) {
        *out_len = 0;
        return NULL;
    }
    sb_init(&b);
    sb_puts(&b, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
                "<D:multistatus xmlns:D=\"DAV:\">");
    {
        char clean_rel[BT_DRIVE_PATH_MAX + 16];
        size_t i = 0;
        const char* p = rel;
        while (*p == '/') p++;
        snprintf(clean_rel, sizeof(clean_rel), "/%s", p);
        {
            size_t n = strlen(clean_rel);
            if (n > 1 && clean_rel[n - 1] == '/') clean_rel[n - 1] = '\0';
        }
        (void)i;
        href_of(href_base, clean_rel, href, sizeof(href));
        {
            const char* nm = strrchr(clean_rel, '/');
            prop_response(&b, href, &st, S_ISDIR(st.st_mode), nm ? nm + 1 : clean_rel);
        }
    }
    if (S_ISDIR(st.st_mode) && depth_one(r)) {
        DIR* dir = opendir(full);
        struct dirent* de;
        if (dir) {
            while ((de = readdir(dir)) != NULL) {
                char child[BT_DRIVE_PATH_MAX * 2 + 128], crel[BT_DRIVE_PATH_MAX + 300];
                struct stat cst;
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (strstr(de->d_name, ".bbtunnel-tmp")) continue;
                if (!child_path(full, de->d_name, child, sizeof(child))) continue;
                if (lstat(child, &cst) < 0) continue;
                if (S_ISLNK(cst.st_mode)) continue;
                {
                    const char* pr = rel;
                    while (*pr == '/') pr++;
                    snprintf(crel, sizeof(crel), "/%s%s%s", pr, pr[0] && pr[strlen(pr) - 1] != '/' ? "/" : "",
                             de->d_name);
                    href_of(href_base, crel, href, sizeof(href));
                    prop_response(&b, href, &cst, S_ISDIR(cst.st_mode), de->d_name);
                }
                if (b.len > PROPFIND_MAX) {
                    b.failed = 1;
                    break;
                }
            }
            closedir(dir);
        }
    }
    sb_puts(&b, "</D:multistatus>");
    if (b.failed) {
        sb_free(&b);
        *out_len = 0;
        return NULL;
    }
    *out_len = b.len;
    return b.p;
}

static int remove_tree(const char* path)
{
    struct stat st;
    if (lstat(path, &st) < 0) return errno == ENOENT ? 0 : -1;
    if (S_ISDIR(st.st_mode)) {
        DIR* dir = opendir(path);
        struct dirent* de;
        if (!dir) return -1;
        while ((de = readdir(dir)) != NULL) {
            char child[BT_DRIVE_PATH_MAX * 2 + 64];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (!child_path(path, de->d_name, child, sizeof(child))) {
                closedir(dir);
                return -1;
            }
            if (remove_tree(child) < 0) {
                closedir(dir);
                return -1;
            }
        }
        closedir(dir);
        return rmdir(path);
    }
    return unlink(path);
}

static int copy_file(const char* src, const char* dst)
{
    int in = open(src, O_RDONLY | O_NOFOLLOW), out = -1;
    char buf[32768];
    int ok = 0;
    ssize_t n;

    if (in < 0) return -1;
    out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (out < 0) {
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) goto done;
            off += w;
        }
    }
    if (n == 0) ok = 1;
done:
    close(in);
    if (close(out) < 0) ok = 0;
    if (!ok) unlink(dst);
    return ok ? 0 : -1;
}

static int copy_tree(const char* src, const char* dst)
{
    struct stat st;
    if (lstat(src, &st) < 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        DIR* dir;
        struct dirent* de;
        if (mkdir(dst, 0755) < 0 && errno != EEXIST) return -1;
        dir = opendir(src);
        if (!dir) return -1;
        while ((de = readdir(dir)) != NULL) {
            char a[BT_DRIVE_PATH_MAX * 2 + 64], b[BT_DRIVE_PATH_MAX * 2 + 64];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (!child_path(src, de->d_name, a, sizeof(a)) || !child_path(dst, de->d_name, b, sizeof(b))) {
                closedir(dir);
                return -1;
            }
            if (copy_tree(a, b) < 0) {
                closedir(dir);
                return -1;
            }
        }
        closedir(dir);
        return 0;
    }
    if (S_ISREG(st.st_mode)) return copy_file(src, dst);
    return -1;
}

static void parse_destination_path(const char* dest, char* out, size_t cap)
{
    const char* p = dest;
    if (ci_prefix(p, "http://")) {
        p = strchr(p + 7, '/');
        if (!p) p = "/";
    } else if (ci_prefix(p, "https://")) {
        p = strchr(p + 8, '/');
        if (!p) p = "/";
    }
    if (p[0] != '/') {
        out[0] = '\0';
        return;
    }
    {
        char raw[1024];
        size_t n = 0;
        while (p[n] && p[n] != '?' && n + 1 < sizeof(raw)) {
            raw[n] = p[n];
            n++;
        }
        raw[n] = '\0';
        if (!url_decode(raw, n, out, cap)) out[0] = '\0';
    }
}

/* The share-level request: path after /v0/drive, share name extracted, permission checked.
 * `base` output is "drive path" inside the share (decoded, leading '/'). */
static int drive_split_path(const ts_netmap* nm, const char* method, int family, const uint8_t* src,
                            const char* path, char share[BT_DRIVE_NAME_MAX + 1], char* base, size_t basecap,
                            int* perm_out)
{
    const char* p = path;
    size_t sl = 0;
    const char* slash;
    int perm;

    if (!nm) return 403;
    if (!ts_netmap_self_drive_share(nm)) return 404;
    if (strcmp(p, "/v0/drive") == 0) {
        share[0] = '\0';
        base[0] = '\0';
        *perm_out = TS_DRIVE_NONE;
        return 0;
    }
    if (strncmp(p, "/v0/drive/", 10) != 0) return 404;
    p += 10;
    slash = strchr(p, '/');
    sl = slash ? (size_t)(slash - p) : strlen(p);
    if (!sl || sl > BT_DRIVE_NAME_MAX) return 404;
    memcpy(share, p, sl);
    share[sl] = '\0';
    /* share names are lowercase in our store; normalize for lookup */
    {
        char norm[BT_DRIVE_NAME_MAX + 1];
        if (!bt_drive_name_normalize(share, norm, sizeof(norm)) || strcmp(norm, share) != 0) return 404;
    }
    if (!slash) {
        base[0] = '\0';
    } else {
        if (strlen(slash) >= basecap) return 414;
        snprintf(base, basecap, "%s", slash);
    }
    perm = ts_netmap_drive_perm(nm, family, src, share);
    if (perm == TS_DRIVE_NONE) return 404;
    if (is_write_method(method) && perm != TS_DRIVE_RW) return 403;
    *perm_out = perm;
    return -1;                  /* handled below: continue */
}

static const bt_drive_share* drive_share_find(const bt_drive* d, const char* name)
{
    size_t i;
    for (i = 0; i < d->n_shares; i++)
        if (strcmp(d->shares[i].name, name) == 0) return &d->shares[i];
    return NULL;
}

/* --------------------------------------------------------------------- WebDAV methods */

static void respond_status(td_conn* c, int status, const char* why)
{
    if (status >= 400) conn_fail(c, status, why);
    else conn_respond_empty(c, status, NULL);
}

static int dest_rel_from_path(const char* dest_path, const char* share, char* rel, size_t cap)
{
    char prefix[BT_DRIVE_NAME_MAX + 16];
    char decoded[1024];
    snprintf(prefix, sizeof(prefix), "/v0/drive/%s", share);
    if (strncmp(dest_path, prefix, strlen(prefix)) != 0) return 0;
    if (dest_path[strlen(prefix)] && dest_path[strlen(prefix)] != '/') return 0;
    if (strlen(dest_path + strlen(prefix)) >= cap) return 0;
    snprintf(decoded, sizeof(decoded), "%s", dest_path + strlen(prefix));
    snprintf(rel, cap, "%s", decoded[0] ? decoded : "/");
    return 1;
}

static void head_respond(td_conn* c, int status, const char* ctype, const char* extra, uint64_t len)
{
    c->resp_started = 1;
    out_appendf(c, "HTTP/1.1 %d %s\r\n", status, status_text(status));
    if (ctype && ctype[0]) out_appendf(c, "Content-Type: %s\r\n", ctype);
    if (extra && extra[0]) out_append(c, extra, strlen(extra));
    out_appendf(c, "Content-Length: %llu\r\nConnection: close\r\n\r\n", (unsigned long long)len);
    c->resp_body = RB_NONE;
    c->resp_done = 1;
    c->close_after = 1;
}

static void dav_handle(td_conn* c, const bt_drive_share* sh, const char* rel, const char* href_base)
{
    char full[BT_DRIVE_PATH_MAX * 2 + 64];
    struct stat st;
    int e = 0, exists = 0;
    const char* m = c->req.method;

    if (ci_equal(m, "OPTIONS")) {
        conn_respond_empty(c, 200,
            "DAV: 1, 2\r\nAllow: OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK\r\n"
            "MS-Author-Via: DAV\r\n");
        return;
    }
    if (ci_equal(m, "PUT")) {
        /* the body was streamed into put_tmp by conn_body_*; finalize now */
        if (c->put_fd >= 0) {
            fsync(c->put_fd);
            close(c->put_fd);
            c->put_fd = -1;
        }
        if (c->failed) {
            if (c->put_tmp[0]) unlink(c->put_tmp);
            c->put_tmp[0] = '\0';
            conn_fail(c, 500, "write failed");
            return;
        }
        if (rename(c->put_tmp, c->put_dst) < 0) {
            int se = errno;
            unlink(c->put_tmp);
            c->put_tmp[0] = '\0';
            conn_fail(c, path_status(se), strerror(se));
            return;
        }
        c->put_tmp[0] = '\0';
        conn_respond_empty(c, c->put_existed ? 204 : 201, NULL);
        return;
    }
    /* paths */
    e = safe_path(sh->path, rel, full, sizeof(full), 0);
    if (e) {
        conn_fail(c, path_status(e), strerror(e));
        return;
    }
    if (lstat(full, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            conn_fail(c, 403, "symlink");
            return;
        }
        exists = 1;
    } else if (errno != ENOENT) {
        conn_fail(c, path_status(errno), strerror(errno));
        return;
    }

    if (ci_equal(m, "PROPFIND")) {
        size_t blen = 0;
        char* xml = dav_propfind(sh->path, rel, href_base, &c->req, &blen);
        if (!xml) {
            conn_fail(c, exists ? 500 : 404, exists ? "cannot list" : "not found");
            return;
        }
        conn_respond_mem(c, 207, "application/xml; charset=utf-8", NULL, xml, blen, 1);
        return;
    }
    if (ci_equal(m, "GET") || ci_equal(m, "HEAD")) {
        int fd;
        char extra[256];
        char ct[128];
        if (!exists) {
            conn_fail(c, 404, "not found");
            return;
        }
        if (S_ISDIR(st.st_mode)) {
            char body[128];
            size_t n = (size_t)snprintf(body, sizeof(body), "directory\n");
            if (ci_equal(m, "HEAD")) head_respond(c, 200, "text/plain; charset=utf-8", NULL, n);
            else conn_respond_mem(c, 200, "text/plain; charset=utf-8", NULL, body, n, 0);
            return;
        }
        if (!S_ISREG(st.st_mode)) {
            conn_fail(c, 403, "not a regular file");
            return;
        }
        fd = open(full, O_RDONLY | O_NOFOLLOW);
        if (fd < 0) {
            conn_fail(c, path_status(errno), strerror(errno));
            return;
        }
        snprintf(ct, sizeof(ct), "application/octet-stream");
        {
            char date[64];
            http_date(st.st_mtime, date, sizeof(date));
            snprintf(extra, sizeof(extra), "Last-Modified: %s\r\nAccept-Ranges: bytes\r\n", date);
            if (ci_equal(m, "HEAD")) {
                close(fd);
                head_respond(c, 200, ct, extra, (uint64_t)st.st_size);
            } else {
                conn_respond_file(c, 200, ct, extra, fd, (uint64_t)st.st_size);
            }
        }
        return;
    }
    if (ci_equal(m, "MKCOL")) {
        int rc;
        if (c->req.content_length > 0 || c->req.chunked) {
            conn_fail(c, 415, "MKCOL takes no body");
            return;
        }
        if (exists) {
            conn_fail(c, 405, "already exists");
            return;
        }
        e = safe_path(sh->path, rel, full, sizeof(full), 1);
        if (e) {
            conn_fail(c, path_status(e), strerror(e));
            return;
        }
        rc = mkdir(full, 0755);
        if (rc < 0) conn_fail(c, path_status(errno), strerror(errno));
        else conn_respond_empty(c, 201, NULL);
        return;
    }
    if (ci_equal(m, "DELETE")) {
        if (!rel[0] || strcmp(rel, "/") == 0) {
            conn_fail(c, 403, "cannot delete the share root");
            return;
        }
        if (!exists) {
            conn_fail(c, 404, "not found");
            return;
        }
        if (remove_tree(full) < 0) conn_fail(c, path_status(errno), strerror(errno));
        else conn_respond_empty(c, 204, NULL);
        return;
    }
    if (ci_equal(m, "COPY") || ci_equal(m, "MOVE")) {
        char dpath[1024], drel[BT_DRIVE_PATH_MAX + 64], dfull[BT_DRIVE_PATH_MAX * 2 + 64];
        struct stat dst_st;
        int dexists = 0, moved = 0;
        if (!c->req.destination[0]) {
            conn_fail(c, 400, "Destination header missing");
            return;
        }
        if (!exists) {
            conn_fail(c, 404, "not found");
            return;
        }
        parse_destination_path(c->req.destination, dpath, sizeof(dpath));
        if (!dest_rel_from_path(dpath, sh->name, drel, sizeof(drel))) {
            conn_fail(c, 400, "Destination across shares is not supported");
            return;
        }
        e = safe_path(sh->path, drel, dfull, sizeof(dfull), 1);
        if (e) {
            conn_fail(c, path_status(e), strerror(e));
            return;
        }
        {
            size_t fl = strlen(full);
            if (strncmp(dfull, full, fl) == 0 && dfull[fl] == '/') {
                conn_fail(c, 400, "Destination is inside the source");
                return;
            }
        }
        if (lstat(dfull, &dst_st) == 0) {
            if (S_ISLNK(dst_st.st_mode)) {
                conn_fail(c, 403, "symlink");
                return;
            }
            dexists = 1;
            if (c->req.overwrite[0] == 'F' || c->req.overwrite[0] == '0') {
                conn_fail(c, 412, "destination exists");
                return;
            }
            if (remove_tree(dfull) < 0) {
                conn_fail(c, path_status(errno), strerror(errno));
                return;
            }
        }
        if (ci_equal(m, "MOVE")) {
            if (rename(full, dfull) == 0) {
                moved = 1;
            } else if (errno == EXDEV) {
                if (copy_tree(full, dfull) < 0 || remove_tree(full) < 0) {
                    conn_fail(c, path_status(errno), strerror(errno));
                    return;
                }
                moved = 1;
            } else {
                conn_fail(c, path_status(errno), strerror(errno));
                return;
            }
            (void)moved;
        } else {
            if (copy_tree(full, dfull) < 0) {
                conn_fail(c, path_status(errno), strerror(errno));
                return;
            }
        }
        conn_respond_empty(c, dexists ? 204 : 201, NULL);
        return;
    }
    if (ci_equal(m, "PROPPATCH")) {
        char href[BT_DRIVE_PATH_MAX * 2 + 128], enc[BT_DRIVE_PATH_MAX * 2 + 128];
        char body[2048];
        if (!exists) {
            conn_fail(c, 404, "not found");
            return;
        }
        href_of(href_base, rel, href, sizeof(href));
        url_encode_path(href, enc, sizeof(enc));
        snprintf(body, sizeof(body),
                 "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">"
                 "<D:response><D:href>%s</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status>"
                 "</D:propstat></D:response></D:multistatus>", enc);
        conn_respond_mem(c, 207, "application/xml; charset=utf-8", NULL, body, strlen(body), 0);
        return;
    }
    if (ci_equal(m, "LOCK")) {
        char href[BT_DRIVE_PATH_MAX * 2 + 128], enc[BT_DRIVE_PATH_MAX * 2 + 128];
        char body[1024], extra[256];
        static unsigned lockn;
        if (!exists) {
            /* LOCK on a missing file is allowed by clients? respond 404 unless body is lock-null */
            conn_fail(c, 404, "not found");
            return;
        }
        href_of(href_base, rel, href, sizeof(href));
        url_encode_path(href, enc, sizeof(enc));
        lockn++;
        snprintf(extra, sizeof(extra), "Lock-Token: <opaquelocktoken:bbtunnel-%u-%lx>\r\n", lockn,
                 (unsigned long)time(NULL));
        snprintf(body, sizeof(body),
                 "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery>"
                 "<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>"
                 "<D:depth>infinity</D:depth><D:owner/><D:timeout>Second-3600</D:timeout>"
                 "<D:locktoken><D:href>opaquelocktoken:bbtunnel-%u</D:href></D:locktoken>"
                 "<D:lockroot><D:href>%s</D:href></D:lockroot></D:activelock></D:lockdiscovery></D:prop>",
                 lockn, enc);
        conn_respond_mem(c, 200, "application/xml; charset=utf-8", extra, body, strlen(body), 0);
        return;
    }
    if (ci_equal(m, "UNLOCK")) {
        conn_respond_empty(c, 204, NULL);
        return;
    }
    conn_fail(c, 405, "method not allowed");
}

/* --------------------------------------------------------------------- peer API request */

static const ts_node* peer_at_addr(const ts_netmap* nm, int family, const uint8_t* addr)
{
    if (!nm) return NULL;
    return ts_netmap_find_addr(nm, family, addr, ts_time_zero());
}

static int host_valid_for_conn(bt_drive* d, td_conn* c, const ts_netmap* nm)
{
    char host[256];
    char* colon;
    int family = 0;
    uint8_t a[16];

    snprintf(host, sizeof(host), "%s", c->req.host);
    if (!host[0]) return 0;
    if (ci_equal(host, "peer")) return 1;
    if (host[0] == '[') {
        char* end = strchr(host, ']');
        if (!end) return 0;
        *end = '\0';
        colon = end + 1;
        if (*colon == ':' ) colon++;
        if (!ts_addr_parse(host + 1, strlen(host + 1), &family, a) || family != 6) return 0;
    } else {
        colon = strrchr(host, ':');
        if (colon) *colon = '\0';
        if (!ts_addr_parse(host, strlen(host), &family, a)) return 0;
    }
    if (c->local_family == family && memcmp(c->local_addr, a, family == 4 ? 4 : 16) == 0) return 1;
    if (nm && nm->has_self) {
        size_t i;
        for (i = 0; i < nm->self.n_addrs; i++) {
            const wg_prefix* p = &nm->self_addrs[i];
            if (p->family == family && memcmp(p->addr, a, family == 4 ? 4 : 16) == 0) return 1;
        }
    }
    (void)d;
    return 0;
}

/* Origin / Referer anywhere in the request headers, whatever the case (a browser sends them;
 * Tailscale's own client does not). */
static int headers_have_origin(const char* h)
{
    const char* p = h;
    while (p && *p) {
        const char* eol = strstr(p, "\r\n");
        if (ci_prefix(p, "Origin:") || ci_prefix(p, "Referer:")) return 1;
        if (!eol) break;
        p = eol + 2;
    }
    return 0;
}

static int taildrop_path(const char* path)
{
    return strcmp(path, "/v0/put") == 0 || strncmp(path, "/v0/put/", 8) == 0;
}

/* Validate a server request's source, Host and the path's permissions. Returns 1 when it may go
 * on; otherwise an error response has been queued. */
static int server_authorize(bt_drive* d, td_conn* c)
{
    const ts_netmap* nm = d->nm;
    const ts_node* peer;
    int r;

    if (!nm || !nm->has_self) {
        conn_fail(c, 503, "no tailnet yet");
        return 0;
    }
    peer = peer_at_addr(nm, c->src_family, c->src_addr);
    if (!peer || (peer->flags & TS_NODE_UNSIGNED)) {
        conn_fail(c, 403, "unknown or unsigned peer");
        return 0;
    }
    if (!host_valid_for_conn(d, c, nm)) {
        conn_fail(c, 403, "unexpected Host");
        return 0;
    }
    if (c->req.headers_len && headers_have_origin(c->req.headers)) {
        conn_fail(c, 403, "unexpected origin");
        return 0;
    }
    /* Taildrop: PUT (and GET hashes, which we do not do) under /v0/put/. */
    if (taildrop_path(c->req.path)) {
        char disp[TS_NODE_NAME_MAX + 1];
        c->is_taildrop = 1;
        if (!ts_netmap_self_file_sharing(nm)) {
            conn_fail(c, 403, "Taildrop disabled");
            return 0;
        }
        if (!ts_netmap_peer_can_put_file(nm, c->src_family, c->src_addr)) {
            conn_fail(c, 403, "Taildrop not permitted");
            return 0;
        }
        ts_node_display_name(nm, peer, disp, sizeof(disp));
        snprintf(c->peer_name, sizeof(c->peer_name), "%s", disp[0] ? disp : "peer");
        return 1;
    }
    if (!ts_netmap_self_drive_share(nm)) {
        conn_fail(c, 404, "taildrive not enabled");
        return 0;
    }
    if (!ts_netmap_peer_has_drive(nm, c->src_family, c->src_addr)) {
        conn_fail(c, 403, "taildrive not permitted");
        return 0;
    }
    c->share[0] = '\0';
    c->rel[0] = '\0';
    c->perm = TS_DRIVE_NONE;
    c->is_drive_root = 0;
    if (strcmp(c->req.path, "/v0/drive") == 0 || strcmp(c->req.path, "/v0/drive/") == 0) {
        c->is_drive_root = 1;
        c->perm = TS_DRIVE_RO;
        return 1;
    }
    r = drive_split_path(nm, c->req.method, c->src_family, c->src_addr, c->req.path,
                         c->share, c->rel, sizeof(c->rel), &c->perm);
    if (r >= 0) {
        conn_fail(c, r, r == 403 ? "forbidden" : "not found");
        return 0;
    }
    if (!drive_share_find(d, c->share)) {
        conn_fail(c, 404, "no such share");
        return 0;
    }
    return 1;
}

/* Handle a server WebDAV request once the body (if any) is complete. */
static void server_dispatch(bt_drive* d, td_conn* c)
{
    const ts_netmap* nm = d->nm;

    if (c->is_drive_root) {
        if (ci_equal(c->req.method, "OPTIONS")) {
            conn_respond_empty(c, 200,
                "DAV: 1, 2\r\nAllow: OPTIONS, PROPFIND\r\nMS-Author-Via: DAV\r\n");
            return;
        }
        if (ci_equal(c->req.method, "PROPFIND")) {
            sbuf b;
            size_t i;
            char href[BT_DRIVE_PATH_MAX * 2 + 64], body[512];
            struct stat st;
            memset(&st, 0, sizeof(st));
            st.st_mtime = time(NULL);
            sb_init(&b);
            sb_puts(&b, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">");
            prop_response(&b, "/", &st, 1, "");
            if (depth_one(&c->req)) {
                for (i = 0; i < d->n_shares; i++) {
                    int perm = ts_netmap_drive_perm(nm, c->src_family, c->src_addr, d->shares[i].name);
                    if (perm == TS_DRIVE_NONE) continue;
                    snprintf(href, sizeof(href), "/%s/", d->shares[i].name);
                    prop_response(&b, href, &st, 1, d->shares[i].name);
                }
            }
            sb_puts(&b, "</D:multistatus>");
            if (b.failed) {
                sb_free(&b);
                conn_fail(c, 500, "too many entries");
                return;
            }
            snprintf(body, sizeof(body), "%s", "");
            conn_respond_mem(c, 207, "application/xml; charset=utf-8", NULL, b.p, b.len, 1);
            return;
        }
        if (ci_equal(c->req.method, "GET") || ci_equal(c->req.method, "HEAD")) {
            char body[256];
            size_t n = (size_t)snprintf(body, sizeof(body), "Taildrive\n");
            if (ci_equal(c->req.method, "HEAD")) head_respond(c, 200, "text/plain; charset=utf-8", NULL, n);
            else conn_respond_mem(c, 200, "text/plain; charset=utf-8", NULL, body, n, 0);
            return;
        }
        conn_fail(c, 405, "method not allowed");
        return;
    }
    {
        const bt_drive_share* sh = drive_share_find(d, c->share);
        char base[BT_DRIVE_PATH_MAX + 80];
        if (!sh) {
            conn_fail(c, 404, "no such share");
            return;
        }
        snprintf(base, sizeof(base), "/%s", c->share);
        dav_handle(c, sh, c->rel, base);
    }
}

/* --------------------------------------------------------------------- peer targets / virtual tree */

static int self_has_family(const ts_netmap* nm, int family)
{
    size_t i;
    if (!nm || !nm->has_self) return 0;
    for (i = 0; i < nm->self.n_addrs; i++)
        if (nm->self_addrs[i].family == family) return 1;
    return 0;
}

static int peer_target(bt_drive* d, const char* name, int* out_family, uint8_t out_addr[16],
                       uint16_t* out_port)
{
    const ts_netmap* nm = d->nm;
    size_t i, j, n;

    if (!nm || !nm->has_self || !ts_netmap_self_drive_access(nm)) return 0;
    n = ts_netmap_count(nm);
    for (i = 0; i < n; i++) {
        const ts_node* node = ts_netmap_at(nm, i);
        char disp[TS_NODE_NAME_MAX + 1];
        const wg_prefix* a;
        ts_node_display_name(nm, node, disp, sizeof(disp));
        if (strcmp(disp, name) != 0) continue;
        if (ts_node_online(node) != 1) return 0;
        if (ts_node_expired(node, ts_time_zero())) return 0;
        if (node->flags & TS_NODE_UNSIGNED) return 0;
        a = ts_node_addrs(nm, node);
        for (j = 0; j < node->n_addrs; j++) {
            if (a[j].family == 4 && ts_node_peerapi4(node) && self_has_family(nm, 4) &&
                ts_netmap_peer_has_sharer(nm, 4, a[j].addr)) {
                *out_family = 4;
                memset(out_addr, 0, 16);
                memcpy(out_addr, a[j].addr, 4);
                *out_port = ts_node_peerapi4(node);
                return 1;
            }
        }
        for (j = 0; j < node->n_addrs; j++) {
            if (a[j].family == 6 && ts_node_peerapi6(node) && self_has_family(nm, 6) &&
                ts_netmap_peer_has_sharer(nm, 6, a[j].addr)) {
                *out_family = 6;
                memcpy(out_addr, a[j].addr, 16);
                *out_port = ts_node_peerapi6(node);
                return 1;
            }
        }
        return 0;
    }
    return 0;
}

static int split_segments(const char* path, char segs[][256], int max)
{
    const char* p = path;
    int n = 0;

    while (*p) {
        size_t l = 0;
        while (*p == '/') p++;
        if (!*p) break;
        while (p[l] && p[l] != '/') {
            if (l + 1 >= 256) return -1;
            l++;
        }
        if (n >= max) return -1;
        memcpy(segs[n], p, l);
        segs[n][l] = '\0';
        if (strcmp(segs[n], ".") == 0 || strcmp(segs[n], "..") == 0) return -1;
        n++;
        p += l;
    }
    return n;
}

static const char* local_domain_of(const bt_drive* d, char* out, size_t cap)
{
    const ts_netmap* nm = d->nm;
    if (!nm) return "";
    if (ts_netmap_domain(nm)[0]) {
        char* p;
        snprintf(out, cap, "%s", ts_netmap_domain(nm));
        p = out + strlen(out);
        while (p > out && p[-1] == '.') p[-1] = '\0';
        return out;
    }
    if (ts_netmap_magic_suffix(nm, out, cap) && out[0]) return out;
    return "";
}

static int virtual_propfind(bt_drive* d, td_conn* c, int domain_only, char** xml, size_t* len)
{
    sbuf b;
    struct stat st;
    char dom[256];
    int i;

    memset(&st, 0, sizeof(st));
    st.st_mtime = time(NULL);
    sb_init(&b);
    sb_puts(&b, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">");
    if (!domain_only) {
        prop_response(&b, "/", &st, 1, "");
        if (local_domain_of(d, dom, sizeof(dom))[0]) {
            char href[512];
            snprintf(href, sizeof(href), "/%s", dom);
            if (depth_one(&c->req)) prop_response(&b, href, &st, 1, dom);
        }
    } else {
        char href[512];
        snprintf(href, sizeof(href), "/%s", c->local_domain);
        prop_response(&b, href, &st, 1, c->local_domain);
        if (depth_one(&c->req) && d->nm) {
            size_t n = ts_netmap_count(d->nm);
            for (i = 0; i < (int)n; i++) {
                const ts_node* node = ts_netmap_at(d->nm, (size_t)i);
                char disp[TS_NODE_NAME_MAX + 1];
                int fam = 0;
                uint8_t ad[16];
                uint16_t port = 0;
                ts_node_display_name(d->nm, node, disp, sizeof(disp));
                if (!peer_target(d, disp, &fam, ad, &port)) continue;
                snprintf(href, sizeof(href), "/%s/%s", c->local_domain, disp);
                prop_response(&b, href, &st, 1, disp);
                if (b.len > PROPFIND_MAX) {
                    b.failed = 1;
                    break;
                }
            }
        }
    }
    sb_puts(&b, "</D:multistatus>");
    if (b.failed) {
        sb_free(&b);
        return 0;
    }
    *xml = b.p;
    *len = b.len;
    return 1;
}

static void local_virtual_dispatch(bt_drive* d, td_conn* c)
{
    const char* m = c->req.method;

    if (ci_equal(m, "OPTIONS")) {
        conn_respond_empty(c, 200,
            "DAV: 1, 2\r\nAllow: OPTIONS, GET, HEAD, PROPFIND\r\nMS-Author-Via: DAV\r\n");
        return;
    }
    if (ci_equal(m, "PROPFIND")) {
        char* xml = NULL;
        size_t len = 0;
        if (!virtual_propfind(d, c, c->local_virtual == 2, &xml, &len)) {
            conn_fail(c, 500, "cannot list");
            return;
        }
        conn_respond_mem(c, 207, "application/xml; charset=utf-8", NULL, xml, len, 1);
        return;
    }
    if (ci_equal(m, "GET") || ci_equal(m, "HEAD")) {
        char body[256], dom[128];
        size_t n;
        if (c->local_virtual == 1) {
            local_domain_of(d, dom, sizeof(dom));
            n = (size_t)snprintf(body, sizeof(body), "Taildrive: /%s/\n", dom);
        } else {
            n = (size_t)snprintf(body, sizeof(body), "Taildrive: /%s/\n", c->local_domain);
        }
        if (ci_equal(m, "HEAD")) head_respond(c, 200, "text/plain; charset=utf-8", NULL, n);
        else conn_respond_mem(c, 200, "text/plain; charset=utf-8", NULL, body, n, 0);
        return;
    }
    conn_fail(c, 405, "method not allowed");
}

/* --------------------------------------------------------------------- local proxy */

static void proxy_fail(td_conn* c, const char* why)
{
    if (c->proxy_fd >= 0) {
        close(c->proxy_fd);
        c->proxy_fd = -1;
    }
    c->proxy_state = PS_NONE;
    if (!c->resp_started && !c->failed) {
        conn_fail(c, 502, why);
        if (c->kind == 2) {
            /* response is now in out; TCP will send it */
        }
    }
}

static int proxy_append(td_conn* c, const char* s, size_t n)
{
    if (c->pout_len + n > PROXY_OUT_CAP) return 0;
    memcpy(c->pout + c->pout_len, s, n);
    c->pout_len += n;
    return 1;
}

static int proxy_appendf(td_conn* c, const char* fmt, ...)
{
    char tmp[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return 0;
    return proxy_append(c, tmp, (size_t)n);
}

static int proxy_rewrite_destination(td_conn* c, const char* value, char* out, size_t cap)
{
    char dpath[1024], localprefix[512], remote[800], enc[1200];
    size_t pl;
    parse_destination_path(value, dpath, sizeof(dpath));
    if (dpath[0] != '/') return 0;
    /* c->proxy_prefix is percent-encoded; decode it to compare with the decoded destination */
    if (!url_decode(c->proxy_prefix, strlen(c->proxy_prefix), localprefix, sizeof(localprefix))) return 0;
    pl = strlen(localprefix);
    while (pl > 1 && localprefix[pl - 1] == '/') localprefix[--pl] = '\0';
    if (strncmp(dpath, localprefix, pl) != 0 || (dpath[pl] && dpath[pl] != '/')) return 0;
    snprintf(remote, sizeof(remote), "/v0/drive%s%s", dpath[pl] ? dpath + pl : "",
             dpath[pl] ? "" : "/");
    url_encode_path(remote, enc, sizeof(enc));
    if (strlen(enc) + 1 > cap) return 0;
    memcpy(out, enc, strlen(enc) + 1);
    return 1;
}

static int proxy_build_head(td_conn* c, const char* rpath, int family, const uint8_t* addr, uint16_t port)
{
    char ip[INET6_ADDRSTRLEN];
    const char* p;
    size_t off = 0;

    c->pout = (char*)malloc(PROXY_OUT_CAP);
    if (!c->pout) return 0;
    c->pout_len = c->pout_off = 0;
    if (!proxy_appendf(c, "%s %s HTTP/1.1\r\n", c->req.method, rpath)) return 0;
    inet_ntop(family == 6 ? AF_INET6 : AF_INET, addr, ip, sizeof(ip));
    if (family == 6) {
        if (!proxy_appendf(c, "Host: [%s]:%u\r\n", ip, (unsigned)port)) return 0;
    } else {
        if (!proxy_appendf(c, "Host: %s:%u\r\n", ip, (unsigned)port)) return 0;
    }
    p = c->req.headers;
    while (*p) {
        const char* eol = strstr(p, "\r\n");
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        const char* colon = (const char*)memchr(p, ':', ll);
        if (colon) {
            char name[64];
            size_t nl = (size_t)(colon - p), k;
            int skip = 0;
            if (nl >= sizeof(name)) nl = sizeof(name) - 1;
            memcpy(name, p, nl);
            name[nl] = '\0';
            for (k = 0; k < nl; k++) name[k] = (char)tolower((unsigned char)name[k]);
            if (strcmp(name, "host") == 0 || strcmp(name, "origin") == 0 || strcmp(name, "referer") == 0 ||
                strcmp(name, "connection") == 0 || strcmp(name, "expect") == 0 ||
                strcmp(name, "content-length") == 0 || strcmp(name, "transfer-encoding") == 0 ||
                strcmp(name, "accept-encoding") == 0)
                skip = 1;
            if (strcmp(name, "destination") == 0) {
                char dval[1200], val[1024];
                size_t vl = ll - (size_t)(colon + 1 - p);
                hdr_set(val, sizeof(val), colon + 1, vl);
                if (!proxy_rewrite_destination(c, val, dval, sizeof(dval))) return 0;
                if (!proxy_appendf(c, "Destination: %s\r\n", dval)) return 0;
                skip = 1;
            }
            if (!skip) {
                if (!proxy_append(c, p, ll)) return 0;
                if (!proxy_append(c, "\r\n", 2)) return 0;
            }
        }
        if (!eol) break;
        p = eol + 2;
    }
    if (c->req.content_length >= 0) {
        if (!proxy_appendf(c, "Content-Length: %lld\r\n", c->req.content_length)) return 0;
    }
    {
        static const char tail_hdr[] = "Connection: close\r\nUser-Agent: bbtunneld-taildrive\r\n\r\n";
        if (!proxy_append(c, tail_hdr, sizeof(tail_hdr) - 1)) return 0;
    }
    (void)off;
    return 1;
}

static int proxy_open(td_conn* c, int family, const uint8_t* addr, uint16_t port, uint64_t now)
{
    int fd, fl, rc;
    struct sockaddr_storage ss;
    socklen_t sl;

    fd = socket(family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        close(fd);
        return 0;
    }
    memset(&ss, 0, sizeof(ss));
    if (family == 6) {
        struct sockaddr_in6* s = (struct sockaddr_in6*)&ss;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons(port);
        memcpy(&s->sin6_addr, addr, 16);
        sl = (socklen_t)sizeof(*s);
    } else {
        struct sockaddr_in* s = (struct sockaddr_in*)&ss;
        s->sin_family = AF_INET;
        s->sin_port = htons(port);
        memcpy(&s->sin_addr, addr, 4);
        sl = (socklen_t)sizeof(*s);
    }
    rc = connect(fd, (struct sockaddr*)&ss, sl);
    if (rc < 0 && errno != EINPROGRESS && errno != EWOULDBLOCK) {
        close(fd);
        return 0;
    }
    c->proxy_fd = fd;
    c->proxy_state = rc == 0 ? PS_SEND : PS_CONNECT;
    c->proxy_rewrite = ci_equal(c->req.method, "PROPFIND");
    c->proxy_status = 0;
    (void)now;
    return 1;
}

static void proxy_send_pending(td_conn* c)
{
    while (c->proxy_state == PS_SEND && c->pout_off < c->pout_len) {
        ssize_t n = send(c->proxy_fd, c->pout + c->pout_off, c->pout_len - c->pout_off,
                         MSG_NOSIGNAL | 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (n <= 0) {
            proxy_fail(c, "send to peer");
            return;
        }
        c->pout_off += (size_t)n;
    }
    if (c->pout_off == c->pout_len) {
        c->pout_len = c->pout_off = 0;
        if (c->proxy_req_done) c->proxy_state = PS_READ;
    }
}

static char* proxy_rewrite_xml(const char* prefix, const char* body, size_t len, size_t* out_len)
{
    sbuf b;
    size_t i = 0;

    sb_init(&b);
    while (i < len) {
        if (body[i] == '<') {
            size_t te = i + 1;
            while (te < len && body[te] != '>') te++;
            if (te < len) {
                size_t name_s = i + 1, name_e = te;
                const char* colon = NULL;
                size_t k;
                for (k = name_s; k < name_e; k++) {
                    if (body[k] == ':') colon = body + k;
                }
                name_s = colon ? (size_t)(colon - body) + 1 : name_s;
                if (name_e - name_s == 4 && (body[name_s] == 'h' || body[name_s] == 'H') &&
                    (body[name_s + 1] == 'r' || body[name_s + 1] == 'R') &&
                    (body[name_s + 2] == 'e' || body[name_s + 2] == 'E') &&
                    (body[name_s + 3] == 'f' || body[name_s + 3] == 'F')) {
                    const char* vs = body + te + 1;
                    size_t ve = (size_t)(vs - body);
                    while (ve < len && body[ve] != '<') ve++;
                    sb_mem(&b, body + i, te + 1 - i);
                    if (vs < body + len && *vs != '<') {
                        const char* v = body + (ve - (size_t)(vs - body));
                        size_t vlen = ve - (size_t)(vs - body);
                        /* value is body[te+1 .. ve) */
                        v = body + te + 1;
                        vlen = ve - (te + 1);
                        if (vlen && v[0] == '/') {
                            sb_puts(&b, prefix);
                            sb_mem(&b, v, vlen);
                        } else {
                            sb_puts(&b, prefix);
                            sb_puts(&b, "/");
                            sb_mem(&b, v, vlen);
                        }
                        i = ve;
                        continue;
                    }
                    i = te + 1;
                    continue;
                }
            }
        }
        sb_mem(&b, body + i, 1);
        i++;
    }
    if (b.failed) {
        sb_free(&b);
        return NULL;
    }
    *out_len = b.len;
    return b.p;
}

/* Decodes a chunked HTTP body into a freshly allocated buffer; NULL when malformed. */
static char* dechunk_body(const char* p, size_t len, size_t* out_len)
{
    sbuf b;
    size_t i = 0;

    sb_init(&b);
    for (;;) {
        size_t v = 0, nd = 0;
        while (i < len && p[i] != '\r' && p[i] != ';' && nd < 16) {
            int h = hexv((unsigned char)p[i]);
            if (h < 0) {
                sb_free(&b);
                return NULL;
            }
            v = (v << 4) | (unsigned)h;
            nd++;
            i++;
        }
        if (!nd) {
            sb_free(&b);
            return NULL;
        }
        while (i < len && p[i] != '\r') i++;
        if (i + 1 >= len || p[i] != '\r' || p[i + 1] != '\n') {
            sb_free(&b);
            return NULL;
        }
        i += 2;
        if (v == 0) {
            /* trailers up to the empty line, or end */
            while (i < len) {
                if (i + 1 < len && p[i] == '\r' && p[i + 1] == '\n') {
                    i += 2;
                    break;
                }
                while (i < len && p[i] != '\r') i++;
                if (i + 1 < len) i += 2;
                else break;
            }
            break;
        }
        if (v > len - i) {
            sb_free(&b);
            return NULL;
        }
        sb_mem(&b, p + i, v);
        i += v;
        if (i + 1 >= len || p[i] != '\r' || p[i + 1] != '\n') {
            sb_free(&b);
            return NULL;
        }
        i += 2;
    }
    if (b.failed) {
        sb_free(&b);
        return NULL;
    }
    if (!b.p) {
        b.p = (char*)malloc(1);
        if (!b.p) return NULL;
        b.p[0] = '\0';
        b.len = 0;
    }
    *out_len = b.len;
    return b.p;
}

static void local_response_done(td_conn* c)
{
    c->resp_started = 1;
    c->resp_done = 1;
    c->close_after = 1;
}

static void proxy_eof(bt_drive* d, td_conn* c)
{
    (void)d;
    if (c->proxy_fd >= 0) {
        close(c->proxy_fd);
        c->proxy_fd = -1;
    }
    c->proxy_state = PS_NONE;
    if (c->proxy_rewrite && c->proxy_status == 207 && c->presp) {
        const char* hdr_end = NULL;
        const char* p;
        size_t blen = 0, nlen = 0, hdrlen = 0, i;
        char ctype[128] = "application/xml; charset=utf-8";
        char* newbody;
        for (i = 0; i + 3 < c->presp_len; i++) {
            if (c->presp[i] == '\r' && c->presp[i + 1] == '\n' && c->presp[i + 2] == '\r' && c->presp[i + 3] == '\n') {
                hdr_end = c->presp + i + 4;
                hdrlen = i + 4;
                break;
            }
        }
        if (!hdr_end) {
            conn_fail(c, 502, "bad peer response");
            return;
        }
        /* Content-Type from the peer, if any (simple scan of the head) */
        p = c->presp;
        while (p < hdr_end) {
            const char* eol = strstr(p, "\r\n");
            if (!eol || eol > hdr_end) break;
            if ((size_t)(eol - p) > 13 && ci_prefix(p, "Content-Type:")) {
                hdr_set(ctype, sizeof(ctype), p + 13, (size_t)(eol - (p + 13)));
                break;
            }
            p = eol + 2;
        }
        blen = c->presp_len - hdrlen;
        {
            int chunked = 0;
            const char* hp = c->presp;
            while (hp < hdr_end) {
                const char* eol2 = strstr(hp, "\r\n");
                if (!eol2 || eol2 > hdr_end) break;
                if ((size_t)(eol2 - hp) >= 18 && ci_prefix(hp, "Transfer-Encoding:")) {
                    char te[64];
                    hdr_set(te, sizeof(te), hp + 18, (size_t)(eol2 - (hp + 18)));
                    if (strstr(te, "chunked") || strstr(te, "Chunked")) chunked = 1;
                }
                hp = eol2 + 2;
            }
            if (chunked) {
                size_t dlen = 0;
                char* decoded = dechunk_body(hdr_end, blen, &dlen);
                if (!decoded) {
                    conn_fail(c, 502, "bad chunked response from peer");
                    return;
                }
                newbody = proxy_rewrite_xml(c->proxy_prefix, decoded, dlen, &nlen);
                free(decoded);
            } else {
                newbody = proxy_rewrite_xml(c->proxy_prefix, hdr_end, blen, &nlen);
            }
        }
        if (!newbody) {
            conn_fail(c, 502, "cannot rewrite response");
            return;
        }
        free(c->presp);
        c->presp = NULL;
        c->presp_len = c->presp_cap = 0;
        conn_respond_mem(c, 207, ctype, NULL, newbody, nlen, 1);
        return;
    }
    local_response_done(c);
}

static void proxy_read(bt_drive* d, td_conn* c)
{
    if (c->proxy_state != PS_READ || c->proxy_fd < 0) return;
    if (!c->proxy_rewrite) {
        size_t room = out_space(c);
        ssize_t n;
        if (!room) return;
        if (room > 16384) room = 16384;
        n = recv(c->proxy_fd, c->out + c->out_len, room, 0);
        if (n > 0) {
            c->out_len += (size_t)n;
            return;
        }
        if (n == 0) {
            proxy_eof(d, c);
            return;
        }
        if (errno == EINTR) return;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
        proxy_fail(c, "read from peer");
        return;
    }
    for (;;) {
        char tmp[8192];
        ssize_t n = recv(c->proxy_fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            if (c->presp_len + (size_t)n > PROPFIND_MAX) {
                proxy_fail(c, "peer response too large");
                return;
            }
            if (c->presp_len + (size_t)n + 1 > c->presp_cap) {
                size_t ncap = c->presp_cap ? c->presp_cap : 8192;
                char* np;
                while (ncap < c->presp_len + (size_t)n + 1) ncap *= 2;
                if (ncap > PROPFIND_MAX + 8192) ncap = PROPFIND_MAX + 8192;
                np = (char*)realloc(c->presp, ncap);
                if (!np) {
                    proxy_fail(c, "out of memory");
                    return;
                }
                c->presp = np;
                c->presp_cap = ncap;
            }
            memcpy(c->presp + c->presp_len, tmp, (size_t)n);
            c->presp_len += (size_t)n;
            c->presp[c->presp_len] = '\0';
            if (!c->proxy_status) {
                size_t i;
                for (i = 0; i + 3 < c->presp_len; i++) {
                    if (c->presp[i] == '\r' && c->presp[i + 1] == '\n' &&
                        c->presp[i + 2] == '\r' && c->presp[i + 3] == '\n') {
                        int st = 0;
                        if (sscanf(c->presp, "HTTP/%*s %d", &st) == 1) c->proxy_status = st;
                        if (st != 207) {
                            /* forward raw from now on */
                            c->proxy_rewrite = 0;
                            if (c->presp_len > out_space(c)) {
                                proxy_fail(c, "response too large to buffer");
                                return;
                            }
                            out_append(c, c->presp, c->presp_len);
                            free(c->presp);
                            c->presp = NULL;
                            c->presp_len = c->presp_cap = 0;
                        }
                        break;
                    }
                }
            }
            continue;
        }
        if (n == 0) {
            proxy_eof(d, c);
            return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
        proxy_fail(c, "read from peer");
        return;
    }
}

static void proxy_io(bt_drive* d, td_conn* c)
{
    if (c->proxy_fd < 0) return;
    if (c->proxy_state == PS_CONNECT) {
        int err = 0;
        socklen_t el = sizeof(err);
        if (getsockopt(c->proxy_fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0) err = errno;
        if (err) {
            proxy_fail(c, strerror(err));
            return;
        }
        c->proxy_state = PS_SEND;
    }
    if (c->proxy_state == PS_SEND) proxy_send_pending(c);
    if (c->proxy_state == PS_READ) proxy_read(d, c);
    if (c->kind == 2) {
        /* local TCP: new bytes in out need sending; tcp_flush is called from the driver/io */
    }
}

/* --------------------------------------------------------------------- request bodies & driver */

static void conn_remove_in(td_conn* c, size_t n)
{
    if (n >= c->in_len) {
        c->in_len = 0;
        return;
    }
    memmove(c->in, c->in + n, c->in_len - n);
    c->in_len -= n;
}

static int server_put_begin(bt_drive* d, td_conn* c)
{
    char full[BT_DRIVE_PATH_MAX * 2 + 64];
    const bt_drive_share* sh = drive_share_find(d, c->share);
    struct stat st;
    int e;

    if (!sh) return 404;
    if (c->rel[0] == '\0' || strcmp(c->rel, "/") == 0) return 403;
    e = safe_path(sh->path, c->rel, full, sizeof(full), 1);
    if (e) return path_status(e);
    if (lstat(full, &st) == 0) {
        if (S_ISLNK(st.st_mode)) return 403;
        if (S_ISDIR(st.st_mode)) return 405;
        c->put_existed = 1;
    } else if (errno != ENOENT) {
        return path_status(errno);
    }
    snprintf(c->put_dst, sizeof(c->put_dst), "%s", full);
    if (snprintf(c->put_tmp, sizeof(c->put_tmp), "%s.bbtunnel-tmp", full) >= (int)sizeof(c->put_tmp))
        return ENAMETOOLONG;
    unlink(c->put_tmp);
    c->put_fd = open(c->put_tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (c->put_fd < 0) return path_status(errno);
    return 0;
}

/* --------------------------------------------------------------------- Taildrop: receive */

static size_t taildrop_receiving_count(const bt_drive* d)
{
    int i;
    size_t n = 0;
    if (!d) return 0;
    for (i = 0; i < CONNS_MAX; i++) {
        const td_conn* c = &d->conns[i];
        if (c->used && c->is_taildrop && c->td_recv.fd >= 0) n++;
    }
    return n;
}

static size_t taildrop_sending_count(const bt_drive* d)
{
    int i;
    size_t n = 0;
    if (!d) return 0;
    for (i = 0; i < TD_SEND_MAX; i++)
        if (d->sends[i].used) n++;
    return n;
}

static void taildrop_finish(bt_drive* d, td_conn* c)
{
    char final[BT_TAILDROP_NAME_MAX + 1] = "", err[96] = "";
    int st = 0;

    if (c->req_complete || c->resp_started || c->failed) return;
    if (!bt_taildrop_recv_finish(&c->td_recv, &d->td_cfg, final, sizeof(final), &st, err, sizeof(err))) {
        c->req_complete = 1;
        conn_fail(c, st ? st : 500, err[0] ? err : "cannot save the file");
        return;
    }
    c->req_complete = 1;
    BT_I("%s: taildrop received %s (%llu bytes) from %s", d->tag, final,
         (unsigned long long)c->td_recv.written, c->peer_name);
    conn_respond_mem(c, 200, "application/json", NULL, "{}\n", 3, 0);
    if (d->io.taildrop_event) {
        char path[BT_TAILDROP_DIR_MAX + BT_TAILDROP_NAME_MAX + 32];
        bt_taildrop_event ev;
        snprintf(path, sizeof(path), "%s/%s", d->td_cfg.dir, final);
        memset(&ev, 0, sizeof(ev));
        ev.profile = d->id;
        ev.action = "received";
        ev.name = final;
        ev.path = path;
        ev.peer = c->peer_name;
        ev.size = c->td_recv.written;
        d->io.taildrop_event(d->io.ctx, &ev);
    }
}

static void taildrop_body_fail(bt_drive* d, td_conn* c, int st, const char* err)
{
    (void)d;
    bt_taildrop_recv_abort(&c->td_recv);
    c->req_complete = 1;
    conn_fail(c, st ? st : 500, err[0] ? err : "cannot write the file");
}

/* Consumes body bytes already in c->in: Content-Length or chunked. */
static void taildrop_body_drive(bt_drive* d, td_conn* c)
{
    int st = 0;
    char err[96] = "";

    if (!c->td_chunked) {
        while (c->body_left > 0 && c->in_len > 0) {
            size_t n = c->in_len < c->body_left ? c->in_len : c->body_left;
            if (!bt_taildrop_recv_write(&c->td_recv, &d->td_cfg, c->in, n, &st, err, sizeof(err))) {
                taildrop_body_fail(d, c, st, err);
                return;
            }
            conn_remove_in(c, n);
            c->body_left -= n;
        }
        if (c->body_left == 0) taildrop_finish(d, c);
        return;
    }
    for (;;) {
        if (c->td_chunk_state == 0) {
            size_t i = 0, v = 0;
            int nd = 0;
            while (i < c->in_len && c->in[i] != '\r' && c->in[i] != ';' && nd < 16) {
                int h = hexv((unsigned char)c->in[i]);
                if (h < 0) {
                    taildrop_body_fail(d, c, 400, "bad chunked body");
                    return;
                }
                v = (v << 4) | (unsigned)h;
                nd++;
                i++;
            }
            if (nd == 0) {
                if (c->in_len > TD_CHUNK_MAX) {
                    taildrop_body_fail(d, c, 400, "bad chunked body");
                } else if (c->in_len > 0 && strchr("\r;", c->in[0]) == NULL) {
                    taildrop_body_fail(d, c, 400, "bad chunked body");
                }
                return;
            }
            while (i < c->in_len && c->in[i] != '\r') i++;
            if (i + 1 >= c->in_len) {
                if (c->in_len > TD_CHUNK_MAX) taildrop_body_fail(d, c, 400, "bad chunked body");
                return;
            }
            if (c->in[i] != '\r' || c->in[i + 1] != '\n') {
                taildrop_body_fail(d, c, 400, "bad chunked body");
                return;
            }
            conn_remove_in(c, i + 2);
            if (v == 0) {
                c->td_chunk_state = 3;
                continue;
            }
            if (!bt_taildrop_space_ok(&d->td_cfg, (uint64_t)v, &st, err, sizeof(err))) {
                taildrop_body_fail(d, c, st, err);
                return;
            }
            c->td_chunk_left = v;
            c->td_chunk_state = 1;
            continue;
        }
        if (c->td_chunk_state == 1) {
            size_t n;
            if (c->td_chunk_left == 0) {
                c->td_chunk_state = 2;
                continue;
            }
            if (!c->in_len) return;
            n = c->in_len < c->td_chunk_left ? c->in_len : c->td_chunk_left;
            if (!bt_taildrop_recv_write(&c->td_recv, &d->td_cfg, c->in, n, &st, err, sizeof(err))) {
                taildrop_body_fail(d, c, st, err);
                return;
            }
            conn_remove_in(c, n);
            c->td_chunk_left -= n;
            continue;
        }
        if (c->td_chunk_state == 2) {
            if (c->in_len < 2) return;
            if (c->in[0] != '\r' || c->in[1] != '\n') {
                taildrop_body_fail(d, c, 400, "bad chunked body");
                return;
            }
            conn_remove_in(c, 2);
            c->td_chunk_state = 0;
            continue;
        }
        /* trailers up to the empty line */
        {
            size_t i;
            if (c->in_len < 2) return;
            if (c->in[0] == '\r' && c->in[1] == '\n') {
                conn_remove_in(c, 2);
                taildrop_finish(d, c);
                return;
            }
            for (i = 0; i + 1 < c->in_len; i++) {
                if (c->in[i] == '\r' && c->in[i + 1] == '\n') break;
            }
            if (i + 1 >= c->in_len) {
                if (c->in_len > TD_CHUNK_MAX) taildrop_body_fail(d, c, 400, "bad chunked body");
                return;
            }
            conn_remove_in(c, i + 2);
        }
    }
}

static void server_taildrop_begin(bt_drive* d, td_conn* c)
{
    const char* p = c->req.path;
    const char* name = NULL;
    long long cl = c->req.content_length;
    int st = 0;
    char err[128] = "";
    bt_taildrop_recv r;

    if (!ci_equal(c->req.method, "PUT")) {
        conn_fail(c, 405, "method not allowed");
        return;
    }
    if (strncmp(p, "/v0/put/", 8) == 0) name = p + 8;
    if (!name || !name[0] || !bt_taildrop_name_valid(name, strlen(name))) {
        conn_fail(c, 400, "invalid filename");
        return;
    }
    if (cl < 0 && !c->req.chunked) cl = 0;
    if (taildrop_receiving_count(d) >= BT_TAILDROP_RECV_MAX) {
        conn_fail(c, 503, "too many transfers at once");
        return;
    }
    if (!bt_taildrop_recv_begin(&d->td_cfg, name, c->req.chunked ? -1 : cl, &r, &st, err, sizeof(err))) {
        conn_fail(c, st ? st : 500, err);
        return;
    }
    c->td_recv = r;
    c->td_chunked = c->req.chunked;
    c->td_chunk_state = 0;
    c->td_chunk_left = 0;
    c->body_mode = BK_TD;
    c->body_left = c->req.chunked || cl < 0 ? 0 : (size_t)cl;
    if (c->req.expect_continue && (c->req.chunked || cl > 0)) out_append(c, "HTTP/1.1 100 Continue\r\n\r\n", 25);
}

static void conn_request_complete(bt_drive* d, td_conn* c)
{
    c->req_complete = 1;
    if (c->kind == 1) {
        server_dispatch(d, c);
    } else if (c->local_proxy) {
        c->proxy_req_done = 1;
        if (c->proxy_state == PS_SEND) proxy_send_pending(c);
        if (c->proxy_state == PS_READ) proxy_read(d, c);
    } else {
        local_virtual_dispatch(d, c);
    }
}

static void server_request_begin(bt_drive* d, td_conn* c)
{
    long long cl = c->req.content_length;

    if (!server_authorize(d, c)) return;
    if (c->is_taildrop) {
        server_taildrop_begin(d, c);
        return;
    }
    if (c->req.chunked) {
        conn_fail(c, 501, "chunked bodies not supported");
        return;
    }
    if (ci_equal(c->req.method, "PUT")) {
        int st;
        if (cl < 0) {
            conn_fail(c, 411, "Content-Length required");
            return;
        }
        st = server_put_begin(d, c);
        if (st) {
            conn_fail(c, st, st == 405 ? "is a directory" : st == 403 ? "forbidden" : strerror(st));
            return;
        }
        if (c->req.expect_continue && cl > 0) out_append(c, "HTTP/1.1 100 Continue\r\n\r\n", 25);
        c->body_mode = BK_PUT;
        c->body_left = (size_t)cl;
        return;
    }
    if (cl > 0) {
        if ((ci_equal(c->req.method, "PROPPATCH") || ci_equal(c->req.method, "LOCK")) && cl > BODY_MEM_MAX) {
            conn_fail(c, 413, "body too large");
            return;
        }
        if (ci_equal(c->req.method, "PROPPATCH") || ci_equal(c->req.method, "LOCK")) {
            c->body = (char*)malloc((size_t)cl + 1);
            if (!c->body) {
                conn_fail(c, 500, "out of memory");
                return;
            }
            c->body_cap = (size_t)cl;
            c->body_len = 0;
            c->body_mode = BK_MEM;
        } else {
            c->body_mode = BK_DISCARD;
        }
        c->body_left = (size_t)cl;
    } else {
        c->body_mode = BK_NONE;
        c->body_left = 0;
    }
}

static int local_route(bt_drive* d, td_conn* c)
{
    char segs[8][256];
    int n, fam = 0;
    uint8_t addr[16];
    uint16_t port = 0;
    const ts_netmap* nm = d->nm;
    char dom[256];
    const char* rpath;
    char remote[1024], enc[2048];

    if (!nm || !nm->has_self) return 503;
    if (local_domain_of(d, dom, sizeof(dom))[0] == '\0') return 404;
    snprintf(c->local_domain, sizeof(c->local_domain), "%s", dom);
    n = split_segments(c->req.path, segs, 8);
    if (n < 0) return 400;
    if (n == 0) {
        c->local_virtual = 1;
        return 0;
    }
    if (strcmp(segs[0], c->local_domain) != 0) return 404;
    if (n == 1) {
        c->local_virtual = 2;
        return 0;
    }
    if (!peer_target(d, segs[1], &fam, addr, &port)) return 404;
    c->local_proxy = 1;
    snprintf(c->local_peer, sizeof(c->local_peer), "%s", segs[1]);
    {
        char encd[600], encp[600];
        url_encode_seg(c->local_domain, strlen(c->local_domain), encd, sizeof(encd));
        url_encode_seg(c->local_peer, strlen(c->local_peer), encp, sizeof(encp));
        snprintf(c->proxy_prefix, sizeof(c->proxy_prefix), "/%s/%s", encd, encp);
    }
    /* the remote path: /v0/drive plus the rest of the local path */
    {
        /* find the slash after the peer segment in the decoded path */
        const char* p = c->req.path;
        int seen = 0;
        while (*p) {
            while (*p == '/') p++;
            if (!*p) break;
            while (*p && *p != '/') p++;
            seen++;
            if (seen == 2) break;
        }
        rpath = p;                          /* "" or "/rest..." */
    }
    snprintf(remote, sizeof(remote), "/v0/drive%s%s", rpath && rpath[0] == '/' ? rpath : "/",
             (rpath && rpath[0] == '/') ? "" : rpath ? rpath : "");
    url_encode_path(remote, enc, sizeof(enc));
    if (!proxy_build_head(c, enc, fam, addr, port)) {
        free(c->pout);
        c->pout = NULL;
        return 500;
    }
    if (!proxy_open(c, fam, addr, port, 0)) {
        free(c->pout);
        c->pout = NULL;
        return 502;
    }
    if (c->req.expect_continue && c->req.content_length > 0)
        out_append(c, "HTTP/1.1 100 Continue\r\n\r\n", 25);
    return 0;
}

static void local_request_begin(bt_drive* d, td_conn* c)
{
    long long cl = c->req.content_length;
    int st;

    if (c->req.chunked) {
        conn_fail(c, 501, "chunked bodies not supported");
        return;
    }
    st = local_route(d, c);
    if (st) {
        conn_fail(c, st, st == 404 ? "not found" : st == 403 ? "forbidden" : st == 502 ? "peer unreachable" :
                  st == 503 ? "no tailnet yet" : st == 400 ? "bad path" : "cannot serve");
        return;
    }
    if (c->local_virtual) {
        if (!ci_equal(c->req.method, "OPTIONS") && !ci_equal(c->req.method, "GET") &&
            !ci_equal(c->req.method, "HEAD") && !ci_equal(c->req.method, "PROPFIND")) {
            conn_fail(c, 405, "method not allowed");
            return;
        }
        if (cl > 0) {
            c->body_mode = BK_DISCARD;
            c->body_left = (size_t)cl;
        } else {
            c->body_mode = BK_NONE;
            c->body_left = 0;
        }
        return;
    }
    /* proxy */
    if (cl > 0) {
        c->body_mode = BK_PROXY;
        c->body_left = (size_t)cl;
    } else if (cl == 0 || cl == -1) {
        c->body_mode = BK_NONE;
        c->body_left = 0;
    }
    if (cl < 0 && (ci_equal(c->req.method, "PUT") || ci_equal(c->req.method, "POST"))) {
        conn_fail(c, 411, "Content-Length required");
        return;
    }
}

/*
 * The connection's state machine: parse the request head, stream/collect its body, then hand it
 * to the server or local side. Called whenever input or output room arrives.
 */
static void conn_drive(bt_drive* d, td_conn* c)
{
    for (;;) {
        if (c->used == 0 || c->failed) break;
        if (!c->head_done) {
            int r;
            if (!c->in_len) break;
            r = http_req_parse(c->in, c->in_len, &c->req);
            if (r == 0) break;
            if (r < 0) {
                conn_fail(c, 400, "bad HTTP request");
                break;
            }
            conn_remove_in(c, c->req.head_len);
            c->head_done = 1;
            if (c->kind == 1) server_request_begin(d, c);
            else local_request_begin(d, c);
            if (c->failed || c->resp_started) break;
        }
        if (!c->head_done) break;
        if (c->is_taildrop && !c->req_complete && !c->failed && !c->resp_started) {
            taildrop_body_drive(d, c);
            break;
        }

        if (c->body_left > 0 && c->in_len > 0) {
            size_t n = c->in_len < c->body_left ? c->in_len : c->body_left;
            if (c->body_mode == BK_PUT) {
                size_t off = 0;
                while (off < n) {
                    ssize_t w = write(c->put_fd, c->in + off, n - off);
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) {
                        if (c->put_tmp[0]) unlink(c->put_tmp);
                        c->put_tmp[0] = '\0';
                        if (c->put_fd >= 0) { close(c->put_fd); c->put_fd = -1; }
                        conn_fail(c, 507, "write failed");
                        c->body_left = 0;
                        c->req_complete = 1;
                        break;
                    }
                    off += (size_t)w;
                }
                if (c->failed || c->resp_started || c->body_left == 0) {
                    if (c->resp_started) break;
                }
                conn_remove_in(c, n);
                c->body_left -= n;
            } else if (c->body_mode == BK_MEM) {
                memcpy(c->body + c->body_len, c->in, n);
                c->body_len += n;
                conn_remove_in(c, n);
                c->body_left -= n;
            } else if (c->body_mode == BK_DISCARD) {
                conn_remove_in(c, n);
                c->body_left -= n;
            } else if (c->body_mode == BK_PROXY) {
                size_t room = PROXY_OUT_CAP - c->pout_len;
                if (!room) {
                    if (c->proxy_state == PS_SEND) proxy_send_pending(c);
                    room = PROXY_OUT_CAP - c->pout_len;
                    if (!room) break;
                }
                if (n > room) n = room;
                memcpy(c->pout + c->pout_len, c->in, n);
                c->pout_len += n;
                conn_remove_in(c, n);
                c->body_left -= n;
                if (c->proxy_state == PS_SEND) proxy_send_pending(c);
                if (c->failed) break;
                continue;
            } else {
                conn_remove_in(c, n);
                c->body_left -= n;
            }
            continue;
        }
        if (c->body_left == 0 && !c->req_complete && c->head_done && !c->resp_started) {
            conn_request_complete(d, c);
            /* For local proxy, the response comes later; for server/virtual it is queued. */
            if (c->kind == 2) {
                /* tcp layer handles sending */
            }
            break;
        }
        break;
    }
    /* response body producer fills out as room allows */
    conn_http_fill(c);
    if (c->failed) {
        if (c->kind == 1) conn_close(c);
    }
}

/* The server connection's socket: read requests, flush responses. */
static int server_flush(td_conn* c)
{
    while (c->out_off < c->out_len) {
        ssize_t n = send(c->fd, c->out + c->out_off, c->out_len - c->out_off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 1;
        if (n <= 0) return 0;
        c->out_off += (size_t)n;
    }
    if (c->out_off) {
        memmove(c->out, c->out + c->out_off, c->out_len - c->out_off);
        c->out_len -= c->out_off;
        c->out_off = 0;
    }
    return 1;
}

/* --------------------------------------------------------------------- local TCP on quad100 */

static const uint8_t quad100_4[4] = { 100, 100, 100, 100 };
static const uint8_t quad100_6[16] = { 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53 };

static uint32_t csum_add(uint32_t s, const uint8_t* p, size_t n)
{
    size_t i;
    for (i = 0; i + 1 < n; i += 2) s += (uint32_t)((p[i] << 8) | p[i + 1]);
    if (i < n) s += (uint32_t)(p[i] << 8);
    return s;
}

static uint16_t csum_fin(uint32_t s)
{
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

static size_t tcp_packet(bt_drive* d, int family, const uint8_t* cli_ip, uint16_t cli_port,
                         uint32_t seq, uint32_t ack, uint8_t flags, uint16_t win,
                         const uint8_t* opts, size_t optlen, const uint8_t* data, size_t dlen,
                         uint8_t* out, size_t cap)
{
    size_t ihl = family == 4 ? 20 : 40;
    size_t thl = 20 + optlen;
    size_t total = ihl + thl + dlen;
    uint8_t* th = out + ihl;
    uint32_t s;

    if (total > cap) return 0;
    memset(out, 0, ihl + thl);
    /* TCP */
    th[0] = 0x1f; th[1] = 0x90;                 /* source port 8080 */
    th[2] = (uint8_t)(cli_port >> 8); th[3] = (uint8_t)cli_port;
    th[4] = (uint8_t)(seq >> 24); th[5] = (uint8_t)(seq >> 16); th[6] = (uint8_t)(seq >> 8); th[7] = (uint8_t)seq;
    th[8] = (uint8_t)(ack >> 24); th[9] = (uint8_t)(ack >> 16); th[10] = (uint8_t)(ack >> 8); th[11] = (uint8_t)ack;
    th[12] = (uint8_t)((thl / 4) << 4);
    th[13] = flags;
    th[14] = (uint8_t)(win >> 8); th[15] = (uint8_t)win;
    if (optlen) memcpy(th + 20, opts, optlen);
    if (dlen) memcpy(th + thl, data, dlen);
    /* checksum */
    if (family == 4) {
        s = csum_add(0, quad100_4, 4);
        s = csum_add(s, cli_ip, 4);
        s += 6 + (uint32_t)(thl + dlen);
    } else {
        s = csum_add(0, quad100_6, 16);
        s = csum_add(s, cli_ip, 16);
        s += (uint32_t)(thl + dlen);
        s += 6;
    }
    s = csum_add(s, th, thl + dlen);
    {
        uint16_t cs = csum_fin(s);
        th[16] = (uint8_t)(cs >> 8);
        th[17] = (uint8_t)cs;
    }
    /* IP */
    if (family == 4) {
        out[0] = 0x45;
        out[2] = (uint8_t)(total >> 8); out[3] = (uint8_t)total;
        out[4] = (uint8_t)(++d->seq_id >> 8); out[5] = (uint8_t)d->seq_id;
        out[6] = 0x40; out[8] = 64; out[9] = 6;
        memcpy(out + 12, quad100_4, 4);
        memcpy(out + 16, cli_ip, 4);
        {
            uint16_t ipcs = csum_fin(csum_add(0, out, 20));
            out[10] = (uint8_t)(ipcs >> 8);
            out[11] = (uint8_t)ipcs;
        }
    } else {
        out[0] = 0x60;
        out[4] = (uint8_t)((thl + dlen) >> 8); out[5] = (uint8_t)(thl + dlen);
        out[6] = 6; out[7] = 64;
        memcpy(out + 8, quad100_6, 16);
        memcpy(out + 24, cli_ip, 16);
    }
    return total;
}

static void tcp_emit(bt_drive* d, td_conn* c, uint8_t flags, uint32_t seq, uint32_t ack,
                     const uint8_t* opts, size_t optlen, const uint8_t* data, size_t dlen)
{
    uint8_t pkt[1600];
    uint16_t win = (uint16_t)(IN_CAP - c->in_len > 65535 ? 65535 : IN_CAP - c->in_len);
    size_t n;

    if (!d->io.to_tun) return;
    {
        /* tcp_packet builds with our source 8080 and c->peer_port as destination */
    }
    n = tcp_packet(d, c->src_family, c->src_addr, c->peer_port, seq, ack, flags, win,
                   opts, optlen, data, dlen, pkt, sizeof(pkt));
    if (n) d->io.to_tun(d->io.ctx, pkt, n);
}

static int seq_lt(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) < 0;
}

static void tcp_flush(bt_drive* d, td_conn* c, uint64_t now)
{
    uint16_t mss;
    size_t maxsent, sent_any = 0;

    if (!c->used || c->kind != 2) return;
    if (c->tcp_state == TS_SYN_RCVD) return;
    mss = c->peer_mss ? c->peer_mss : 536;
    if (mss > TD_MSS) mss = TD_MSS;
    if (mss < 256) mss = 256;
    maxsent = c->peer_wnd;
    if (maxsent > c->out_len) maxsent = c->out_len;
    while (c->out_off < maxsent && sent_any < 32) {
        size_t seg = maxsent - c->out_off;
        if (seg > mss) seg = mss;
        tcp_emit(d, c, 0x18 /* PSH|ACK */, c->snd_una + (uint32_t)c->out_off, c->rcv_nxt,
                 NULL, 0, (const uint8_t*)c->out + c->out_off, seg);
        c->out_off += (uint32_t)seg;
        if (seq_lt(c->snd_nxt, c->snd_una + (uint32_t)c->out_off))
            c->snd_nxt = c->snd_una + (uint32_t)c->out_off;
        sent_any++;
        c->retries = 0;
        c->rto_at = now + TD_RTO_NS;
    }
    if (c->out_len == 0 && c->resp_done && c->close_after && !c->our_fin) {
        tcp_emit(d, c, 0x11 /* FIN|ACK */, c->snd_nxt, c->rcv_nxt, NULL, 0, NULL, 0);
        c->fin_seq = c->snd_nxt;
        c->snd_nxt++;
        c->our_fin = 1;
        c->fin_sent = 1;
        c->tcp_state = TS_FIN_WAIT;
        c->rto_at = now + TD_RTO_NS;
        c->retries = 0;
        return;
    }
    if (c->ack_pending) {
        tcp_emit(d, c, 0x10 /* ACK */, c->snd_nxt, c->rcv_nxt, NULL, 0, NULL, 0);
        c->ack_pending = 0;
    }
    if (c->out_len == 0 && !c->our_fin && !c->peer_fin) c->rto_at = 0;
}

/* Returns 1 when the packet was for quad100:8080 TCP and consumed. */
static int tcp_input(bt_drive* d, const uint8_t* pkt, size_t len, uint64_t now)
{
    int family = pkt[0] >> 4;
    size_t ihl;
    uint8_t src[16], dst[16];
    const uint8_t* th;
    size_t thl, plen;
    uint16_t sport, dport, win;
    uint32_t seq, ack;
    uint8_t flags;
    td_conn* c = NULL;
    int i;

    if (family == 4) {
        if (len < 20 || pkt[9] != 6) return 0;
        ihl = (size_t)(pkt[0] & 0x0f) * 4;
        if (ihl < 20 || len < ihl + 20) return 0;
        {
            size_t total = ((size_t)pkt[2] << 8) | pkt[3];
            if (total < len) len = total;
        }
        memset(src, 0, 16);
        memcpy(src, pkt + 12, 4);
        memset(dst, 0, 16);
        memcpy(dst, pkt + 16, 4);
        if (memcmp(dst, quad100_4, 4) != 0) return 0;
    } else if (family == 6) {
        size_t pl;
        if (len < 40) return 0;
        ihl = 40;
        if (pkt[6] != 6) return 0;
        pl = ((size_t)pkt[4] << 8) | pkt[5];
        if (pl + 40 > len) len = pl + 40;
        if (len < ihl + 20) return 0;
        memcpy(src, pkt + 8, 16);
        memcpy(dst, pkt + 24, 16);
        if (memcmp(dst, quad100_6, 16) != 0) return 0;
    } else {
        return 0;
    }
    th = pkt + ihl;
    thl = (size_t)(th[12] >> 4) * 4;
    if (thl < 20 || len < ihl + thl) return 0;
    sport = (uint16_t)((th[0] << 8) | th[1]);
    dport = (uint16_t)((th[2] << 8) | th[3]);
    if (dport != BT_DRIVE_LOCAL_PORT) return 0;
    seq = ((uint32_t)th[4] << 24) | ((uint32_t)th[5] << 16) | ((uint32_t)th[6] << 8) | th[7];
    ack = ((uint32_t)th[8] << 24) | ((uint32_t)th[9] << 16) | ((uint32_t)th[10] << 8) | th[11];
    flags = th[13];
    win = (uint16_t)((th[14] << 8) | th[15]);
    plen = len - ihl - thl;

    for (i = 0; i < CONNS_MAX; i++) {
        td_conn* x = &d->conns[i];
        if (!x->used || x->kind != 2) continue;
        if (x->src_family == family && x->peer_port == sport && memcmp(x->src_addr, src, family == 4 ? 4 : 16) == 0) {
            c = x;
            break;
        }
    }
    if (flags & 0x04) {               /* RST */
        if (c) conn_close(c);
        return 1;
    }
    if ((flags & 0x02) && !(flags & 0x10)) {   /* SYN */
        uint16_t mss = 536;
        size_t olen = thl - 20, oi = 20;
        while (oi < thl) {
            uint8_t kind = th[oi];
            if (kind == 0) break;
            if (kind == 1) { oi++; continue; }
            if (oi + 1 >= thl) break;
            {
                uint8_t olen2 = th[oi + 1];
                if (olen2 < 2 || oi + olen2 > thl) break;
                if (kind == 2 && olen2 == 4) {
                    uint16_t m = (uint16_t)((th[oi + 2] << 8) | th[oi + 3]);
                    if (m >= 256 && m <= 65495) mss = m;
                }
                oi += olen2;
            }
        }
        if (c) conn_close(c);
        for (i = 0; i < CONNS_MAX; i++)
            if (!d->conns[i].used) { c = &d->conns[i]; break; }
        if (!c) return 1;
        if (!conn_init(c, 2)) return 1;
        c->src_family = family;
        c->local_family = family;
        memcpy(c->src_addr, src, family == 4 ? 4 : 16);
        memcpy(c->local_addr, family == 4 ? quad100_4 : quad100_6, family == 4 ? 4 : 16);
        c->peer_port = sport;
        c->peer_wnd = win ? win : 16384;
        c->peer_mss = mss;
        wg_random(&c->syn_seq, sizeof(c->syn_seq));
        c->snd_una = c->syn_seq;
        c->snd_nxt = c->syn_seq + 1;
        c->rcv_nxt = seq + 1;
        c->tcp_state = TS_SYN_RCVD;
        c->last_activity = now;
        c->rto_at = now + TD_RTO_NS;
        {
            uint8_t opts[4];
            uint16_t m = TD_MSS;
            opts[0] = 2; opts[1] = 4; opts[2] = (uint8_t)(m >> 8); opts[3] = (uint8_t)m;
            tcp_emit(d, c, 0x12 /* SYN|ACK */, c->syn_seq, c->rcv_nxt, opts, 4, NULL, 0);
        }
        (void)olen;
        return 1;
    }
    if (!c) return 1;
    c->peer_wnd = win;
    c->last_activity = now;
    if (flags & 0x10) {               /* ACK */
        if (c->tcp_state == TS_SYN_RCVD) {
            if (ack == c->syn_seq + 1) {
                c->snd_una = ack;
                c->snd_nxt = ack;
                c->tcp_state = TS_ESTABLISHED;
                c->rto_at = 0;
                c->retries = 0;
            }
        } else {
            int32_t dack = (int32_t)(ack - c->snd_una);
            if (dack > 0) {
                if (c->our_fin && c->out_len == 0 && (uint32_t)dack >= 1) {
                    conn_close(c);
                    return 1;
                }
                if ((size_t)dack <= c->out_len) {
                    size_t drop = (size_t)dack;
                    memmove(c->out, c->out + drop, c->out_len - drop);
                    c->out_len -= drop;
                    if (c->out_off > drop) c->out_off -= (uint32_t)drop;
                    else c->out_off = 0;
                    c->snd_una += (uint32_t)drop;
                    if (c->out_len) {
                        if (seq_lt(c->snd_nxt, c->snd_una + c->out_off))
                            c->snd_nxt = c->snd_una + c->out_off;
                    } else {
                        c->snd_nxt = c->snd_una;
                    }
                    c->retries = 0;
                    if (c->out_len || c->our_fin) c->rto_at = now + TD_RTO_NS;
                    else c->rto_at = 0;
                    conn_http_fill(c);
                }
            }
        }
    }
    if (plen > 0 && (c->tcp_state == TS_ESTABLISHED || c->tcp_state == TS_CLOSE_WAIT)) {
        const uint8_t* data = th + thl;
        if (seq == c->rcv_nxt) {
            if (c->in_len + plen > IN_CAP) {
                conn_close(c);
                return 1;
            }
            memcpy(c->in + c->in_len, data, plen);
            c->in_len += plen;
            c->rcv_nxt += (uint32_t)plen;
            c->ack_pending = 1;
            conn_drive(d, c);
        } else if (seq_lt(seq, c->rcv_nxt)) {
            uint32_t overlap = c->rcv_nxt - seq;
            if (overlap < plen) {
                size_t n = plen - overlap;
                if (c->in_len + n <= IN_CAP) {
                    memcpy(c->in + c->in_len, data + overlap, n);
                    c->in_len += n;
                    c->rcv_nxt += (uint32_t)n;
                    c->ack_pending = 1;
                    conn_drive(d, c);
                }
            }
            c->ack_pending = 1;
        } else {
            c->ack_pending = 1;
        }
    }
    if ((flags & 0x01) && seq + (uint32_t)plen == c->rcv_nxt) {   /* FIN in order */
        c->rcv_nxt++;
        c->peer_fin = 1;
        c->ack_pending = 1;
        if (c->tcp_state == TS_ESTABLISHED) c->tcp_state = TS_CLOSE_WAIT;
    }
    tcp_flush(d, c, now);
    return 1;
}

/* --------------------------------------------------------------------- listeners and lifecycle */

static int listener_open(td_listener* l, int family, uint16_t want_port)
{
    int fd, fl, one = 1;
    struct sockaddr_storage ss;
    socklen_t sl;

    memset(l, 0, sizeof(*l));
    l->fd = -1;
    fd = socket(family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == 6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    memset(&ss, 0, sizeof(ss));
    if (family == 6) {
        struct sockaddr_in6* s = (struct sockaddr_in6*)&ss;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons(want_port);
        sl = (socklen_t)sizeof(*s);
    } else {
        struct sockaddr_in* s = (struct sockaddr_in*)&ss;
        s->sin_family = AF_INET;
        s->sin_port = htons(want_port);
        sl = (socklen_t)sizeof(*s);
    }
    if (bind(fd, (struct sockaddr*)&ss, sl) < 0) {
        close(fd);
        return 0;
    }
    fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 || listen(fd, 8) < 0) {
        close(fd);
        return 0;
    }
    if (getsockname(fd, (struct sockaddr*)&ss, &sl) < 0) {
        close(fd);
        return 0;
    }
    l->fd = fd;
    l->family = family;
    l->port = ntohs(family == 6 ? ((struct sockaddr_in6*)&ss)->sin6_port : ((struct sockaddr_in*)&ss)->sin_port);
    return 1;
}

static void listener_close(td_listener* l)
{
    if (l->fd >= 0) close(l->fd);
    l->fd = -1;
    l->port = 0;
}

bt_drive* bt_drive_new(bt_store* store, const char* id, const char* tag, const bt_drive_io_hooks* io)
{
    bt_drive* d = (bt_drive*)calloc(1, sizeof(*d));
    size_t n = 0;
    int i;

    if (!d) return NULL;
    d->store = store;
    snprintf(d->id, sizeof(d->id), "%s", id);
    snprintf(d->tag, sizeof(d->tag), "%s", tag ? tag : "ts");
    if (io) d->io = *io;
    for (i = 0; i < CONNS_MAX; i++) {
        d->conns[i].fd = d->conns[i].put_fd = d->conns[i].resp_file = d->conns[i].proxy_fd = -1;
        d->conns[i].td_recv.fd = -1;
    }
    for (i = 0; i < TD_SEND_MAX; i++) {
        d->sends[i].fd = d->sends[i].file_fd = -1;
    }
    bt_taildrop_get_config(&d->td_cfg);
    if (io && io->taildrop_dir && io->taildrop_dir[0]) {
        snprintf(d->td_cfg.dir, sizeof(d->td_cfg.dir), "%s", io->taildrop_dir);
        /* Zeroed hooks mean "not set": only an explicit non-zero or negative pair changes the owner. */
        if (io->taildrop_uid != 0 || io->taildrop_gid != 0) {
            d->td_cfg.uid = io->taildrop_uid;
            d->td_cfg.gid = io->taildrop_gid;
        }
    } else if (io && (io->taildrop_uid != 0 || io->taildrop_gid != 0)) {
        d->td_cfg.uid = io->taildrop_uid;
        d->td_cfg.gid = io->taildrop_gid;
    }
    if (io && io->taildrop_min_free) d->td_cfg.min_free = io->taildrop_min_free;
    if (!d->td_cfg.dir[0]) snprintf(d->td_cfg.dir, sizeof(d->td_cfg.dir), "%s", BT_TAILDROP_DIR_DEFAULT);
    if (!d->td_cfg.min_free) d->td_cfg.min_free = BT_TAILDROP_MIN_FREE_DEFAULT;
    if (!listener_open(&d->l4, 4, 0)) {
        /* no IPv4 listener: still try IPv6 on its own */
        d->l4.fd = -1;
    }
    listener_open(&d->l6, 6, d->l4.port ? d->l4.port : 0);
    bt_drive_shares_load(store, id, d->shares, BT_DRIVE_SHARES_MAX, &n);
    d->n_shares = n > BT_DRIVE_SHARES_MAX ? BT_DRIVE_SHARES_MAX : n;
    if (d->l4.fd >= 0) BT_I("%s: taildrive peer API on port %u", d->tag, (unsigned)d->l4.port);
    else if (d->l6.fd >= 0) BT_I("%s: taildrive peer API on port %u (IPv6)", d->tag, (unsigned)d->l6.port);
    return d;
}

static void send_close(bt_drive* d, td_send* s, const char* err)
{
    int report = s->used && err && err[0] && !s->err[0];
    char peer[sizeof(s->peer)], name[sizeof(s->name)], path[sizeof(s->path)], e[sizeof(s->err)];

    if (report) {
        snprintf(peer, sizeof(peer), "%s", s->peer);
        snprintf(name, sizeof(name), "%s", s->name);
        snprintf(path, sizeof(path), "%s", s->path);
        snprintf(e, sizeof(e), "%s", err);
    }
    if (s->fd >= 0) close(s->fd);
    if (s->file_fd >= 0) close(s->file_fd);
    s->fd = s->file_fd = -1;
    s->used = 0;
    if (report && d->io.taildrop_event) {
        bt_taildrop_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.profile = d->id;
        ev.action = "failed";
        ev.name = name;
        ev.path = path;
        ev.peer = peer;
        ev.size = s->file_size;
        ev.error = e;
        d->io.taildrop_event(d->io.ctx, &ev);
    }
}

void bt_drive_free(bt_drive* d)
{
    int i;
    if (!d) return;
    for (i = 0; i < CONNS_MAX; i++)
        if (d->conns[i].used) conn_close(&d->conns[i]);
    for (i = 0; i < TD_SEND_MAX; i++)
        if (d->sends[i].used) send_close(d, &d->sends[i], NULL);
    listener_close(&d->l4);
    listener_close(&d->l6);
    free(d);
}

void bt_drive_set_netmap(bt_drive* d, const ts_netmap* nm)
{
    if (d) d->nm = nm;
}

void bt_drive_reload(bt_drive* d)
{
    size_t n = 0;
    if (!d) return;
    bt_drive_shares_load(d->store, d->id, d->shares, BT_DRIVE_SHARES_MAX, &n);
    d->n_shares = n > BT_DRIVE_SHARES_MAX ? BT_DRIVE_SHARES_MAX : n;
}

size_t bt_drive_hostinfo_services(bt_drive* d, char* out, size_t cap)
{
    size_t n = 0;
    if (!d || !out || !cap) return 0;
    out[0] = '\0';
    if (d->l4.fd < 0 && d->l6.fd < 0) return 0;
    n = b_puts(out, cap, n, ",\"Services\":[");
    if (d->l4.fd >= 0)
        n += (size_t)snprintf(out + n, cap - n, "{\"Proto\":\"peerapi4\",\"Port\":%u}", (unsigned)d->l4.port);
    if (d->l6.fd >= 0)
        n += (size_t)snprintf(out + n, cap - n, "%s{\"Proto\":\"peerapi6\",\"Port\":%u}",
                              d->l4.fd >= 0 ? "," : "", (unsigned)d->l6.port);
    n += (size_t)snprintf(out + n, cap - n, "]");
    return n;
}

static void server_read(bt_drive* d, td_conn* c, uint64_t now)
{
    while (1) {
        ssize_t n;
        size_t room;
        if (c->close_after || c->failed) break;
        room = IN_CAP - c->in_len;
        if (!room) break;
        n = recv(c->fd, c->in + c->in_len, room, 0);
        if (n > 0) {
            c->in_len += (size_t)n;
            conn_drive(d, c);
            if (c->failed) {
                conn_close(c);
                return;
            }
            if (c->resp_started) break;     /* one request per connection: Connection: close */
        } else if (n == 0) {
            if (c->is_taildrop && !c->req_complete) {
                bt_taildrop_recv_abort(&c->td_recv);
                conn_close(c);
                return;
            }
            if (!c->resp_started && c->in_len == 0) conn_close(c);
            else {
                c->close_after = 1;
                conn_http_fill(c);
            }
            return;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        } else {
            conn_close(c);
            return;
        }
    }
    if (c->used && c->out_len > c->out_off) {
        if (!server_flush(c)) {
            conn_close(c);
            return;
        }
        conn_http_fill(c);
    }
    if (c->used && c->close_after && c->resp_done && c->out_len == 0) conn_close(c);
    (void)now;
}

static void accept_conn(bt_drive* d, td_listener* l)
{
    for (;;) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof(ss);
        int fd = accept(l->fd, (struct sockaddr*)&ss, &sl), i, fl;
        td_conn* c = NULL;
        struct sockaddr_storage ls;
        socklen_t lsl = sizeof(ls);

        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        fl = fcntl(fd, F_GETFL, 0);
        if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
            close(fd);
            continue;
        }
        for (i = 0; i < CONNS_MAX; i++)
            if (!d->conns[i].used) { c = &d->conns[i]; break; }
        if (!c) {
            close(fd);
            continue;
        }
        if (!conn_init(c, 1)) {
            close(fd);
            continue;
        }
        c->fd = fd;
        memset(&ss, 0, sizeof(ss));
        memset(&ls, 0, sizeof(ls));
        if (getpeername(fd, (struct sockaddr*)&ss, &sl) == 0) {
            if (ss.ss_family == AF_INET) {
                const struct sockaddr_in* s = (const struct sockaddr_in*)&ss;
                c->src_family = 4;
                memset(c->src_addr, 0, 16);
                memcpy(c->src_addr, &s->sin_addr, 4);
            } else if (ss.ss_family == AF_INET6) {
                const struct sockaddr_in6* s = (const struct sockaddr_in6*)&ss;
                c->src_family = 6;
                memcpy(c->src_addr, &s->sin6_addr, 16);
            }
        }
        if (getsockname(fd, (struct sockaddr*)&ls, &lsl) == 0) {
            if (ls.ss_family == AF_INET) {
                const struct sockaddr_in* s = (const struct sockaddr_in*)&ls;
                c->local_family = 4;
                memset(c->local_addr, 0, 16);
                memcpy(c->local_addr, &s->sin_addr, 4);
            } else if (ls.ss_family == AF_INET6) {
                const struct sockaddr_in6* s = (const struct sockaddr_in6*)&ls;
                c->local_family = 6;
                memcpy(c->local_addr, &s->sin6_addr, 16);
            }
        }
    }
}

static void local_poll_prepare(td_conn* c, struct pollfd* out, int* n, int cap, void*** owners, void* owner)
{
    (void)owners;
    if (!c->used || c->kind != 2) return;
    if (c->proxy_fd >= 0 && *n < cap) {
        short ev = 0;
        if (c->proxy_state == PS_CONNECT || c->proxy_state == PS_SEND) ev = POLLOUT;
        else if (c->proxy_state == PS_READ) {
            if (c->proxy_rewrite || out_space(c) > 0) ev = POLLIN;
        }
        if (ev) {
            out[*n].fd = c->proxy_fd;
            out[*n].events = ev;
            out[*n].revents = 0;
            (*n)++;
        }
    }
    (void)owner;
}

/* --------------------------------------------------------------------- Taildrop: targets & send */

static uint64_t td_mono_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * SEC + (uint64_t)ts.tv_nsec;
}

static void node_disp(const ts_netmap* nm, const ts_node* node, char* out, size_t cap)
{
    ts_node_display_name(nm, node, out, cap);
    if (!out[0]) snprintf(out, cap, "peer-%lld", (long long)node->id);
}

/* A peer's peerapi target for Taildrop: IPv4 when both have one, else IPv6. */
static int node_drop_target(const ts_netmap* nm, const ts_node* node, int* out_family,
                            uint8_t out_addr[16], uint16_t* out_port)
{
    const wg_prefix* a;
    size_t j;

    if (!nm || !node || !ts_netmap_can_send_file_to(nm, node)) return 0;
    a = ts_node_addrs(nm, node);
    for (j = 0; j < node->n_addrs; j++) {
        if (a[j].family == 4 && ts_node_peerapi4(node) && self_has_family(nm, 4)) {
            *out_family = 4;
            memset(out_addr, 0, 16);
            memcpy(out_addr, a[j].addr, 4);
            *out_port = ts_node_peerapi4(node);
            return 1;
        }
    }
    for (j = 0; j < node->n_addrs; j++) {
        if (a[j].family == 6 && ts_node_peerapi6(node) && self_has_family(nm, 6)) {
            *out_family = 6;
            memcpy(out_addr, a[j].addr, 16);
            *out_port = ts_node_peerapi6(node);
            return 1;
        }
    }
    return 0;
}

static const ts_node* find_drop_target(bt_drive* d, const char* target, int* fam, uint8_t addr[16],
                                       uint16_t* port, char* disp, size_t dispcap)
{
    const ts_netmap* nm = d->nm;
    size_t i, n;
    char idtext[32];

    if (!nm || !nm->has_self || !target || !target[0]) return NULL;
    if (!ts_netmap_self_file_sharing(nm)) return NULL;
    n = ts_netmap_count(nm);
    for (i = 0; i < n; i++) {
        const ts_node* node = ts_netmap_at(nm, i);
        char name[TS_NODE_NAME_MAX + 1];
        const wg_prefix* a = ts_node_addrs(nm, node);
        int match = 0;
        size_t j;
        uint16_t p = 0;
        int f = 0;
        uint8_t ad[16];

        node_disp(nm, node, name, sizeof(name));
        if (strcmp(name, target) == 0) match = 1;
        snprintf(idtext, sizeof(idtext), "%lld", (long long)node->id);
        if (!match && strcmp(idtext, target) == 0) match = 1;
        for (j = 0; !match && j < node->n_addrs; j++) {
            char t[INET6_ADDRSTRLEN];
            if (!a[j].family) continue;
            inet_ntop(a[j].family == 6 ? AF_INET6 : AF_INET, a[j].addr, t, sizeof(t));
            if (strcmp(t, target) == 0) match = 1;
        }
        if (!match) continue;
        if (!node_drop_target(nm, node, &f, ad, &p)) continue;
        *fam = f;
        memset(addr, 0, 16);
        memcpy(addr, ad, f == 4 ? 4 : 16);
        *port = p;
        if (disp && dispcap) snprintf(disp, dispcap, "%s", name);
        return node;
    }
    return NULL;
}

size_t bt_drive_drop_target_count(const bt_drive* d)
{
    const ts_netmap* nm;
    size_t i, n, count = 0;
    if (!d || !d->nm) return 0;
    nm = d->nm;
    if (!nm->has_self || !ts_netmap_self_file_sharing(nm)) return 0;
    n = ts_netmap_count(nm);
    for (i = 0; i < n; i++) {
        const ts_node* node = ts_netmap_at(nm, i);
        int fam = 0;
        uint8_t a[16];
        uint16_t p = 0;
        if (node_drop_target(nm, node, &fam, a, &p)) count++;
    }
    return count;
}

void bt_drive_drop_target_put(const bt_drive* d, size_t idx, bt_writer* w)
{
    const ts_netmap* nm;
    size_t i, n, count = 0;
    if (!d || !d->nm || !w) return;
    nm = d->nm;
    if (!nm->has_self || !ts_netmap_self_file_sharing(nm)) return;
    n = ts_netmap_count(nm);
    for (i = 0; i < n; i++) {
        const ts_node* node = ts_netmap_at(nm, i);
        char name[TS_NODE_NAME_MAX + 1], ip[INET6_ADDRSTRLEN];
        int fam = 0, online;
        uint8_t a[16];
        uint16_t p = 0;
        if (!node_drop_target(nm, node, &fam, a, &p)) continue;
        if (count++ != idx) continue;
        node_disp(nm, node, name, sizeof(name));
        inet_ntop(fam == 6 ? AF_INET6 : AF_INET, a, ip, sizeof(ip));
        online = ts_node_online(node);
        bt_put(w, "name", name);
        bt_put(w, "address", ip);
        bt_put_u64(w, "port", p);
        bt_put(w, "online", online < 0 ? "" : online ? "1" : "0");
        bt_put_i64(w, "node_id", node->id);
        return;
    }
}

static void send_event(bt_drive* d, const td_send* s, const char* action, const char* error)
{
    bt_taildrop_event ev;
    if (!d->io.taildrop_event) return;
    memset(&ev, 0, sizeof(ev));
    ev.profile = d->id;
    ev.action = action;
    ev.name = s->name;
    ev.path = s->path;
    ev.peer = s->peer;
    ev.size = s->file_size;
    ev.error = error;
    d->io.taildrop_event(d->io.ctx, &ev);
}

static void send_fail(bt_drive* d, td_send* s, const char* err)
{
    if (!s->used) return;
    snprintf(s->err, sizeof(s->err), "%s", err && err[0] ? err : "send failed");
    if (!s->err[0]) snprintf(s->err, sizeof(s->err), "send failed");
    if (s->fd >= 0) close(s->fd);
    if (s->file_fd >= 0) close(s->file_fd);
    s->fd = s->file_fd = -1;
    send_event(d, s, "failed", s->err);
    s->used = 0;
}

int bt_drive_drop_send(bt_drive* d, const char* target, const char* path, char* err, size_t errlen)
{
    const ts_node* node;
    int fam = 0, i, slot = -1, fd, fl, rc;
    uint8_t addr[16];
    uint16_t port = 0;
    char disp[TS_NODE_NAME_MAX + 1] = "", base[BT_TAILDROP_NAME_MAX + 1], enc[3 * BT_TAILDROP_NAME_MAX + 4];
    struct stat st;
    struct sockaddr_storage ss;
    socklen_t sl;
    td_send* s;

    if (err && errlen) err[0] = '\0';
    if (!d || !path || !path[0]) {
        if (err) snprintf(err, errlen, "file= is required");
        return 0;
    }
    node = find_drop_target(d, target, &fam, addr, &port, disp, sizeof(disp));
    if (!node) {
        if (err) snprintf(err, errlen, "no such Taildrop target");
        return 0;
    }
    {
        const char* slash = strrchr(path, '/');
        const char* b = slash ? slash + 1 : path;
        if (!bt_taildrop_name_valid(b, strlen(b))) {
            if (err) snprintf(err, errlen, "invalid filename");
            return 0;
        }
        snprintf(base, sizeof(base), "%s", b);
    }
    if (strlen(path) >= sizeof(d->sends[0].path)) {
        if (err) snprintf(err, errlen, "path is too long");
        return 0;
    }
    for (i = 0; i < TD_SEND_MAX; i++)
        if (!d->sends[i].used) { slot = i; break; }
    if (slot < 0) {
        if (err) snprintf(err, errlen, "too many outgoing files");
        return 0;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err) snprintf(err, errlen, "%s: %s", path, strerror(errno));
        return 0;
    }
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        if (err) snprintf(err, errlen, "%s is not a regular file", path);
        return 0;
    }
    if (!url_encode_seg(base, strlen(base), enc, sizeof(enc))) {
        close(fd);
        if (err) snprintf(err, errlen, "filename is too long");
        return 0;
    }
    s = &d->sends[slot];
    memset(s, 0, sizeof(*s));
    s->fd = s->file_fd = -1;
    s->file_fd = fd;
    s->file_size = (uint64_t)st.st_size;
    s->file_left = s->file_size;
    snprintf(s->peer, sizeof(s->peer), "%s", disp);
    snprintf(s->name, sizeof(s->name), "%s", base);
    snprintf(s->path, sizeof(s->path), "%s", path);
    s->hdr_len = (size_t)snprintf(s->hdr, sizeof(s->hdr),
        "PUT /v0/put/%s HTTP/1.1\r\nHost: peer\r\nContent-Length: %llu\r\n"
        "Content-Type: application/octet-stream\r\nUser-Agent: bbtunneld-taildrop\r\nConnection: close\r\n\r\n",
        enc, (unsigned long long)s->file_size);
    if (s->hdr_len >= sizeof(s->hdr)) {
        close(fd);
        s->file_fd = -1;
        if (err) snprintf(err, errlen, "request is too large");
        return 0;
    }
    fd = socket(fam == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        close(s->file_fd);
        s->file_fd = -1;
        if (err) snprintf(err, errlen, "socket: %s", strerror(errno));
        return 0;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        close(fd);
        close(s->file_fd);
        s->file_fd = -1;
        if (err) snprintf(err, errlen, "socket: %s", strerror(errno));
        return 0;
    }
    memset(&ss, 0, sizeof(ss));
    if (fam == 6) {
        struct sockaddr_in6* sa = (struct sockaddr_in6*)&ss;
        sa->sin6_family = AF_INET6;
        sa->sin6_port = htons(port);
        memcpy(&sa->sin6_addr, addr, 16);
        sl = (socklen_t)sizeof(*sa);
    } else {
        struct sockaddr_in* sa = (struct sockaddr_in*)&ss;
        sa->sin_family = AF_INET;
        sa->sin_port = htons(port);
        memcpy(&sa->sin_addr, addr, 4);
        sl = (socklen_t)sizeof(*sa);
    }
    rc = connect(fd, (struct sockaddr*)&ss, sl);
    if (rc < 0 && errno != EINPROGRESS && errno != EWOULDBLOCK) {
        if (err) snprintf(err, errlen, "connect: %s", strerror(errno));
        close(fd);
        close(s->file_fd);
        s->file_fd = -1;
        return 0;
    }
    s->fd = fd;
    s->used = 1;
    s->state = rc == 0 ? 1 : 0;
    s->last_activity = td_mono_now();
    BT_I("%s: taildrop sending %s (%llu bytes) to %s", d->tag, base,
         (unsigned long long)s->file_size, disp);
    return 1;
}

/* Whether the response in s->resp is whole (headers with Content-Length reached, or no body). */
static int send_response_done(const td_send* s)
{
    const char* hdr_end;
    const char* p;
    long long cl = -1;

    if (s->resp_len < 4) return 0;
    hdr_end = strstr(s->resp, "\r\n\r\n");
    if (!hdr_end) return 0;
    if (!s->status) return 0;
    if (s->status == 204 || s->status == 304 || (s->status >= 100 && s->status < 200)) return 1;
    p = s->resp;
    while (p < hdr_end) {
        const char* eol = strstr(p, "\r\n");
        if (!eol || eol > hdr_end) break;
        if ((size_t)(eol - p) > 15 && ci_prefix(p, "Content-Length:")) {
            char tmp[32];
            hdr_set(tmp, sizeof(tmp), p + 15, (size_t)(eol - (p + 15)));
            cl = strtoll(tmp, NULL, 10);
            break;
        }
        p = eol + 2;
    }
    if (cl >= 0) return (size_t)(hdr_end + 4 - s->resp) + (size_t)cl <= s->resp_len;
    return 0;
}

static void send_io(bt_drive* d, td_send* s, const struct pollfd* pfd, uint64_t now)
{
    s->last_activity = now;
    if (s->state == 0) {
        int err = 0;
        socklen_t el = sizeof(err);
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0) err = errno;
        if (err) {
            send_fail(d, s, strerror(err));
            return;
        }
        s->state = 1;
    }
    if (s->state == 1) {
        int rounds = 0;
        while (rounds++ < 64) {
            ssize_t n;
            if (s->hdr_off < s->hdr_len) {
                n = send(s->fd, s->hdr + s->hdr_off, s->hdr_len - s->hdr_off, MSG_NOSIGNAL);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
                if (n <= 0) { send_fail(d, s, "send failed"); return; }
                s->hdr_off += (size_t)n;
                continue;
            }
            if (s->buf_off < s->buf_len) {
                n = send(s->fd, s->buf + s->buf_off, s->buf_len - s->buf_off, MSG_NOSIGNAL);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
                if (n <= 0) { send_fail(d, s, "send failed"); return; }
                s->buf_off += (size_t)n;
                if (s->buf_off >= s->buf_len) s->buf_off = s->buf_len = 0;
                continue;
            }
            if (s->file_left > 0) {
                size_t want = sizeof(s->buf);
                ssize_t r;
                if ((uint64_t)want > s->file_left) want = (size_t)s->file_left;
                r = read(s->file_fd, s->buf, want);
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) { send_fail(d, s, "read file failed"); return; }
                s->buf_len = (size_t)r;
                s->buf_off = 0;
                s->file_left -= (uint64_t)r;
                continue;
            }
            break;
        }
        if (s->hdr_off == s->hdr_len && s->buf_off == s->buf_len && s->file_left == 0) {
            if (s->file_fd >= 0) { close(s->file_fd); s->file_fd = -1; }
            s->state = 2;
        } else {
            return;
        }
    }
    if (s->state == 2) {
        if (!(pfd->revents & (POLLIN | POLLHUP | POLLERR))) return;
        for (;;) {
            char tmp[512];
            ssize_t n = recv(s->fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                size_t take = sizeof(s->resp) - 1 - s->resp_len;
                if (take > (size_t)n) take = (size_t)n;
                if (take) {
                    memcpy(s->resp + s->resp_len, tmp, take);
                    s->resp_len += take;
                    s->resp[s->resp_len] = '\0';
                }
                if (!s->status) {
                    int st = 0;
                    if (sscanf(s->resp, "HTTP/%*s %d", &st) == 1) s->status = st;
                }
                if (send_response_done(s)) break;
                continue;
            }
            if (n == 0) break;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            send_fail(d, s, "read response failed");
            return;
        }
        if (s->status >= 200 && s->status < 300) {
            BT_I("%s: taildrop sent %s to %s", d->tag, s->name, s->peer);
            send_event(d, s, "sent", NULL);
            close(s->fd);
            s->fd = -1;
            s->used = 0;
        } else {
            char e[64];
            snprintf(e, sizeof(e), "HTTP %d", s->status);
            send_fail(d, s, e);
        }
    }
}

static td_send* send_by_fd(bt_drive* d, int fd)
{
    int i;
    if (!d || fd < 0) return NULL;
    for (i = 0; i < TD_SEND_MAX; i++)
        if (d->sends[i].used && d->sends[i].fd == fd) return &d->sends[i];
    return NULL;
}

int bt_drive_pollfds(bt_drive* d, struct pollfd* out, int cap)
{
    int n = 0, i;
    if (!d) return 0;
    if (d->l4.fd >= 0 && n < cap) {
        out[n].fd = d->l4.fd;
        out[n].events = POLLIN;
        out[n].revents = 0;
        n++;
    }
    if (d->l6.fd >= 0 && n < cap) {
        out[n].fd = d->l6.fd;
        out[n].events = POLLIN;
        out[n].revents = 0;
        n++;
    }
    for (i = 0; i < TD_SEND_MAX; i++) {
        td_send* s = &d->sends[i];
        if (!s->used || s->fd < 0 || n >= cap) continue;
        out[n].fd = s->fd;
        out[n].events = (short)(s->state == 2 ? POLLIN : POLLOUT);
        out[n].revents = 0;
        n++;
    }
    for (i = 0; i < CONNS_MAX; i++) {
        td_conn* c = &d->conns[i];
        if (!c->used) continue;
        if (c->kind == 1) {
            if (n < cap) {
                out[n].fd = c->fd;
                out[n].events = (short)((!c->close_after && !c->resp_started ? POLLIN : 0) |
                                        (c->out_len > c->out_off ? POLLOUT : 0));
                out[n].revents = 0;
                if (out[n].events) n++;
            }
        } else {
            if (c->proxy_fd >= 0 && n < cap) {
                short ev = 0;
                if (c->proxy_state == PS_CONNECT) ev = POLLOUT;
                else if (c->proxy_state == PS_SEND && c->pout_off < c->pout_len) ev = POLLOUT;
                else if (c->proxy_state == PS_READ) {
                    if (c->proxy_rewrite || out_space(c) > 0) ev = POLLIN;
                }
                if (ev) {
                    out[n].fd = c->proxy_fd;
                    out[n].events = ev;
                    out[n].revents = 0;
                    n++;
                }
            }
        }
    }
    return n;
}

int bt_drive_owns(const bt_drive* d, int fd)
{
    int i;
    if (!d || fd < 0) return 0;
    if (fd == d->l4.fd || fd == d->l6.fd) return 1;
    for (i = 0; i < CONNS_MAX; i++) {
        const td_conn* c = &d->conns[i];
        if (!c->used) continue;
        if ((c->kind == 1 && c->fd == fd) || (c->kind == 2 && c->proxy_fd == fd)) return 1;
    }
    for (i = 0; i < TD_SEND_MAX; i++)
        if (d->sends[i].used && d->sends[i].fd == fd) return 1;
    return 0;
}

void bt_drive_io(bt_drive* d, const struct pollfd* pfd, uint64_t now)
{
    td_conn* c;
    if (!d || !pfd) return;
    if (pfd->fd == d->l4.fd || pfd->fd == d->l6.fd) {
        if (pfd->revents & POLLIN) accept_conn(d, pfd->fd == d->l4.fd ? &d->l4 : &d->l6);
        return;
    }
    {
        td_send* s = send_by_fd(d, pfd->fd);
        if (s) {
            send_io(d, s, pfd, now);
            return;
        }
    }
    c = conn_by_fd(d, pfd->fd);
    if (!c) return;
    if (c->kind == 1) {
        if (pfd->revents & (POLLIN | POLLHUP | POLLERR)) server_read(d, c, now);
        if (c->used && (pfd->revents & POLLOUT)) {
            if (!server_flush(c)) conn_close(c);
            else if (c->used) conn_http_fill(c);
        }
        if (c->used && c->close_after && c->resp_done && c->out_len == 0) conn_close(c);
    } else {
        proxy_io(d, c);
        if (c->used && !c->failed && c->in_len) conn_drive(d, c);
        if (c->used) {
            tcp_flush(d, c, now);
            if (c->failed) conn_close(c);
        }
    }
}

uint64_t bt_drive_tick(bt_drive* d, uint64_t now)
{
    uint64_t next = BT_NEVER;
    int i;
    if (!d) return next;
    for (i = 0; i < CONNS_MAX; i++) {
        td_conn* c = &d->conns[i];
        if (!c->used) continue;
        if (c->kind == 1) {
            if (c->out_len > c->out_off) {
                if (!server_flush(c)) {
                    conn_close(c);
                    continue;
                }
                conn_http_fill(c);
            }
            if (c->close_after && c->resp_done && c->out_len == 0) conn_close(c);
            continue;
        }
        /* local TCP: retransmissions and idle cleanup */
        if (now > c->last_activity + 120ULL * SEC) {
            conn_close(c);
            continue;
        }
        if (c->rto_at && now >= c->rto_at) {
            c->retries++;
            if (c->retries > TD_RTO_MAX) {
                conn_close(c);
                continue;
            }
            if (c->tcp_state == TS_SYN_RCVD) {
                uint8_t opts[4];
                uint16_t m = TD_MSS;
                opts[0] = 2; opts[1] = 4; opts[2] = (uint8_t)(m >> 8); opts[3] = (uint8_t)m;
                tcp_emit(d, c, 0x12, c->syn_seq, c->rcv_nxt, opts, 4, NULL, 0);
            } else if (c->our_fin && c->out_len == 0) {
                tcp_emit(d, c, 0x11, c->fin_seq, c->rcv_nxt, NULL, 0, NULL, 0);
            } else if (c->out_off > 0) {
                c->out_off = 0;             /* retransmit from snd_una */
                tcp_flush(d, c, now);
            }
            c->rto_at = now + TD_RTO_NS * (uint64_t)(1u << (c->retries > 4 ? 4 : c->retries));
        }
        tcp_flush(d, c, now);
        if (c->rto_at && c->rto_at < next) next = c->rto_at;
        if (c->failed) conn_close(c);
    }
    for (i = 0; i < TD_SEND_MAX; i++) {
        td_send* s = &d->sends[i];
        if (!s->used) continue;
        if (s->last_activity && now > s->last_activity + TD_SEND_TIMEOUT_NS) {
            send_fail(d, s, "timed out");
            continue;
        }
        if (s->last_activity && s->last_activity + TD_SEND_TIMEOUT_NS < next)
            next = s->last_activity + TD_SEND_TIMEOUT_NS;
    }
    return next;
}

int bt_drive_quad100(bt_drive* d, const uint8_t* pkt, size_t len, uint64_t now)
{
    if (!d || !pkt || len < 40) return 0;
    if ((pkt[0] >> 4) == 4) {
        if (len >= 20 && pkt[9] == 6) {
            size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
            if (ihl >= 20 && len >= ihl + 4 && memcmp(pkt + 16, quad100_4, 4) == 0) {
                uint16_t dport = (uint16_t)((pkt[ihl + 2] << 8) | pkt[ihl + 3]);
                if (dport == BT_DRIVE_LOCAL_PORT) return tcp_input(d, pkt, len, now);
            }
        }
    } else if ((pkt[0] >> 4) == 6) {
        if (pkt[6] == 6 && len >= 44 && memcmp(pkt + 24, quad100_6, 16) == 0) {
            uint16_t dport = (uint16_t)((pkt[40 + 2] << 8) | pkt[40 + 3]);
            if (dport == BT_DRIVE_LOCAL_PORT) return tcp_input(d, pkt, len, now);
        }
    }
    return 0;
}

void bt_drive_net_changed(bt_drive* d, uint64_t now)
{
    int i;
    (void)now;
    if (!d) return;
    for (i = 0; i < CONNS_MAX; i++) {
        td_conn* c = &d->conns[i];
        if (!c->used) continue;
        if (c->kind == 2) conn_close(c);
        else if (c->proxy_fd >= 0) proxy_fail(c, "network changed");
    }
    for (i = 0; i < TD_SEND_MAX; i++)
        if (d->sends[i].used) send_fail(d, &d->sends[i], "network changed");
}

void bt_drive_net_event(bt_drive* d, uint64_t now)
{
    (void)d;
    (void)now;
}

void bt_drive_describe(const bt_drive* d, bt_writer* w)
{
    uint16_t port = 0;
    if (!d) return;
    if (d->l4.fd >= 0) port = d->l4.port;
    else if (d->l6.fd >= 0) port = d->l6.port;
    bt_put(w, "drive_share", d->nm && ts_netmap_self_drive_share(d->nm) ? "1" : "0");
    bt_put(w, "drive_access", d->nm && ts_netmap_self_drive_access(d->nm) ? "1" : "0");
    if (port) bt_put_u64(w, "drive_port", port);
    bt_put_u64(w, "drive_shares", d->n_shares);
    bt_put_u64(w, "drive_peers", bt_drive_peer_count(d));
    bt_put(w, "drop_file_sharing", d->nm && ts_netmap_self_file_sharing(d->nm) ? "1" : "0");
    if (port) bt_put_u64(w, "drop_port", port);
    bt_put_u64(w, "drop_targets", bt_drive_drop_target_count(d));
    bt_put_u64(w, "drop_sending", taildrop_sending_count(d));
    bt_put_u64(w, "drop_receiving", taildrop_receiving_count(d));
}

size_t bt_drive_drop_sending(const bt_drive* d)
{
    return taildrop_sending_count(d);
}

size_t bt_drive_drop_receiving(const bt_drive* d)
{
    return taildrop_receiving_count(d);
}

int bt_drive_drop_file_sharing(const bt_drive* d)
{
    return d && d->nm && ts_netmap_self_file_sharing(d->nm);
}

size_t bt_drive_drop_dir(const bt_drive* d, char* out, size_t cap)
{
    size_t n;
    if (!d || !out || !cap) return 0;
    n = strlen(d->td_cfg.dir);
    if (n >= cap) n = cap - 1;
    memcpy(out, d->td_cfg.dir, n);
    out[n] = '\0';
    return n;
}

uint64_t bt_drive_drop_min_free(const bt_drive* d)
{
    return d ? d->td_cfg.min_free : BT_TAILDROP_MIN_FREE_DEFAULT;
}

uint16_t bt_drive_peerapi_port(const bt_drive* d)
{
    if (!d) return 0;
    if (d->l4.fd >= 0) return d->l4.port;
    if (d->l6.fd >= 0) return d->l6.port;
    return 0;
}

size_t bt_drive_peer_count(const bt_drive* d)
{
    const ts_netmap* nm;
    size_t i, n, count = 0;
    if (!d || !d->nm) return 0;
    nm = d->nm;
    if (!ts_netmap_self_drive_access(nm)) return 0;
    n = ts_netmap_count(nm);
    for (i = 0; i < n; i++) {
        const ts_node* node = ts_netmap_at(nm, i);
        char disp[TS_NODE_NAME_MAX + 1];
        int fam = 0;
        uint8_t addr[16];
        uint16_t port = 0;
        ts_node_display_name(nm, node, disp, sizeof(disp));
        if (peer_target((bt_drive*)d, disp, &fam, addr, &port)) count++;
    }
    return count;
}

void bt_drive_peer_put(const bt_drive* d, size_t idx, bt_writer* w)
{
    const ts_netmap* nm;
    size_t i, n, count = 0;
    if (!d || !d->nm || !w) return;
    nm = d->nm;
    if (!ts_netmap_self_drive_access(nm)) return;
    n = ts_netmap_count(nm);
    for (i = 0; i < n; i++) {
        const ts_node* node = ts_netmap_at(nm, i);
        char disp[TS_NODE_NAME_MAX + 1], ip[INET6_ADDRSTRLEN];
        int fam = 0;
        uint8_t addr[16];
        uint16_t port = 0;
        ts_node_display_name(nm, node, disp, sizeof(disp));
        if (!peer_target((bt_drive*)d, disp, &fam, addr, &port)) continue;
        if (count++ != idx) continue;
        bt_put(w, "name", disp);
        inet_ntop(fam == 6 ? AF_INET6 : AF_INET, addr, ip, sizeof(ip));
        bt_put(w, "address", ip);
        bt_put_u64(w, "port", port);
        bt_put(w, "url", "http://100.100.100.100:8080/");
        return;
    }
}
