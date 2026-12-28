/*
 * bt_taildrop - see bt_taildrop.h.
 */

#define _GNU_SOURCE

#include "bt_taildrop.h"
#include "bt_log.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

static bt_taildrop_cfg global_cfg;

void bt_taildrop_config_defaults(bt_taildrop_cfg* out)
{
    const char* env;
    memset(out, 0, sizeof(*out));
    snprintf(out->dir, sizeof(out->dir), "%s", BT_TAILDROP_DIR_DEFAULT);
    out->uid = -1;
    out->gid = -1;
    out->min_free = BT_TAILDROP_MIN_FREE_DEFAULT;
    env = getenv("BT_TAILDROP_DIR");
    if (env && *env) snprintf(out->dir, sizeof(out->dir), "%s", env);
    env = getenv("BT_TAILDROP_MIN_FREE");
    if (env && *env) {
        char* end = NULL;
        unsigned long long v = strtoull(env, &end, 10);
        if (end && end != env && v) out->min_free = (uint64_t)v;
    }
}

void bt_taildrop_set_config(const bt_taildrop_cfg* cfg)
{
    if (!cfg) {
        bt_taildrop_config_defaults(&global_cfg);
        return;
    }
    global_cfg = *cfg;
    if (!global_cfg.dir[0]) snprintf(global_cfg.dir, sizeof(global_cfg.dir), "%s", BT_TAILDROP_DIR_DEFAULT);
    if (!global_cfg.min_free) global_cfg.min_free = BT_TAILDROP_MIN_FREE_DEFAULT;
}

void bt_taildrop_get_config(bt_taildrop_cfg* out)
{
    if (!out) return;
    if (!global_cfg.dir[0]) bt_taildrop_config_defaults(&global_cfg);
    *out = global_cfg;
}

/* --------------------------------------------------------------------- filename rules */

/* Decodes one UTF-8 code point, returning 0 on invalid encoding. */
static int utf8_decode(const unsigned char* s, size_t len, size_t* i, uint32_t* cp)
{
    unsigned c;
    size_t need, k;
    uint32_t v;

    if (*i >= len) return 0;
    c = s[*i];
    if (c < 0x80) {
        *cp = c;
        (*i)++;
        return 1;
    }
    if (c >= 0xc2 && c <= 0xdf) { need = 1; v = c & 0x1f; }
    else if (c >= 0xe0 && c <= 0xef) { need = 2; v = c & 0x0f; }
    else if (c >= 0xf0 && c <= 0xf4) { need = 3; v = c & 0x07; }
    else return 0;
    if (*i + need >= len) return 0;
    for (k = 1; k <= need; k++) {
        unsigned cc = s[*i + k];
        if ((cc & 0xc0) != 0x80) return 0;
        v = (v << 6) | (cc & 0x3f);
    }
    if ((need == 2 && v < 0x800) || (need == 3 && (v < 0x10000 || v > 0x10ffff))) return 0;
    if (v >= 0xd800 && v <= 0xdfff) return 0;
    *cp = v;
    *i += need + 1;
    return 1;
}

static int unicode_space(uint32_t c)
{
    return c == 0x20 || (c >= 0x09 && c <= 0x0d) || c == 0x85 || c == 0xa0 || c == 0x1680 ||
           (c >= 0x2000 && c <= 0x200a) || c == 0x2028 || c == 0x2029 || c == 0x202f ||
           c == 0x205f || c == 0x3000;
}

/* unicode.IsGraphic, approximately: letters, marks, numbers, punctuation, symbols and spaces (Zs);
 * controls, surrogates, private-use? Go IsGraphic excludes Cc/Cf/Cs/Co/Cn/Zl/Zp. */
static int unicode_graphic(uint32_t c)
{
    if (c < 0x20 || c == 0x7f) return 0;
    if (c >= 0x80 && c <= 0x9f) return 0;
    if (c == 0x2028 || c == 0x2029) return 0;
    if (c >= 0x200b && c <= 0x200f) return 0;
    if (c >= 0x202a && c <= 0x202e) return 0;
    if (c >= 0x2060 && c <= 0x206f) return 0;
    if (c >= 0xfeff && c <= 0xfeff) return 0;
    if (c >= 0xfff9 && c <= 0xfffb) return 0;
    if (c >= 0xe000 && c <= 0xf8ff) return 0;
    if (c >= 0xf0000 && c <= 0xffffd) return 0;
    if (c >= 0x100000 && c <= 0x10fffd) return 0;
    return 1;
}

int bt_taildrop_name_valid(const char* name, size_t len)
{
    size_t i = 0, n;
    uint32_t first = 0, last = 0;

    if (!name || !len || len > BT_TAILDROP_NAME_MAX) return 0;
    if (memchr(name, '\0', len)) return 0;
    n = len;
    if ((n >= 8 && memcmp(name + n - 8, ".partial", 8) == 0) ||
        (n >= 8 && memcmp(name + n - 8, ".deleted", 8) == 0))
        return 0;
    if ((n == 1 && name[0] == '.') || (n == 2 && name[0] == '.' && name[1] == '.')) return 0;
    while (i < n) {
        uint32_t cp;
        if (!utf8_decode((const unsigned char*)name, n, &i, &cp)) return 0;
        if (!first) first = cp;
        last = cp;
        if (!unicode_graphic(cp)) return 0;
        if (cp > 0x7f) continue;
        switch ((char)cp) {
        case '/': case '\\': case ':': case '*': case '"': case '<': case '>': case '|':
            return 0;
        default:
            break;
        }
    }
    if (unicode_space(first) || unicode_space(last)) return 0;
    return 1;
}

/* One extension token of Go's regexp `[a-zA-Z0-9]{0,3}[a-zA-Z][a-zA-Z0-9]{0,3}`: 1..7 ASCII
 * alphanumerics with at least one letter. */
static int ext_token(const char* s, size_t len)
{
    size_t i;
    int letter = 0;
    if (!len || len > 7) return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'a' && c <= 'z') letter = 1;
        else if (c >= 'A' && c <= 'Z') letter = 1;
        else if (!(c >= '0' && c <= '9')) return 0;
    }
    return letter;
}

/* Length of the extension suffix matched by (\.[token])*$ on s (0 when none). */
static size_t ext_suffix_len(const char* s, size_t len)
{
    size_t best = 0, i;
    /* The regex finds the leftmost dot whose remainder is a sequence of valid tokens. */
    for (i = 0; i < len; i++) {
        size_t p = i, ok = 1;
        if (s[i] != '.') continue;
        while (p < len) {
            size_t q;
            if (s[p] != '.') { ok = 0; break; }
            p++;
            q = p;
            while (q < len && s[q] != '.') q++;
            if (!ext_token(s + p, q - p)) { ok = 0; break; }
            p = q;
        }
        if (ok) { best = len - i; break; }
    }
    return best;
}

int bt_taildrop_next_name(const char* name, char* out, size_t cap)
{
    size_t n, ext, base_len, num_start = 0;
    const char* scan;
    unsigned long long num = 0;
    int have_base = 0;

    if (!name || !out || !cap) return 0;
    n = strlen(name);
    scan = name[0] == '.' ? name + 1 : name;
    ext = ext_suffix_len(scan, strlen(scan));
    if (ext > n) ext = 0;
    base_len = n - ext;
    /* rxNumberSuffix = / \([0-9]+\)$/ matched anywhere; LastIndex(" (") gives the split. */
    for (size_t i = base_len; i >= 2; i--) {
        if (name[i - 2] == ' ' && name[i - 1] == '(' ) { }
    }
    /* find a trailing " (N)" of the base */
    if (base_len >= 4 && name[base_len - 1] == ')') {
        size_t i = base_len - 2;
        while (i > 0 && name[i] >= '0' && name[i] <= '9') i--;
        if (name[i] == '(' && i > 0 && name[i - 1] == ' ') {
            num_start = i - 1;
            have_base = 1;
            for (size_t k = i + 1; k + 1 < base_len; k++) {
                if (num > (~0ULL - 9) / 10) { num = 0; break; }
                num = num * 10 + (unsigned long long)(name[k] - '0');
            }
            if (num == 0) have_base = 0;
        }
    }
    if (have_base && num_start < base_len) {
        base_len = num_start;
        num = num + 1;
    } else {
        num = 1;
    }
    {
        char tail[64], tmp[BT_TAILDROP_NAME_MAX + 64];
        int tl = snprintf(tail, sizeof(tail), " (%llu)", num);
        size_t total;
        if (tl < 0) return 0;
        total = base_len + (size_t)tl + ext;
        if (total >= sizeof(tmp) || total + 1 > cap) return 0;
        /* Build apart: `name` and `out` may be the same buffer. */
        memcpy(tmp, name, base_len);
        memcpy(tmp + base_len, tail, (size_t)tl);
        memcpy(tmp + base_len + (size_t)tl, name + (n - ext), ext);
        tmp[total] = '\0';
        memcpy(out, tmp, total + 1);
    }
    return 1;
}

uint16_t bt_taildrop_peerapi_port(int family, const uint8_t* addr, unsigned try)
{
    uint8_t b[3];

    if (!addr) return 0;
    (void)family;
    b[0] = addr[family == 6 ? 13 : 1];
    b[1] = addr[family == 6 ? 14 : 2];
    b[2] = addr[family == 6 ? 15 : 3];
    b[0] = (uint8_t)(b[0] + (uint8_t)try);
    {
        /* CRC-32 (IEEE 802.3), as hash/crc32.ChecksumIEEE. */
        uint32_t crc = 0xffffffffu;
        size_t i;
        int k;
        for (i = 0; i < 3; i++) {
            crc ^= b[i];
            for (k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(crc & 1u)));
        }
        crc = ~crc;
        return (uint16_t)((32u << 10) | (crc & 0xffffu));
    }
}

/* --------------------------------------------------------------------- storage */

static int mkdir_p(const char* path, int uid, int gid)
{
    char tmp[BT_TAILDROP_DIR_MAX + 1];
    size_t n = strlen(path), i;
    struct stat st;

    if (!n || n >= sizeof(tmp)) return 0;
    memcpy(tmp, path, n + 1);
    while (n > 1 && tmp[n - 1] == '/') tmp[--n] = '\0';
    if (lstat(tmp, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) return 0;
        return 1;
    }
    for (i = 1; i <= n; i++) {
        if (tmp[i] != '/' && tmp[i] != '\0') continue;
        {
            char save = tmp[i];
            tmp[i] = '\0';
            if (tmp[0] && lstat(tmp, &st) != 0) {
                if (mkdir(tmp, 0775) < 0 && errno != EEXIST) return 0;
                if ((uid >= 0 || gid >= 0) && chown(tmp, (uid_t)uid, (gid_t)gid) < 0) { /* best effort */ }
            } else if (lstat(tmp, &st) == 0 && !S_ISDIR(st.st_mode)) {
                return 0;
            }
            tmp[i] = save;
        }
    }
    if (lstat(tmp, &st) < 0 || !S_ISDIR(st.st_mode)) return 0;
    if (uid >= 0 || gid >= 0) chown(tmp, (uid_t)uid, (gid_t)gid);
    return 1;
}

void bt_taildrop_ensure_dir(const bt_taildrop_cfg* cfg)
{
    if (!cfg || !cfg->dir[0]) return;
    if (!mkdir_p(cfg->dir, cfg->uid, cfg->gid)) {
        if (errno != EEXIST) BT_W("taildrop: cannot create %s: %s", cfg->dir, strerror(errno));
    }
}

static int free_bytes(const char* dir, uint64_t* out)
{
    struct statvfs sv;
    if (statvfs(dir, &sv) < 0) return 0;
    /* Guard against overflow on 32-bit off_t/fsblkcnt_t. */
    if (sv.f_frsize && sv.f_bavail > (~0ULL) / (uint64_t)sv.f_frsize) return 0;
    *out = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
    return 1;
}

int bt_taildrop_space_ok(const bt_taildrop_cfg* cfg, uint64_t add, int* status, char* err, size_t errlen)
{
    uint64_t freeb = 0, need;
    if (!cfg || !cfg->dir[0]) {
        if (status) *status = 403;
        if (err) snprintf(err, errlen, "Taildrop disabled");
        return 0;
    }
    bt_taildrop_ensure_dir(cfg);
    if (!free_bytes(cfg->dir, &freeb)) {
        if (status) *status = 500;
        if (err) snprintf(err, errlen, "cannot check free space: %s", strerror(errno));
        return 0;
    }
    need = cfg->min_free;
    if (add > (~0ULL) - need || add + need > freeb) {
        if (status) *status = 507;
        if (err) snprintf(err, errlen, "not enough free space");
        return 0;
    }
    if (status) *status = 0;
    return 1;
}

int bt_taildrop_recv_begin(const bt_taildrop_cfg* cfg, const char* name, long long content_length,
                           bt_taildrop_recv* r, int* status, char* err, size_t errlen)
{
    char tmp[BT_TAILDROP_DIR_MAX + BT_TAILDROP_NAME_MAX + 32];
    int fd, attempt;

    if (r) memset(r, 0, sizeof(*r));
    if (status) *status = 0;
    if (err && errlen) err[0] = '\0';
    if (!r) return 0;
    r->fd = -1;
    if (!cfg || !cfg->dir[0]) {
        if (status) *status = 403;
        if (err) snprintf(err, errlen, "Taildrop disabled");
        return 0;
    }
    if (!bt_taildrop_name_valid(name, strlen(name))) {
        if (status) *status = 400;
        if (err) snprintf(err, errlen, "invalid filename");
        return 0;
    }
    if (content_length >= 0) {
        if (!bt_taildrop_space_ok(cfg, (uint64_t)content_length, status, err, errlen)) return 0;
    } else if (!bt_taildrop_space_ok(cfg, 0, status, err, errlen)) {
        return 0;
    }
    bt_taildrop_ensure_dir(cfg);
    snprintf(r->name, sizeof(r->name), "%s", name);
    r->has_declared = content_length >= 0;
    r->declared = content_length >= 0 ? (uint64_t)content_length : 0;
    r->written = 0;
    r->last_space_check = 0;
    fd = -1;
    for (attempt = 0; attempt < 64; attempt++) {
        if (attempt == 0)
            snprintf(tmp, sizeof(tmp), "%s/%s.partial", cfg->dir, name);
        else
            snprintf(tmp, sizeof(tmp), "%s/.bbtunnel-%d-%d.partial", cfg->dir, (int)getpid(), attempt);
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd >= 0) break;
        if (errno != EEXIST) break;
    }
    if (fd < 0) {
        if (status) *status = (errno == EEXIST) ? 409 : 500;
        if (err) snprintf(err, errlen, "cannot create the file: %s", strerror(errno));
        return 0;
    }
    snprintf(r->partial, sizeof(r->partial), "%s", tmp);
    r->fd = fd;
    return 1;
}

int bt_taildrop_recv_write(bt_taildrop_recv* r, const bt_taildrop_cfg* cfg, const char* data, size_t len,
                           int* status, char* err, size_t errlen)
{
    size_t off = 0;

    if (status) *status = 0;
    if (!r || r->fd < 0) {
        if (status) *status = 400;
        if (err) snprintf(err, errlen, "no transfer");
        return 0;
    }
    if (len > 0 && r->written / (4ULL * 1024 * 1024) != (r->written + len) / (4ULL * 1024 * 1024)) {
        if (!bt_taildrop_space_ok(cfg, len, status, err, errlen)) {
            bt_taildrop_recv_abort(r);
            return 0;
        }
        r->last_space_check = r->written;
    }
    while (off < len) {
        ssize_t w = write(r->fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            if (status) *status = (errno == ENOSPC || errno == EDQUOT) ? 507 : 500;
            if (err) snprintf(err, errlen, "cannot write the file: %s", strerror(errno));
            bt_taildrop_recv_abort(r);
            return 0;
        }
        off += (size_t)w;
        r->written += (uint64_t)w;
    }
    return 1;
}

static int final_candidate(const bt_taildrop_cfg* cfg, const char* name, char* out, size_t cap)
{
    char cur[BT_TAILDROP_NAME_MAX + 1], next[BT_TAILDROP_NAME_MAX + 1];
    unsigned tries;

    snprintf(cur, sizeof(cur), "%s", name);
    for (tries = 0; tries < 10000; tries++) {
        struct stat st;
        if (snprintf(out, cap, "%s/%s", cfg->dir, cur) >= (int)cap) return 0;
        if (lstat(out, &st) != 0 && errno == ENOENT) return 1;
        if (!bt_taildrop_next_name(cur, next, sizeof(next))) return 0;
        memcpy(cur, next, sizeof(cur));
    }
    return 0;
}

int bt_taildrop_recv_finish(bt_taildrop_recv* r, const bt_taildrop_cfg* cfg, char* final_name, size_t cap,
                            int* status, char* err, size_t errlen)
{
    char out[BT_TAILDROP_DIR_MAX + BT_TAILDROP_NAME_MAX + 32];
    const char* base;

    if (status) *status = 0;
    if (err && errlen) err[0] = '\0';
    if (!r || r->fd < 0) {
        if (status) *status = 400;
        if (err) snprintf(err, errlen, "no transfer");
        return 0;
    }
    if (r->has_declared && r->written != r->declared) {
        if (status) *status = 400;
        if (err) snprintf(err, errlen, "short body");
        bt_taildrop_recv_abort(r);
        return 0;
    }
    if (fsync(r->fd) < 0 && errno != EINVAL && errno != EROFS) {
        if (status) *status = 500;
        if (err) snprintf(err, errlen, "fsync: %s", strerror(errno));
        bt_taildrop_recv_abort(r);
        return 0;
    }
    if (close(r->fd) < 0) {
        r->fd = -1;
        if (status) *status = 500;
        if (err) snprintf(err, errlen, "close: %s", strerror(errno));
        unlink(r->partial);
        r->partial[0] = '\0';
        return 0;
    }
    r->fd = -1;
    if (cfg && (cfg->uid >= 0 || cfg->gid >= 0)) chown(r->partial, (uid_t)cfg->uid, (gid_t)cfg->gid);
    chmod(r->partial, 0644);
    if (!final_candidate(cfg, r->name, out, sizeof(out))) {
        if (status) *status = 500;
        if (err) snprintf(err, errlen, "cannot find a free name");
        unlink(r->partial);
        r->partial[0] = '\0';
        return 0;
    }
    if (rename(r->partial, out) < 0) {
        if (status) *status = 500;
        if (err) snprintf(err, errlen, "cannot save the file: %s", strerror(errno));
        unlink(r->partial);
        r->partial[0] = '\0';
        return 0;
    }
    r->partial[0] = '\0';
    base = strrchr(out, '/');
    base = base ? base + 1 : out;
    if (final_name && cap) snprintf(final_name, cap, "%s", base);
    return 1;
}

void bt_taildrop_recv_abort(bt_taildrop_recv* r)
{
    if (!r) return;
    if (r->fd >= 0) {
        close(r->fd);
        r->fd = -1;
    }
    if (r->partial[0]) {
        unlink(r->partial);
        r->partial[0] = '\0';
    }
}
