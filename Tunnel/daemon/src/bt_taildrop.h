/*
 * bt_taildrop - Taildrop (docs/TAILSCALE.md, section 11d): the file-name rules, storage of
 * received files and the cleanup helpers. The HTTP side lives in bt_taildrive's peer API (one
 * listener serves Taildrive's WebDAV and Taildrop's /v0/put/).
 *
 * Received files go to `dir` (on the phone /accounts/1000/shared/downloads/Taildrop) through a
 * `<name>.partial` file created with O_CREAT|O_EXCL|O_NOFOLLOW, renamed to the final name when
 * complete; a name already taken becomes "name (1).ext", as Tailscale does. A transfer is refused
 * when less than `min_free` bytes (200 MB by default) would remain after it. Files and the folder
 * belong to `uid:gid` when those are set (the app's user, bbundeld --owner).
 *
 * The rules of names and the next-name sequence are pure functions and are covered by
 * daemon/test/test_taildrop.c.
 */

#ifndef BT_TAILDROP_H
#define BT_TAILDROP_H

#include <poll.h>
#include <stddef.h>
#include <stdint.h>

#define BT_TAILDROP_DIR_DEFAULT     "/accounts/1000/shared/downloads/Taildrop"
#define BT_TAILDROP_DIR_MAX         512
#define BT_TAILDROP_NAME_MAX        255
#define BT_TAILDROP_MIN_FREE_DEFAULT (200ULL * 1024 * 1024)
#define BT_TAILDROP_RECV_MAX        2       /* simultaneous incoming files */

typedef struct {
    char     dir[BT_TAILDROP_DIR_MAX + 1];
    int      uid;                           /* -1: leave owner alone */
    int      gid;
    uint64_t min_free;                      /* bytes that must remain free after a transfer */
} bt_taildrop_cfg;

/* What happened, for the daemon's clients: action is "received", "sent" or "failed". */
typedef struct bt_taildrop_event {
    const char* profile;
    const char* action;
    const char* name;
    const char* path;
    const char* peer;
    uint64_t    size;
    const char* error;
} bt_taildrop_event;

typedef struct {
    int      fd;                            /* -1 when unused */
    char     name[BT_TAILDROP_NAME_MAX + 1];
    char     partial[BT_TAILDROP_DIR_MAX + 4 * BT_TAILDROP_NAME_MAX];
    uint64_t written;
    uint64_t declared;
    int      has_declared;
    uint64_t last_space_check;
} bt_taildrop_recv;

/* Process-wide defaults used by tunnels (main sets theme from --taildrop/--owner). */
void bt_taildrop_set_config(const bt_taildrop_cfg* cfg);
void bt_taildrop_get_config(bt_taildrop_cfg* out);
void bt_taildrop_config_defaults(bt_taildrop_cfg* out);

/* A base filename as Taildrop accepts it: valid UTF-8, at most 255 bytes, no surrounding
 * whitespace, graphic characters only, none of / \ : * " < > |, not "." or "..", no .partial or
 * .deleted suffix. 1 when valid. */
int  bt_taildrop_name_valid(const char* name, size_t len);

/* The next free name in Tailscale's sequence: "Foo.jpg" -> "Foo (1).jpg". Writes into out (cap > 0);
 * returns 1 when it fit. */
int  bt_taildrop_next_name(const char* name, char* out, size_t cap);

/* (32 << 10) | crc32(last three bytes of the address), with the first hashed byte + try, as
 * Tailscale's peerAPIServer.listen tries up to 5 ports then falls back to an ephemeral one. */
uint16_t bt_taildrop_peerapi_port(int family, const uint8_t* addr, unsigned try);

/* Storage. `status` receives an HTTP-ish status (0/400/409/500/507) and err a short text. */
void bt_taildrop_ensure_dir(const bt_taildrop_cfg* cfg);
int  bt_taildrop_space_ok(const bt_taildrop_cfg* cfg, uint64_t add, int* status, char* err, size_t errlen);
int  bt_taildrop_recv_begin(const bt_taildrop_cfg* cfg, const char* name, long long content_length,
                            bt_taildrop_recv* r, int* status, char* err, size_t errlen);
int  bt_taildrop_recv_write(bt_taildrop_recv* r, const bt_taildrop_cfg* cfg, const char* data, size_t len,
                            int* status, char* err, size_t errlen);
/* Closes and renames to a free final name; final_name (when non-NULL) gets its basename. */
int  bt_taildrop_recv_finish(bt_taildrop_recv* r, const bt_taildrop_cfg* cfg, char* final_name, size_t cap,
                             int* status, char* err, size_t errlen);
void bt_taildrop_recv_abort(bt_taildrop_recv* r);

#endif /* BT_TAILDROP_H */
