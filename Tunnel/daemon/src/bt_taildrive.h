/*
 * bt_taildrive - Taildrive (docs/TAILSCALE.md, section 11f): folders shared from this node over
 * the tailnet with WebDAV, the peer API that serves them, and the local WebDAV view of remote
 * nodes' shares at 100.100.100.100:8080 (fd7a:115c:a1e0::53:8080), as Tailscale's client has.
 *
 * Sharing       a node attribute "drive:share" (node.CapMap) turns on the server: shares named by
 *               the user (tailscale.drive.add) under the peer API at /v0/drive/. A peer that
 *               opens /v0/drive/ needs a PacketFilter grant "tailscale.com/cap/drive" for the
 *               share ({"shares":["*"],"access":"rw"}); the port is advertised in our Hostinfo
 *               Services as peerapi4 / peerapi6, as Tailscaled does, and the listener belongs to
 *               the tunnel's netns path (a socket on all addresses; the source address must be a
 *               node in the netmap).
 * Access        a node attribute "drive:access" lists peers that are online, expose peerAPI and
 *               are granted "tailscale.com/cap/drive-sharer" to us (filters). Their shares are
 *               exposed to local WebDAV clients as /<domain>/<peer>/<share>/... at QUAD100:8080;
 *               the daemon terminates that TCP itself (packets read from the tun), because
 *               100.100.100.100 is not a kernel address (as MagicDNS's 53 is not).
 *
 * Everything is bounded and single-threaded, as the rest of the daemon. Shares live in the state
 * directory beside the profile (<id> -> drive_<id>), one file per Tailscale profile.
 */

#ifndef BT_TAILDRIVE_H
#define BT_TAILDRIVE_H

#include <poll.h>
#include <stddef.h>
#include <stdint.h>

#include "bt_proto.h"
#include "bt_store.h"
#include "ts_netmap.h"

#define BT_DRIVE_LOCAL_PORT     8080
#define BT_DRIVE_NAME_MAX       64
#define BT_DRIVE_PATH_MAX       512
#define BT_DRIVE_SHARES_MAX     16

typedef struct {
    char name[BT_DRIVE_NAME_MAX + 1];
    char path[BT_DRIVE_PATH_MAX + 1];
} bt_drive_share;

typedef struct {
    void* ctx;
    /* An answer for a local TCP connection to 100.100.100.100:8080 goes back through the tun. */
    void (*to_tun)(void* ctx, const uint8_t* pkt, size_t len);
} bt_drive_io_hooks;

typedef struct bt_drive bt_drive;

/* --- shares on disk (also used by the control socket) ------------------------------------- */

/* Loads the profile's shares into out (normalized). 1 on success (0 shares when the file is not
 * there); 0 when the file is broken or beyond the limits (n set to what fitted). */
int bt_drive_shares_load(bt_store* s, const char* id, bt_drive_share* out, size_t cap, size_t* n);

/* Normalizes a share name as Tailscale does: lower case, trimmed, a-z 0-9 _ space ( ). 1 when
 * it is a name at all (fits out). */
int bt_drive_name_normalize(const char* in, char* out, size_t cap);

/* Adds or replaces a share; path must be an existing directory. 1 on success, else 0 with err. */
int bt_drive_share_add(bt_store* s, const char* id, const char* name, const char* path,
                       char* norm, size_t normcap, char* err, size_t errlen);

/* Removes a share by (normalized) name. 1 when it was there. */
int bt_drive_share_remove(bt_store* s, const char* id, const char* name, char* err, size_t errlen);

/* Removes every share of a deleted profile. 1 when done (missing file is fine). */
int bt_drive_shares_clear(bt_store* s, const char* id);

/* --- the live Taildrive side of one Tailscale tunnel --------------------------------------- */

bt_drive* bt_drive_new(bt_store* store, const char* id, const char* tag, const bt_drive_io_hooks* io);
void      bt_drive_free(bt_drive* d);

/* The netmap moves with the tunnel; bt_drive reads it on demand (valid until the tunnel stops). */
void bt_drive_set_netmap(bt_drive* d, const ts_netmap* nm);

/* The profile's shares changed on disk (control socket): reload them. */
void bt_drive_reload(bt_drive* d);

/* Hostinfo JSON member for our peer API services: `,"Services":[...]` (0 when no port is bound).
 * Written into out for hostinfo's buffer. */
size_t bt_drive_hostinfo_services(bt_drive* d, char* out, size_t cap);

int      bt_drive_pollfds(bt_drive* d, struct pollfd* out, int cap);
int      bt_drive_owns(const bt_drive* d, int fd);
void     bt_drive_io(bt_drive* d, const struct pollfd* pfd, uint64_t now);
uint64_t bt_drive_tick(bt_drive* d, uint64_t now);

/* A packet read from the tun: 1 when it was for the local Taildrive WebDAV (100.100.100.100:8080
 * or fd7a:115c:a1e0::53:8080, TCP) and was consumed. */
int bt_drive_quad100(bt_drive* d, const uint8_t* pkt, size_t len, uint64_t now);

void bt_drive_net_changed(bt_drive* d, uint64_t now);
void bt_drive_net_event(bt_drive* d, uint64_t now);

/* For status/profile.get: drive_share, drive_access, drive_port, drive_shares, drive_peers. */
void   bt_drive_describe(const bt_drive* d, bt_writer* w);
size_t bt_drive_peer_count(const bt_drive* d);
void   bt_drive_peer_put(const bt_drive* d, size_t i, bt_writer* w);

#endif /* BT_TAILDRIVE_H */
