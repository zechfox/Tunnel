/*
 * bt_ssh - the Tailscale SSH server (docs/TAILSCALE.md, section 11e): the daemon's own SSH server
 * on the node's tailnet address, port 22, with the tailnet's identity and SSHPolicy instead of
 * SSH keys. A peer that is a node of the netmap connects as usual and is authenticated as
 * "none" (or password, or publickey, all the same: the Tailscale identity decides), mapped to a
 * local user by the matching SSHPolicy rule, and runs a shell or a command with pipes or a PTY.
 *
 *   wire       port 22 on the node's tailnet addresses is intercepted in the tun path (like
 *              tailscaled's netstack), before the kernel sees it: the phone's own root sshd on
 *              *:22 keeps working, and a userspace TCP endpoint carries the SSH stream. Only peers
 *              of the netmap are served.
 *   transport  SSH-2: curve25519-sha256, ssh-ed25519 host key, aes128-ctr, hmac-sha2-256
 *   auth       SSHPolicy from the netmap (ts_netmap_ssh_eval): accept, reject, or check mode
 *              (HoldAndDelegate, through the hook; bt_tailscale answers over the control Noise
 *              connection)
 *   session    one session channel per connection: shell, exec, pty-req, env, window-change,
 *              signal, exit-status; stdin/stdout/stderr; window flow control
 *
 * Non-blocking, single-threaded: the daemon's poll loop drives it with pollfds, owns, io and tick,
 * as it drives bt_tailscale. Everything from the network is bounded and refused rather than
 * guessed. The host key is the profile's Ed25519 seed (ts_profile.ssh_host_key).
 */

#ifndef BT_SSH_H
#define BT_SSH_H

#include <poll.h>
#include <stddef.h>
#include <stdint.h>

#include "bt_proto.h"
#include "ts_netmap.h"

#define BT_SSH_PORT_DEFAULT 22

typedef struct bt_ssh bt_ssh;

typedef struct {
    void* ctx;

    /* Send one IP packet to a tailnet peer (the daemon's engine does it). 1 on success. */
    int (*send_pkt)(void* ctx, const uint8_t* pkt, size_t len);

    /*
     * Check mode (Action.HoldAndDelegate): ask control for the next SSH action at the full URL
     * (variables already expanded), over the control Noise connection. Returns a token > 0 that
     * bt_ssh_hold_reply will name, or 0 when it cannot go now (bt_ssh retries later).
     * NULL: check mode is refused with a message.
     */
    int (*hold)(void* ctx, const char* url);
} bt_ssh_hooks;

bt_ssh* bt_ssh_new(const char* tag, const bt_ssh_hooks* hooks);
void    bt_ssh_free(bt_ssh* ssh);

/* The profile's SSH settings: the server runs only when enabled and the host key is there. */
void bt_ssh_config(bt_ssh* ssh, int enabled, const uint8_t host_key[32], int has_host_key);

/* The port intercepted on our tailnet addresses and used as the local TCP port (default 22). */
void bt_ssh_set_port(bt_ssh* ssh, uint16_t port);

/* The netmap to take identities, policy and our own addresses from. */
void bt_ssh_set_netmap(bt_ssh* ssh, const ts_netmap* nm);

/* The netmap's SSHPolicy/UserProfiles changed: close established sessions the new policy no longer
 * allows (tailssh's OnPolicyChange). */
void bt_ssh_policy_changed(bt_ssh* ssh);

/* Reconciles state with settings/netmap (kept for the daemon's hooks; currently a no-op). */
void bt_ssh_sync(bt_ssh* ssh, uint64_t now);

/* One IP packet from the tunnel destined to us: 1 when it was our SSH port (consumed), 0 for the
 * rest (the tunnel writes it to the tun). */
int bt_ssh_pkt_in(bt_ssh* ssh, const uint8_t* pkt, size_t len, uint64_t now);

int      bt_ssh_pollfds(bt_ssh* ssh, struct pollfd* out, int cap);
int      bt_ssh_owns(const bt_ssh* ssh, int fd);
void     bt_ssh_io(bt_ssh* ssh, const struct pollfd* pfd, uint64_t now);
uint64_t bt_ssh_tick(bt_ssh* ssh, uint64_t now);

/* The answer to a hold request whose token was handed out (HTTP status; body is the next
 * SSHAction JSON on 200). */
void bt_ssh_hold_reply(bt_ssh* ssh, int token, int status, const uint8_t* body, size_t len,
                       uint64_t now);

/* What the screens and tailscale.ssh.get show: ssh_listening, ssh_conns, ssh_sessions, ssh_port. */
void     bt_ssh_describe(const bt_ssh* ssh, bt_writer* w);
int      bt_ssh_listening(const bt_ssh* ssh);
unsigned bt_ssh_connections(const bt_ssh* ssh);

/* Ed25519 host key from its 32-byte seed: its raw public key, and the "ssh-ed25519 AAAA..." line
 * Hostinfo.sshHostKeys carries and known_hosts knows. 1 on success. */
int bt_ssh_host_public(const uint8_t seed[32], uint8_t pub[32]);
int bt_ssh_host_authorized(const uint8_t seed[32], char* out, size_t cap);

#endif /* BT_SSH_H */
