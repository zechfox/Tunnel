/*
 * bt_ssh: the Tailscale SSH server (docs/TAILSCALE.md section 11e).
 *   - ts_netmap SSHPolicy: parsing, UserProfiles, principal and user matching, reject, check mode;
 *   - the Ed25519 host key and its Hostinfo/known_hosts string;
 *   - real OpenSSH clients against the server, with the SSH bytes carried over the server's own
 *     userspace TCP endpoint as IPv4/tailnet packets: accept (exec and PTY), check mode
 *     (HoldAndDelegate accepted by the hook), reject, and no session on a denied login.
 * The ssh client is the system ssh; without it those runs say so and are skipped (the phone build
 * only compiles this test).
 */

#include "test_util.h"
#include "../src/bt_ssh.h"
#include "../src/ts_json.h"
#include "../src/ts_netmap.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SEC 1000000000ULL

static uint8_t arena[64 * 1024];
static ts_node nodes[8];
static uint16_t idx[16];
static ts_netmap nm;
static jsmntok_t tok[4096];
static char self_exe[512];

static uint64_t mono(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * SEC + (uint64_t)ts.tv_nsec;
}

static ts_time at(int64_t sec)
{
    ts_time t;
    t.sec = sec;
    t.nsec = 0;
    return t;
}

static void nm_reset(void)
{
    ts_netmap_init(&nm, nodes, idx, 8, arena, sizeof(arena));
}

static int apply_json(const char* json)
{
    ts_json d;
    ts_netmap_result res;
    size_t n = strlen(json);
    if (!ts_json_parse(&d, json, n, tok, sizeof(tok) / sizeof(tok[0]))) return -1;
    return ts_netmap_apply(&nm, &d, at(1790769600), &res);
}

static void base_map(char* out, size_t cap, const char* policy)
{
    snprintf(out, cap,
        "{\"Node\":{\"ID\":1,\"StableID\":\"nself\",\"Name\":\"phone.tail1234.ts.net.\",\"User\":10,"
        "\"Key\":\"nodekey:%064d\",\"Addresses\":[\"100.64.0.1/32\"],\"Hostinfo\":{},"
        "\"MachineAuthorized\":true,\"CapMap\":{\"https://tailscale.com/cap/ssh\":null}},"
        "\"Domain\":\"tail1234.ts.net\","
        "\"UserProfiles\":[{\"ID\":10,\"LoginName\":\"me@example.com\"},{\"ID\":11,\"LoginName\":\"alice@example.com\"}],"
        "\"Peers\":[{\"ID\":2,\"StableID\":\"nlap\",\"Name\":\"laptop.tail1234.ts.net.\",\"User\":11,"
        "\"Key\":\"nodekey:%064d\",\"Addresses\":[\"100.64.0.2/32\",\"fd7a:115c:a1e0::2/128\"],"
        "\"Hostinfo\":{},\"Online\":true,\"MachineAuthorized\":true}],"
        "\"SSHPolicy\":{\"rules\":[%s]}}",
        1, 2, policy ? policy : "");
}

TEST(policy_and_hostkey)
{
    static char map[8192];
    static char pol[4096];
    char key[256];
    ts_ssh_eval ev;
    uint8_t addr4[16] = { 100, 64, 0, 2 };

    nm_reset();
    snprintf(pol, sizeof(pol),
        "{\"principals\":[{\"nodeIP\":\"100.64.0.2\"}],\"sshUsers\":{\"root\":\"root\",\"*\":\"nobody\"},"
        "\"action\":{\"accept\":true,\"message\":\"welcome\"},"
        "\"acceptEnv\":[\"LC_*\"]},"
        "{\"principals\":[{\"userLogin\":\"alice@example.com\"}],\"action\":{\"reject\":true,\"message\":\"no\"}}");
    base_map(map, sizeof(map), pol);
    REQUIRE(apply_json(map) == 1);
    CHECK(ts_netmap_self_ssh_cap(&nm));
    CHECK(ts_netmap_ssh_rule_count(&nm) == 2);
    CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "root", at(1790769600), &ev) == TS_SSH_ACCEPT);
    CHECK(strcmp(ev.local_user, "root") == 0);
    CHECK(ev.peer_id == 2);
    CHECK(strcmp(ev.message, "welcome") == 0);
    CHECK(ev.n_accept_env == 1 && strcmp(ev.accept_env[0], "LC_*") == 0);
    CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "other", at(1790769600), &ev) == TS_SSH_ACCEPT);
    CHECK(strcmp(ev.local_user, "nobody") == 0);

    /* The second rule is a reject for the peer's user profile (alice). */
    base_map(map, sizeof(map),
        "{\"principals\":[{\"userLogin\":\"alice@example.com\"}],\"action\":{\"reject\":true,\"message\":\"no\"}}");
    nm_reset();
    REQUIRE(apply_json(map) == 1);
    CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "root", at(1790769600), &ev) == TS_SSH_REJECT);
    CHECK(strcmp(ev.message, "no") == 0);

    /* A rule whose principal matches but whose sshUsers does not map the user. */
    base_map(map, sizeof(map),
        "{\"principals\":[{\"any\":true}],\"sshUsers\":{\"root\":\"root\"},\"action\":{\"accept\":true}}");
    nm_reset();
    REQUIRE(apply_json(map) == 1);
    CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "bob", at(1790769600), &ev) == TS_SSH_REJECT_USER);

    /* StableID principal, "=" mapping (non-root only), rule expiry, check mode. */
    base_map(map, sizeof(map),
        "{\"principals\":[{\"node\":\"nlap\"}],\"sshUsers\":{\"*\":\"=\"},"
        "\"action\":{\"accept\":true},\"ruleExpires\":\"2026-01-01T00:00:00Z\"},"
        "{\"principals\":[{\"any\":true}],\"sshUsers\":{\"*\":\"=\"},"
        "\"action\":{\"holdAndDelegate\":\"https://control/machine/ssh/check?u=$SSH_USER\"}}");
    nm_reset();
    REQUIRE(apply_json(map) == 1);
    CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "bob", at(1790769600), &ev) == TS_SSH_HOLD);
    CHECK(strcmp(ev.hold_url, "https://control/machine/ssh/check?u=$SSH_USER") == 0);
    CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "root", at(1790769600), &ev) == TS_SSH_REJECT_USER);

    /* No peer at the source address: denied. */
    addr4[3] = 99;
    CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "bob", at(1790769600), &ev) == TS_SSH_NONE);
    addr4[3] = 2;

    /* A delta message without SSHPolicy keeps it; UserProfiles update. */
    {
        char delta[1024];
        snprintf(delta, sizeof(delta),
            "{\"PeersChanged\":[{\"ID\":2,\"StableID\":\"nlap\",\"Name\":\"laptop.tail1234.ts.net.\","
            "\"User\":10,\"Key\":\"nodekey:%064d\",\"Addresses\":[\"100.64.0.2/32\"],"
            "\"Hostinfo\":{},\"Online\":true,\"MachineAuthorized\":true}]}", 2);
        base_map(map, sizeof(map),
            "{\"principals\":[{\"userLogin\":\"me@example.com\"}],\"sshUsers\":{\"*\":\"root\"},\"action\":{\"accept\":true}}");
        nm_reset();
        REQUIRE(apply_json(map) == 1);
        CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "root", at(1790769600), &ev) == TS_SSH_NONE);
        /* peer's user changed to 10 (me@example.com) by the delta: the rule now matches */
        REQUIRE(apply_json(delta) == 1);
        CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "root", at(1790769600), &ev) == TS_SSH_ACCEPT);
    }

    /* Wrong types in SSHPolicy refuse the message atomically. */
    {
        ts_ssh_eval e2;
        base_map(map, sizeof(map),
            "{\"principals\":[{\"any\":true}],\"sshUsers\":{\"*\":\"root\"},\"action\":{\"accept\":true}}");
        nm_reset();
        REQUIRE(apply_json(map) == 1);
        CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "root", at(1790769600), &e2) == TS_SSH_ACCEPT);
        CHECK(apply_json("{\"SSHPolicy\":{\"rules\":[{\"principals\":\"bad\"}]}}") == 0);
        CHECK(ts_netmap_ssh_eval(&nm, 4, addr4, "root", at(1790769600), &e2) == TS_SSH_ACCEPT);
    }

    /* Host key: ssh-ed25519 + base64 of 51 bytes (68 chars). */
    {
        uint8_t seed[32], pub[32];
        for (size_t i = 0; i < 32; i++) seed[i] = (uint8_t)(i * 7 + 3);
        CHECK(bt_ssh_host_public(seed, pub));
        CHECK(bt_ssh_host_authorized(seed, key, sizeof(key)));
        CHECK(strncmp(key, "ssh-ed25519 ", 12) == 0);
        CHECK(strlen(key) == 12 + 68);
        CHECK(bt_ssh_host_authorized(seed, key, 40) == 0);
    }
}

/* ------------------------------------------------------------------ a tiny userspace TCP client */

#define PQ 128
typedef struct {
    uint8_t data[1500];
    size_t len;
} pktq_item;

typedef struct {
    pktq_item q[PQ];
    int head, tail;
} pktq;

static int pq_push(pktq* q, const uint8_t* p, size_t n)
{
    int t = (q->tail + 1) % PQ;
    if (t == q->head || n > sizeof(q->q[0].data)) return 0;
    memcpy(q->q[q->tail].data, p, n);
    q->q[q->tail].len = n;
    q->tail = t;
    return 1;
}

static int pq_pop(pktq* q, uint8_t* out, size_t cap, size_t* n)
{
    if (q->head == q->tail) return 0;
    if (q->q[q->head].len > cap) return 0;
    *n = q->q[q->head].len;
    memcpy(out, q->q[q->head].data, *n);
    q->head = (q->head + 1) % PQ;
    return 1;
}

typedef struct {
    bt_ssh* ssh;
    int unix_listener;
    int unix_fd;
    char sock_path[96];
    int pending_hold, hold_calls;
    char hold_url[1024];
    int hold_reply_accept;

    /* client TCP state (source 100.64.0.2:40000 -> 100.64.0.1:22) */
    int syn_acked, c_eof, c_fin_sent, c_fin_acked, s_fin, rst, tcp_err;
    uint32_t c_isn, c_snd_una, c_snd_nxt, c_rcv_nxt, c_fin_seq, s_isn;
    uint16_t c_wnd;
    uint8_t cbuf[65536];
    size_t clen, csent;
    uint8_t wbuf[65536];
    size_t wlen, woff;
    pktq inq;                           /* client -> server */
    pktq srvq;                          /* server -> client, collected by the hook */
} harness;

static uint32_t cs_add(uint32_t s, const uint8_t* p, size_t n)
{
    size_t i;
    for (i = 0; i + 1 < n; i += 2) s += (uint32_t)((p[i] << 8) | p[i + 1]);
    if (i < n) s += (uint32_t)(p[i] << 8);
    return s;
}

static uint16_t cs_fin(uint32_t s)
{
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

static void put32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int send_pkt_hook(void* ctx, const uint8_t* pkt, size_t len)
{
    harness* h = (harness*)ctx;
    if (!pq_push(&h->srvq, pkt, len)) h->tcp_err = 1;
    return 1;
}

static void client_emit(harness* h, uint8_t flags, uint32_t seq, uint32_t ack, const uint8_t* data,
                        size_t dlen)
{
    static const uint8_t csrc[4] = { 100, 64, 0, 2 }, cdst[4] = { 100, 64, 0, 1 };
    uint8_t pkt[1600];
    size_t thl = 20 + ((flags & 0x02) ? 4 : 0), total = 20 + thl + dlen;
    uint8_t* th = pkt + 20;
    uint32_t s;
    uint16_t cs, ipcs;

    if (total > sizeof(pkt)) { h->tcp_err = 1; return; }
    memset(pkt, 0, 20 + thl);
    th[0] = (uint8_t)(40000 >> 8); th[1] = (uint8_t)40000;
    th[2] = 0; th[3] = 22;
    put32(th + 4, seq);
    put32(th + 8, ack);
    th[12] = (uint8_t)((thl / 4) << 4);
    th[13] = flags;
    th[14] = 0xff; th[15] = 0xff;
    if (thl > 20) { th[20] = 2; th[21] = 4; th[22] = 5; th[23] = 0xb4; } /* MSS 1460 */
    if (dlen) memcpy(th + thl, data, dlen);
    s = cs_add(0, csrc, 4);
    s = cs_add(s, cdst, 4);
    s += 6u + (uint32_t)(thl + dlen);
    s = cs_add(s, th, thl + dlen);
    cs = cs_fin(s);
    th[16] = (uint8_t)(cs >> 8); th[17] = (uint8_t)cs;
    pkt[0] = 0x45;
    pkt[2] = (uint8_t)(total >> 8); pkt[3] = (uint8_t)total;
    pkt[4] = (uint8_t)(rand() & 0xff); pkt[5] = 1;
    pkt[6] = 0x40; pkt[8] = 64; pkt[9] = 6;
    memcpy(pkt + 12, csrc, 4);
    memcpy(pkt + 16, cdst, 4);
    ipcs = cs_fin(cs_add(0, pkt, 20));
    pkt[10] = (uint8_t)(ipcs >> 8); pkt[11] = (uint8_t)ipcs;
    if (!pq_push(&h->inq, pkt, total)) h->tcp_err = 1;
}

static void client_ack(harness* h)
{
    client_emit(h, 0x10, h->c_snd_nxt, h->c_rcv_nxt, NULL, 0);
}

static void client_pump(harness* h)
{
    if (!h->syn_acked) return;
    while (h->csent < h->clen && h->c_wnd > 0) {
        size_t seg = h->clen - h->csent;
        if (seg > 1000) seg = 1000;
        if (seg > h->c_wnd) seg = h->c_wnd;
        client_emit(h, 0x18, h->c_snd_una + (uint32_t)h->csent, h->c_rcv_nxt,
                    h->cbuf + h->csent, seg);
        h->csent += seg;
        h->c_snd_nxt = h->c_snd_una + (uint32_t)h->csent;
        h->c_wnd = (uint16_t)(h->c_wnd - seg);
    }
    if (!h->c_fin_sent && h->c_eof && h->clen == 0) {
        h->c_fin_seq = h->c_snd_una + (uint32_t)h->clen;
        client_emit(h, 0x11, h->c_fin_seq, h->c_rcv_nxt, NULL, 0);
        h->c_fin_sent = 1;
        h->c_snd_nxt = h->c_fin_seq + 1;
    }
}

static void client_server_pkt(harness* h, const uint8_t* pkt, size_t len)
{
    size_t ihl, thl, plen, total;
    const uint8_t* th;
    uint16_t sport, dport, win;
    uint32_t seq, ack;
    uint8_t flags;

    if (len < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6) { h->tcp_err = 1; return; }
    ihl = (size_t)(pkt[0] & 0x0f) * 4;
    total = ((size_t)pkt[2] << 8) | pkt[3];
    if (ihl < 20 || total > len || total < ihl + 20) { h->tcp_err = 1; return; }
    th = pkt + ihl;
    thl = (size_t)(th[12] >> 4) * 4;
    if (thl < 20 || total < ihl + thl) { h->tcp_err = 1; return; }
    sport = (uint16_t)((th[0] << 8) | th[1]);
    dport = (uint16_t)((th[2] << 8) | th[3]);
    if (sport != 22 || dport != 40000) { h->tcp_err = 1; return; }
    seq = get32(th + 4);
    ack = get32(th + 8);
    flags = th[13];
    win = (uint16_t)((th[14] << 8) | th[15]);
    plen = total - ihl - thl;
    if (flags & 0x04) { h->rst = 1; return; }
    if ((flags & 0x02) && (flags & 0x10) && !h->syn_acked) {
        h->s_isn = seq;
        h->c_rcv_nxt = seq + 1;
        if (ack != h->c_isn + 1) { h->tcp_err = 1; return; }
        h->c_snd_una = ack;
        h->c_snd_nxt = ack;
        h->c_wnd = win;
        h->syn_acked = 1;
        h->c_snd_una = ack;
        h->c_snd_nxt = ack;
        client_ack(h);
        return;
    }
    if (!h->syn_acked) return;
    if (flags & 0x10) {
        int32_t delta = (int32_t)(ack - h->c_snd_una);
        if (delta > 0) {
            size_t old = h->clen, d = (size_t)delta;
            if (d <= old) {
                memmove(h->cbuf, h->cbuf + d, old - d);
                h->clen -= d;
                if (h->csent >= d) h->csent -= d;
                else h->csent = 0;
                h->c_snd_una = ack;
                h->c_snd_nxt = h->c_snd_una + (uint32_t)h->csent;
                if (h->c_fin_sent && !h->c_fin_acked && h->clen == 0) h->c_snd_nxt = h->c_snd_una + 1;
            } else if (h->c_fin_sent && d == old + 1) {
                h->clen = 0;
                h->csent = 0;
                h->c_snd_una = ack;
                h->c_snd_nxt = ack;
                h->c_fin_acked = 1;
            }
        }
        h->c_wnd = win;
    }
    if (plen > 0) {
        if (seq == h->c_rcv_nxt) {
            if (h->wlen + plen > sizeof(h->wbuf)) { h->tcp_err = 1; return; }
            memcpy(h->wbuf + h->wlen, th + thl, plen);
            h->wlen += plen;
            h->c_rcv_nxt += (uint32_t)plen;
        }
        client_ack(h);
    }
    if ((flags & 0x01) && seq + (uint32_t)plen == h->c_rcv_nxt) {
        h->c_rcv_nxt++;
        h->s_fin = 1;
        client_ack(h);
    }
    client_pump(h);
}

static int hold_hook(void* ctx, const char* url)
{
    harness* h = (harness*)ctx;
    h->hold_calls++;
    snprintf(h->hold_url, sizeof(h->hold_url), "%s", url);
    h->pending_hold = 1;
    return 100 + h->hold_calls;
}

static int unix_listener(const char* path)
{
    int fd;
    struct sockaddr_un s;
    unlink(path);
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    memset(&s, 0, sizeof(s));
    s.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(s.sun_path)) return -1;
    memcpy(s.sun_path, path, strlen(path) + 1);
    if (bind(fd, (struct sockaddr*)&s, sizeof(s)) < 0 || listen(fd, 4) < 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    return fd;
}

static void harness_reset_bridge(harness* h)
{
    h->unix_fd = -1;
    h->syn_acked = h->c_eof = h->c_fin_sent = h->c_fin_acked = h->s_fin = 0;
    h->rst = h->tcp_err = 0;
    h->clen = h->csent = 0;
    h->wlen = h->woff = 0;
    h->inq.head = h->inq.tail = 0;
    h->srvq.head = h->srvq.tail = 0;
    h->c_wnd = 65535;
    h->c_isn = (uint32_t)rand() + 1000;
    h->c_snd_una = h->c_isn;
    h->c_snd_nxt = h->c_isn + 1;
    client_emit(h, 0x02, h->c_isn, 0, NULL, 0);   /* SYN */
}

/* Runs one ssh client against the harness over the proxy helper; returns exit status. */
static int run_client(harness* h, const char* user, const char* cmd, int pty, char* out, size_t outcap)
{
    int outp[2];
    pid_t pid;
    int status = -1, accepted = 0, client_done = 0;
    uint64_t deadline = mono() + 20 * SEC;
    size_t outlen = 0;
    static uint8_t pktbuf[1600];

    if (pipe(outp) < 0) return -1;
    fcntl(outp[0], F_SETFD, FD_CLOEXEC);
    fcntl(outp[0], F_SETFL, fcntl(outp[0], F_GETFL, 0) | O_NONBLOCK);
    harness_reset_bridge(h);
    pid = fork();
    if (pid < 0) { close(outp[0]); close(outp[1]); return -1; }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        char proxy[700], target[256];
        dup2(outp[1], 1);
        dup2(outp[1], 2);
        if (devnull >= 0) dup2(devnull, 0);
        close(outp[0]); close(outp[1]);
        snprintf(proxy, sizeof(proxy), "ProxyCommand %s --proxy %s", self_exe, h->sock_path);
        snprintf(target, sizeof(target), "%s@phone", user);
        if (pty) {
            execlp("ssh", "ssh", "-F", "/dev/null", "-tt", "-o", "StrictHostKeyChecking=no",
                   "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
                   "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
                   "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                   "-o", "LogLevel=ERROR", "-o", proxy, target, cmd, (char*)NULL);
        } else {
            execlp("ssh", "ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
                   "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
                   "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
                   "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                   "-o", "LogLevel=ERROR", "-o", proxy, target, cmd, (char*)NULL);
        }
        _exit(127);
    }
    close(outp[1]);
    while (mono() < deadline) {
        struct pollfd pfd[16];
        int n = 0, k;
        uint64_t now = mono();

        if (!accepted && h->unix_listener >= 0) {
            pfd[n].fd = h->unix_listener; pfd[n].events = POLLIN; pfd[n].revents = 0; n++;
        }
        if (h->unix_fd >= 0) {
            pfd[n].fd = h->unix_fd;
            pfd[n].events = 0;
            if (h->syn_acked && h->clen < sizeof(h->cbuf)) pfd[n].events |= POLLIN;
            if (h->woff < h->wlen) pfd[n].events |= POLLOUT;
            pfd[n].revents = 0; n++;
        }
        pfd[n].fd = outp[0]; pfd[n].events = POLLIN; pfd[n].revents = 0; n++;
        n += bt_ssh_pollfds(h->ssh, pfd + n, 16 - n);
        if (poll(pfd, (nfds_t)n, 10) < 0 && errno != EINTR) break;
        now = mono();
        for (k = 0; k < n; k++) {
            if (!pfd[k].revents) continue;
            if (pfd[k].fd == outp[0]) {
                char b[512];
                ssize_t r = read(outp[0], b, sizeof(b));
                if (r > 0 && out) {
                    size_t take = (size_t)r;
                    if (outlen + take >= outcap) take = outcap - 1 - outlen;
                    memcpy(out + outlen, b, take);
                    outlen += take;
                }
            } else if (pfd[k].fd == h->unix_listener) {
                int fd = accept(h->unix_listener, NULL, NULL);
                if (fd >= 0) {
                    fcntl(fd, F_SETFD, FD_CLOEXEC);
                    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
                    h->unix_fd = fd;
                    accepted = 1;
                }
            } else if (pfd[k].fd == h->unix_fd) {
                if (pfd[k].revents & (POLLIN | POLLHUP)) {
                    ssize_t r = read(h->unix_fd, h->cbuf + h->clen, sizeof(h->cbuf) - h->clen);
                    if (r > 0) h->clen += (size_t)r;
                    else if (r == 0) h->c_eof = 1;
                    else if (errno != EAGAIN && errno != EINTR) h->tcp_err = 1;
                }
                if (pfd[k].revents & POLLOUT) {
                    ssize_t w = write(h->unix_fd, h->wbuf + h->woff, h->wlen - h->woff);
                    if (w > 0) {
                        h->woff += (size_t)w;
                        if (h->woff == h->wlen) h->woff = h->wlen = 0;
                    } else if (w < 0 && errno != EAGAIN && errno != EINTR) {
                        h->tcp_err = 1;
                    }
                }
            } else {
                bt_ssh_io(h->ssh, &pfd[k], now);
            }
        }
        if (h->pending_hold && h->hold_reply_accept) {
            h->pending_hold = 0;
            bt_ssh_hold_reply(h->ssh, 100 + h->hold_calls, 200,
                              (const uint8_t*)"{\"accept\":true}", 15, now);
        }
        /* server packets -> client state; client packets -> server; repeat until quiet */
        for (int round = 0; round < 16; round++) {
            size_t plen;
            int moved = 0;
            while (pq_pop(&h->srvq, pktbuf, sizeof(pktbuf), &plen)) {
                client_server_pkt(h, pktbuf, plen);
                moved = 1;
            }
            while (pq_pop(&h->inq, pktbuf, sizeof(pktbuf), &plen)) {
                bt_ssh_pkt_in(h->ssh, pktbuf, plen, now);
                moved = 1;
            }
            client_pump(h);
            if (!moved) break;
        }
        bt_ssh_tick(h->ssh, now);
        if (pid > 0) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) { pid = -1; client_done = 1; }
        }
        if (client_done && bt_ssh_connections(h->ssh) == 0) break;
        if (h->tcp_err) break;
    }
    if (h->unix_fd >= 0) close(h->unix_fd);
    h->unix_fd = -1;
    if (outp[0] >= 0) close(outp[0]);
    if (pid > 0) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); }
    if (out) out[outlen] = '\0';
    if (status < 0) status = h->tcp_err ? 2 : 1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

TEST(real_ssh_client)
{
    static char map[8192], pol[4096];
    struct passwd* pw = getpwuid(getuid());
    char user[128], output[16384];
    harness h;
    uint8_t seed[32];
    bt_ssh_hooks hooks;
    int rc;

    if (!pw) return;
    if (access("/usr/bin/ssh", X_OK) != 0 && access("/bin/ssh", X_OK) != 0) {
        printf("    (no ssh client; integration runs skipped)\n");
        return;
    }
    snprintf(user, sizeof(user), "%s", pw->pw_name);
    for (size_t i = 0; i < 32; i++) seed[i] = (uint8_t)(i * 13 + 7);
    snprintf(pol, sizeof(pol),
        "{\"principals\":[{\"userLogin\":\"alice@example.com\"}],\"sshUsers\":{\"*\":\"%s\"},"
        "\"action\":{\"accept\":true},\"acceptEnv\":[\"LC_*\"]}", user);
    base_map(map, sizeof(map), pol);
    nm_reset();
    REQUIRE(apply_json(map) == 1);

    memset(&h, 0, sizeof(h));
    h.unix_fd = -1;
    snprintf(h.sock_path, sizeof(h.sock_path), "/tmp/btssh-%ld.sock", (long)getpid());
    h.unix_listener = unix_listener(h.sock_path);
    REQUIRE(h.unix_listener >= 0);
    h.hold_reply_accept = 1;
    memset(&hooks, 0, sizeof(hooks));
    hooks.ctx = &h;
    hooks.send_pkt = send_pkt_hook;
    hooks.hold = hold_hook;
    h.ssh = bt_ssh_new("ts test", &hooks);
    REQUIRE(h.ssh != NULL);
    bt_ssh_set_netmap(h.ssh, &nm);
    bt_ssh_config(h.ssh, 1, seed, 1);

    /* exec through pipes */
    rc = run_client(&h, "root", "echo hello", 0, output, sizeof(output));
    if (rc != 0) fprintf(stderr, "    exec rc=%d out=[%s]\n", rc, output);
    CHECK(rc == 0);
    CHECK(strstr(output, "hello") != NULL);

    /* interactive shell with a PTY: echo and exit */
    rc = run_client(&h, "root", "echo pty-ok; exit 3", 1, output, sizeof(output));
    if (rc != 3) fprintf(stderr, "    pty rc=%d out=[%s]\n", rc, output);
    CHECK(rc == 3);
    CHECK(strstr(output, "pty-ok") != NULL);

    /* check mode: the hook gets the expanded URL and accepts */
    snprintf(pol, sizeof(pol),
        "{\"principals\":[{\"any\":true}],\"sshUsers\":{\"*\":\"%s\"},"
        "\"action\":{\"holdAndDelegate\":\"https://control.example/machine/ssh/check"
        "?src=$SRC_NODE_ID&dst=$DST_NODE_ID&u=$SSH_USER&l=$LOCAL_USER\"}}", user);
    base_map(map, sizeof(map), pol);
    REQUIRE(apply_json(map) == 1);
    h.hold_calls = 0;
    rc = run_client(&h, "root", "echo held", 0, output, sizeof(output));
    if (rc != 0) fprintf(stderr, "    hold rc=%d out=[%s]\n", rc, output);
    CHECK(rc == 0);
    CHECK(h.hold_calls >= 1);
    CHECK(strstr(h.hold_url, "src=2") != NULL);
    CHECK(strstr(h.hold_url, "dst=1") != NULL);
    CHECK(strstr(h.hold_url, "u=root") != NULL);
    CHECK(strstr(output, "held") != NULL);

    /* reject */
    base_map(map, sizeof(map),
        "{\"principals\":[{\"any\":true}],\"action\":{\"reject\":true,\"message\":\"go away\"}}");
    nm_reset();
    REQUIRE(apply_json(map) == 1);
    rc = run_client(&h, "root", "echo nope", 0, output, sizeof(output));
    CHECK(rc != 0);
    CHECK(strstr(output, "nope") == NULL);

    /* no session on a denied login: the command must not run */
    base_map(map, sizeof(map),
        "{\"principals\":[{\"any\":true}],\"action\":{\"reject\":true}}");
    nm_reset();
    REQUIRE(apply_json(map) == 1);
    rc = run_client(&h, "root", "touch /tmp/bt-ssh-deny-ran", 0, output, sizeof(output));
    CHECK(rc != 0);
    CHECK(access("/tmp/bt-ssh-deny-ran", F_OK) != 0);
    unlink("/tmp/bt-ssh-deny-ran");

    close(h.unix_listener);
    unlink(h.sock_path);
    bt_ssh_free(h.ssh);
}

static int run_proxy(const char* path)
{
    int fd;
    struct sockaddr_un s;
    char buf[4096];

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    memset(&s, 0, sizeof(s));
    s.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(s.sun_path)) return -1;
    memcpy(s.sun_path, path, strlen(path) + 1);
    if (connect(fd, (struct sockaddr*)&s, sizeof(s)) < 0) return 1;
    for (;;) {
        struct pollfd pfd[2];
        pfd[0].fd = 0; pfd[0].events = POLLIN; pfd[0].revents = 0;
        pfd[1].fd = fd; pfd[1].events = POLLIN; pfd[1].revents = 0;
        if (poll(pfd, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (pfd[0].revents) {
            ssize_t n = read(0, buf, sizeof(buf));
            if (n <= 0) break;
            if (write(fd, buf, (size_t)n) != n) break;
        }
        if (pfd[1].revents) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n <= 0) break;
            if (write(1, buf, (size_t)n) != n) break;
        }
    }
    close(fd);
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 3 && strcmp(argv[1], "--proxy") == 0) return run_proxy(argv[2]);
    {
        ssize_t n = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
        if (n <= 0) snprintf(self_exe, sizeof(self_exe), "%s", argv[0]);
        else self_exe[n] = '\0';
    }
    printf("test_ssh\n");
    RUN(policy_and_hostkey);
    RUN(real_ssh_client);
    return t_summary("test_ssh");
}
