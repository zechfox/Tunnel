/*
 * Taildrive: share names and the shares file, the netmap's drive attributes and packet-filter
 * grants, the WebDAV server over the peer API (real loopback sockets against a made-up peer), and
 * the local quad100 TCP endpoint (a synthetic TCP client over packet buffers, no tun).
 */

#include "test_util.h"
#include "../src/bt_taildrive.h"
#include "../src/ts_json.h"
#include "../src/ts_netmap.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>

#define NOW_NS 1000000000ULL

static char root[256], sdir[300], store_dir[320];

static void fresh_dirs(void)
{
    char cmd[700];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
    if (system(cmd) != 0) fprintf(stderr, "rm failed\n");
    mkdir(root, 0700);
    mkdir(sdir, 0755);
    mkdir(store_dir, 0700);
}

static void put_file(const char* path, const char* text)
{
    FILE* f = fopen(path, "w");
    if (!f) return;
    fputs(text, f);
    fclose(f);
}

static char* read_file(const char* path)
{
    static char buf[65536];
    FILE* f = fopen(path, "rb");
    size_t n;
    if (!f) return NULL;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static jsmntok_t toks[20000];
static ts_json doc;
static ts_netmap_result nres;
static ts_netmap NM;
static ts_node n_nodes[8];
static uint16_t n_index[16];
static uint8_t n_arena[8192];

static int apply_json(const char* json)
{
    if (!ts_json_parse(&doc, json, strlen(json), toks, 20000)) return 0;
    return ts_netmap_apply(&NM, &doc, ts_time_zero(), &nres);
}

static void netmap_init(void)
{
    ts_netmap_init(&NM, n_nodes, n_index, 8, n_arena, sizeof(n_arena));
}

static const char* const MAP_BASE =
    "{\"Node\":{\"ID\":1,\"Name\":\"phone.tail.ts.net.\",\"Key\":"
    "\"nodekey:0101010101010101010101010101010101010101010101010101010101010101\","
    "\"Addresses\":[\"100.64.0.1/32\"],\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":41641}]},"
    "\"CapMap\":{\"drive:share\":null,\"drive:access\":null}},"
    "\"Peers\":[{\"ID\":2,\"Name\":\"nas.tail.ts.net.\",\"Key\":"
    "\"nodekey:0202020202020202020202020202020202020202020202020202020202020202\","
    "\"Addresses\":[\"100.64.0.2/32\"],\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":41641}]},"
    "\"Online\":true}],\"Domain\":\"tail.ts.net\","
    "\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.2/32\"],\"CapGrant\":[{\"Dsts\":[\"100.64.0.1/32\"],"
    "\"CapMap\":{\"tailscale.com/cap/drive\":[{\"shares\":[\"*\"],\"access\":\"rw\"}],"
    "\"tailscale.com/cap/drive-sharer\":[true]}}]}]}";

/* The loopback stand for the real peer API socket: peer 127.0.0.1, self 127.0.0.2, Host "peer". */
static const char* const MAP_LOOP =
    "{\"Node\":{\"ID\":1,\"Name\":\"phone.tail.ts.net.\",\"Key\":"
    "\"nodekey:0101010101010101010101010101010101010101010101010101010101010101\","
    "\"Addresses\":[\"127.0.0.2/32\"],\"CapMap\":{\"drive:share\":null,\"drive:access\":null}},"
    "\"Peers\":[{\"ID\":2,\"Name\":\"nas.tail.ts.net.\",\"Key\":"
    "\"nodekey:0202020202020202020202020202020202020202020202020202020202020202\","
    "\"Addresses\":[\"127.0.0.1/32\"],\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":41641}]},"
    "\"Online\":true}],\"Domain\":\"tail.ts.net\","
    "\"PacketFilter\":[{\"SrcIPs\":[\"127.0.0.1/32\"],\"CapGrant\":[{\"Dsts\":[\"127.0.0.2/32\"],"
    "\"CapMap\":{\"tailscale.com/cap/drive\":[{\"shares\":[\"*\"],\"access\":\"rw\"}],"
    "\"tailscale.com/cap/drive-sharer\":[true]}}]}]}";

static unsigned char capbuf[65536];
static size_t cap_len;

static void capture_to_tun(void* ctx, const uint8_t* pkt, size_t len)
{
    (void)ctx;
    if (cap_len + len <= sizeof(capbuf)) {
        memcpy(capbuf + cap_len, pkt, len);
        cap_len += len;
    }
}

static void drive_pump(bt_drive* d)
{
    struct pollfd pf[32];
    int n = bt_drive_pollfds(d, pf, 32), i;
    if (n <= 0) return;
    poll(pf, (nfds_t)n, 0);
    for (i = 0; i < n; i++) {
        if (pf[i].revents) bt_drive_io(d, &pf[i], NOW_NS);
    }
}

static uint16_t port_from_services(const char* svc)
{
    const char* p = strstr(svc, "peerapi4");
    const char* q;
    if (!p) return 0;
    q = strstr(p, "\"Port\":");
    if (!q) return 0;
    return (uint16_t)atoi(q + 7);
}

static int http_call(bt_drive* d, uint16_t port, const char* req, char* out, size_t outcap, size_t* outlen)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0), ok = 0;
    struct sockaddr_in sa;
    size_t got = 0;
    int spins;

    if (fd < 0) return 0;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
        close(fd);
        return 0;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    if (send(fd, req, strlen(req), 0) != (ssize_t)strlen(req)) {
        close(fd);
        return 0;
    }
    for (spins = 0; spins < 500; spins++) {
        struct pollfd p;
        drive_pump(d);
        p.fd = fd;
        p.events = POLLIN;
        p.revents = 0;
        poll(&p, 1, 2);
        if (p.revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = recv(fd, out + got, outcap - 1 - got, 0);
            if (n > 0) {
                got += (size_t)n;
                out[got] = '\0';
                continue;
            }
            if (n == 0) {
                ok = 1;
                break;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK) break;
        }
    }
    if (!out[got] && got) out[got] = '\0';
    out[got] = '\0';
    if (outlen) *outlen = got;
    close(fd);
    return ok;
}

TEST(share_names_and_store)
{
    bt_store st;
    char err[256], norm[BT_DRIVE_NAME_MAX + 1];
    bt_drive_share list[BT_DRIVE_SHARES_MAX];
    size_t n = 0;
    char file[400];

    fresh_dirs();
    CHECK(bt_store_open(&st, store_dir));
    CHECK(bt_drive_name_normalize("  Docs (2024) ", norm, sizeof(norm)));
    CHECK(strcmp(norm, "docs (2024)") == 0);
    CHECK(!bt_drive_name_normalize("bad/name", norm, sizeof(norm)));
    CHECK(!bt_drive_name_normalize("Bad.Name", norm, sizeof(norm)));
    CHECK(!bt_drive_name_normalize("", norm, sizeof(norm)));

    snprintf(file, sizeof(file), "%s/a.txt", sdir);
    put_file(file, "a");

    CHECK(bt_drive_share_add(&st, "deadbeef", "Docs", sdir, norm, sizeof(norm), err, sizeof(err)));
    CHECK(strcmp(norm, "docs") == 0);
    CHECK(bt_drive_shares_load(&st, "deadbeef", list, BT_DRIVE_SHARES_MAX, &n));
    CHECK(n == 1 && strcmp(list[0].name, "docs") == 0 && strcmp(list[0].path, sdir) == 0);

    /* replacing by the same name does not duplicate; another one is added */
    CHECK(bt_drive_share_add(&st, "deadbeef", "DOCS", sdir, norm, sizeof(norm), err, sizeof(err)));
    snprintf(file, sizeof(file), "%s/b", root);
    mkdir(file, 0755);
    CHECK(bt_drive_share_add(&st, "deadbeef", "other", file, norm, sizeof(norm), err, sizeof(err)));
    CHECK(bt_drive_shares_load(&st, "deadbeef", list, BT_DRIVE_SHARES_MAX, &n));
    CHECK(n == 2 && strcmp(list[1].name, "other") == 0);

    CHECK(!bt_drive_share_add(&st, "deadbeef", "x", "/no/such/dir", norm, sizeof(norm), err, sizeof(err)));
    CHECK(bt_drive_share_remove(&st, "deadbeef", "docs", err, sizeof(err)));
    CHECK(bt_drive_shares_load(&st, "deadbeef", list, BT_DRIVE_SHARES_MAX, &n));
    CHECK(n == 1 && strcmp(list[0].name, "other") == 0);
    CHECK(!bt_drive_share_remove(&st, "deadbeef", "docs", err, sizeof(err)));
    CHECK(bt_drive_shares_clear(&st, "deadbeef"));
    CHECK(bt_drive_shares_load(&st, "deadbeef", list, BT_DRIVE_SHARES_MAX, &n));
    CHECK(n == 0);
}

TEST(netmap_caps_and_permissions)
{
    static const uint8_t peer4[4] = { 100, 64, 0, 2 };
    static const uint8_t peer4b[4] = { 100, 64, 0, 3 };
    char json[4096];

    fresh_dirs();
    netmap_init();
    REQUIRE(apply_json(MAP_BASE));
    CHECK(ts_netmap_self_drive_share(&NM));
    CHECK(ts_netmap_self_drive_access(&NM));
    CHECK(ts_node_peerapi4(ts_netmap_self(&NM)) == 41641);
    CHECK(ts_node_peerapi4(ts_netmap_at(&NM, 0)) == 41641);
    CHECK(ts_netmap_peer_has_sharer(&NM, 4, peer4));
    CHECK(ts_netmap_peer_has_drive(&NM, 4, peer4));
    CHECK(ts_netmap_drive_perm(&NM, 4, peer4, "docs") == TS_DRIVE_RW);
    CHECK(!ts_netmap_peer_has_sharer(&NM, 4, peer4b));
    CHECK(ts_netmap_drive_perm(&NM, 4, peer4b, "docs") == TS_DRIVE_NONE);

    /* PacketFilters: replace base with a read-only grant for one share */
    snprintf(json, sizeof(json),
      "{\"PacketFilters\":{\"base\":[{\"SrcIPs\":[\"100.64.0.2/32\"],\"CapGrant\":[{\"Dsts\":[\"100.64.0.1/32\"],"
      "\"CapMap\":{\"tailscale.com/cap/drive\":[{\"shares\":[\"docs\"],\"access\":\"ro\"}],"
      "\"tailscale.com/cap/drive-sharer\":[true]}}]}]}}");
    REQUIRE(apply_json(json));
    CHECK(ts_netmap_drive_perm(&NM, 4, peer4, "docs") == TS_DRIVE_RO);
    CHECK(ts_netmap_drive_perm(&NM, 4, peer4, "other") == TS_DRIVE_NONE);
    CHECK(!ts_netmap_self_drive_share(&NM) == 0);       /* node unchanged */

    /* two grants: the higher wins; "*" null clears all */
    snprintf(json, sizeof(json),
      "{\"PacketFilters\":{\"extra\":[{\"SrcIPs\":[\"100.64.0.2\"],\"CapGrant\":[{\"Dsts\":[\"100.64.0.1/32\"],"
      "\"CapMap\":{\"tailscale.com/cap/drive\":{\"shares\":[\"docs\"],\"access\":\"rw\"}}}]}]}}");
    /* wrong shape (CapMap value must be an array): refused and atomic */
    CHECK(!apply_json(json));
    snprintf(json, sizeof(json),
      "{\"PacketFilters\":{\"extra\":[{\"SrcIPs\":[\"100.64.0.2\"],\"CapGrant\":[{\"Dsts\":[\"100.64.0.1/32\"],"
      "\"CapMap\":{\"tailscale.com/cap/drive\":[{\"shares\":[\"docs\"],\"access\":\"rw\"}]}}]}]}}");
    REQUIRE(apply_json(json));
    CHECK(ts_netmap_drive_perm(&NM, 4, peer4, "docs") == TS_DRIVE_RW);
    snprintf(json, sizeof(json), "{\"PacketFilters\":{\"*\":null}}");
    REQUIRE(apply_json(json));
    CHECK(ts_netmap_drive_perm(&NM, 4, peer4, "docs") == TS_DRIVE_NONE);
    CHECK(!ts_netmap_peer_has_sharer(&NM, 4, peer4));
}

TEST(webdav_peer_api)
{
    bt_store st;
    bt_drive_io_hooks io;
    bt_drive* d;
    char err[256], svc[256];
    uint16_t port;
    char resp[8192];
    char req[2048], path[500];

    fresh_dirs();
    put_file((snprintf(path, sizeof(path), "%s/hello.txt", sdir), path), "hello world");
    mkdir((snprintf(path, sizeof(path), "%s/sub", sdir), path), 0755);
    put_file((snprintf(path, sizeof(path), "%s/sub/in.txt", sdir), path), "inner");
    snprintf(path, sizeof(path), "%s/other.txt", root);
    put_file(path, "outside");

    REQUIRE(bt_store_open(&st, store_dir));
    CHECK(bt_drive_share_add(&st, "deadbeef", "docs", sdir, NULL, 0, err, sizeof(err)));
    netmap_init();
    REQUIRE(apply_json(MAP_LOOP));
    memset(&io, 0, sizeof(io));
    io.to_tun = capture_to_tun;
    d = bt_drive_new(&st, "deadbeef", "ts test", &io);
    REQUIRE(d != NULL);
    bt_drive_set_netmap(d, &NM);
    REQUIRE(bt_drive_hostinfo_services(d, svc, sizeof(svc)) > 0);
    port = port_from_services(svc);
    REQUIRE(port != 0);

    CHECK(http_call(d, port, "PROPFIND /v0/drive/ HTTP/1.1\r\nHost: peer\r\nDepth: 1\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "207 Multi-Status") && strstr(resp, "<D:href>/docs/</D:href>"));

    CHECK(http_call(d, port, "PROPFIND /v0/drive/docs/ HTTP/1.1\r\nHost: peer\r\nDepth: 1\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "<D:href>/docs/hello.txt</D:href>") && strstr(resp, "<D:href>/docs/sub/</D:href>"));

    CHECK(http_call(d, port, "PROPFIND /v0/drive/docs/hello.txt HTTP/1.1\r\nHost: peer\r\nDepth: 0\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "207 Multi-Status") && strstr(resp, "hello.txt") && !strstr(resp, "in.txt"));

    CHECK(http_call(d, port, "GET /v0/drive/docs/hello.txt HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "200 OK") && strstr(resp, "hello world"));

    CHECK(http_call(d, port, "HEAD /v0/drive/docs/hello.txt HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "200 OK") && strstr(resp, "Content-Length: 11") && !strstr(resp, "hello world"));

    CHECK(http_call(d, port, "PUT /v0/drive/docs/new.txt HTTP/1.1\r\nHost: peer\r\nContent-Length: 3\r\n\r\nabc", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "201 Created"));
    snprintf(path, sizeof(path), "%s/new.txt", sdir);
    CHECK(strcmp(read_file(path), "abc") == 0);

    CHECK(http_call(d, port, "MKCOL /v0/drive/docs/dir HTTP/1.1\r\nHost: peer\r\nContent-Length: 0\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "201 Created"));
    snprintf(path, sizeof(path), "%s/dir", sdir);
    CHECK(access(path, F_OK) == 0);

    CHECK(http_call(d, port, "COPY /v0/drive/docs/new.txt HTTP/1.1\r\nHost: peer\r\nDestination: /v0/drive/docs/copy.txt\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "201 Created"));
    snprintf(path, sizeof(path), "%s/copy.txt", sdir);
    CHECK(strcmp(read_file(path), "abc") == 0);

    CHECK(http_call(d, port, "MOVE /v0/drive/docs/copy.txt HTTP/1.1\r\nHost: peer\r\nDestination: /v0/drive/docs/moved.txt\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "201 Created"));
    snprintf(path, sizeof(path), "%s/moved.txt", sdir);
    CHECK(strcmp(read_file(path), "abc") == 0);
    snprintf(path, sizeof(path), "%s/copy.txt", sdir);
    CHECK(access(path, F_OK) != 0);

    CHECK(http_call(d, port, "DELETE /v0/drive/docs/moved.txt HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "204 No Content"));

    /* traversal and symlink escape are refused */
    CHECK(http_call(d, port, "GET /v0/drive/docs/../other.txt HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "403") || strstr(resp, "404"));
    CHECK(!strstr(resp, "outside"));
    snprintf(path, sizeof(path), "%s/link", sdir);
    CHECK(symlink("../other.txt", path) == 0);
    CHECK(http_call(d, port, "GET /v0/drive/docs/link HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "403") || strstr(resp, "404"));
    CHECK(!strstr(resp, "outside"));

    /* Unicode: disk holds NFC, a client asks in NFD (PROPFIND, GET, PUT overwrites the same file) */
    snprintf(path, sizeof(path), "%s/\xe3\x83\x86\xe3\x82\xba\xe3\x83\x88 \xc3\xa4.wav", sdir);
    put_file(path, "kana content");
    CHECK(http_call(d, port, "PROPFIND /v0/drive/docs/ HTTP/1.1\r\nHost: peer\r\nDepth: 1\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "/docs/%E3%83%86%E3%82%BA%E3%83%88%20%C3%A4.wav"));
    CHECK(http_call(d, port, "GET /v0/drive/docs/%E3%83%86%E3%82%B9%E3%82%99%E3%83%88%20a%CC%88.wav HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "200 OK") && strstr(resp, "kana content"));
    CHECK(http_call(d, port, "PUT /v0/drive/docs/%E3%83%86%E3%82%B9%E3%82%99%E3%83%88%20a%CC%88.wav HTTP/1.1\r\nHost: peer\r\nContent-Length: 7\r\n\r\nupdated", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "204 No Content"));
    snprintf(path, sizeof(path), "%s/\xe3\x83\x86\xe3\x82\xba\xe3\x83\x88 \xc3\xa4.wav", sdir);
    CHECK(strcmp(read_file(path), "updated") == 0);
    {
        DIR* dd = opendir(sdir);
        struct dirent* de;
        int wavs = 0;
        while (dd && (de = readdir(dd)) != NULL)
            if (strstr(de->d_name, ".wav")) wavs++;
        if (dd) closedir(dd);
        CHECK(wavs == 1);
    }

    /* wrong Host and unknown peer address refused */
    CHECK(http_call(d, port, "GET /v0/drive/docs/hello.txt HTTP/1.1\r\nHost: 100.64.9.9:41641\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "403"));

    /* read-only peer: PUT forbidden, GET still works */
    REQUIRE(apply_json("{\"PacketFilters\":{\"base\":[{\"SrcIPs\":[\"127.0.0.1/32\"],\"CapGrant\":[{\"Dsts\":[\"127.0.0.2/32\"],"
                       "\"CapMap\":{\"tailscale.com/cap/drive\":[{\"shares\":[\"*\"],\"access\":\"ro\"}]}}]}]}}"));
    CHECK(http_call(d, port, "PUT /v0/drive/docs/ro.txt HTTP/1.1\r\nHost: peer\r\nContent-Length: 1\r\n\r\nx", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "403"));
    CHECK(http_call(d, port, "GET /v0/drive/docs/hello.txt HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp), NULL));
    CHECK(strstr(resp, "200 OK") && strstr(resp, "hello world"));
    bt_drive_free(d);
    (void)req;
}

/* Checksums and a synthetic TCP client for the quad100:8080 local endpoint. */
static uint32_t csum_add_t(uint32_t s, const uint8_t* p, size_t n)
{
    size_t i;
    for (i = 0; i + 1 < n; i += 2) s += (uint32_t)((p[i] << 8) | p[i + 1]);
    if (i < n) s += (uint32_t)(p[i] << 8);
    return s;
}

static uint16_t csum_fin_t(uint32_t s)
{
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

static size_t make_tcp4(uint8_t* out, const uint8_t src[4], const uint8_t dst[4], uint16_t sport, uint16_t dport,
                        uint32_t seq, uint32_t ack, uint8_t flags, const uint8_t* data, size_t dlen)
{
    uint8_t* ip = out;
    uint8_t* th = out + 20;
    size_t total = 40 + dlen;
    uint32_t s;
    uint16_t cs;

    memset(out, 0, total);
    ip[0] = 0x45;
    ip[2] = (uint8_t)(total >> 8);
    ip[3] = (uint8_t)total;
    ip[8] = 64;
    ip[9] = 6;
    memcpy(ip + 12, src, 4);
    memcpy(ip + 16, dst, 4);
    cs = csum_fin_t(csum_add_t(0, ip, 20));
    ip[10] = (uint8_t)(cs >> 8);
    ip[11] = (uint8_t)cs;
    th[0] = (uint8_t)(sport >> 8); th[1] = (uint8_t)sport;
    th[2] = (uint8_t)(dport >> 8); th[3] = (uint8_t)dport;
    th[4] = (uint8_t)(seq >> 24); th[5] = (uint8_t)(seq >> 16); th[6] = (uint8_t)(seq >> 8); th[7] = (uint8_t)seq;
    th[8] = (uint8_t)(ack >> 24); th[9] = (uint8_t)(ack >> 16); th[10] = (uint8_t)(ack >> 8); th[11] = (uint8_t)ack;
    th[12] = 0x50;
    th[13] = flags;
    th[14] = 0xff; th[15] = 0xff;
    if (dlen) memcpy(th + 20, data, dlen);
    s = csum_add_t(0, src, 4);
    s = csum_add_t(s, dst, 4);
    s += 6 + (uint32_t)(20 + dlen);
    cs = csum_fin_t(csum_add_t(s, th, 20 + dlen));
    th[16] = (uint8_t)(cs >> 8);
    th[17] = (uint8_t)cs;
    return total;
}

TEST(local_quad100_tcp)
{
    bt_store st;
    bt_drive_io_hooks io;
    bt_drive* d;
    char err[256], path[500];
    static const uint8_t cli[4] = { 100, 64, 0, 1 };
    static const uint8_t q4[4] = { 100, 100, 100, 100 };
    uint8_t pkt[1200];
    size_t n;
    uint32_t cli_seq = 1000, srv_seq;
    char req[512];

    fresh_dirs();
    snprintf(path, sizeof(path), "%s/a.txt", sdir);
    put_file(path, "a");
    REQUIRE(bt_store_open(&st, store_dir));
    CHECK(bt_drive_share_add(&st, "deadbeef", "docs", sdir, NULL, 0, err, sizeof(err)));
    netmap_init();
    REQUIRE(apply_json(MAP_BASE));
    memset(&io, 0, sizeof(io));
    io.to_tun = capture_to_tun;
    d = bt_drive_new(&st, "deadbeef", "ts test", &io);
    REQUIRE(d != NULL);
    bt_drive_set_netmap(d, &NM);

    cap_len = 0;
    n = make_tcp4(pkt, cli, q4, 40000, 8080, cli_seq, 0, 0x02, NULL, 0);
    CHECK(bt_drive_quad100(d, pkt, n, NOW_NS));
    REQUIRE(cap_len >= 44);
    CHECK((capbuf[20 + 13] & 0x12) == 0x12);
    srv_seq = ((uint32_t)capbuf[24] << 24) | ((uint32_t)capbuf[25] << 16) |
              ((uint32_t)capbuf[26] << 8) | capbuf[27];

    cap_len = 0;
    snprintf(req, sizeof(req), "PROPFIND / HTTP/1.1\r\nHost: 100.100.100.100:8080\r\nDepth: 1\r\n\r\n");
    n = make_tcp4(pkt, cli, q4, 40000, 8080, cli_seq + 1, srv_seq + 1, 0x18, (const uint8_t*)req, strlen(req));
    CHECK(bt_drive_quad100(d, pkt, n, NOW_NS + 1000000ULL));
    CHECK(cap_len > 40);
    {
        /* find the HTTP response inside the captured TCP payload(s) */
        char text[8192];
        size_t i, tl = 0;
        memset(text, 0, sizeof(text));
        for (i = 0; i + 40 < cap_len && tl + 1 < sizeof(text); i++) {
            size_t ihl = (size_t)(capbuf[i] & 0x0f) * 4;
            size_t thl = (size_t)(capbuf[i + ihl + 12] >> 4) * 4;
            size_t tot = ((size_t)capbuf[i + 2] << 8) | capbuf[i + 3];
            if (ihl < 20 || tot > cap_len - i || tot < ihl + thl) break;
            if (capbuf[i + 9] == 6 && tot > ihl + thl) {
                size_t dl = tot - ihl - thl;
                memcpy(text + tl, capbuf + i + ihl + thl, dl);
                tl += dl;
            }
            i += tot - 1;
        }
        text[tl] = '\0';
        CHECK(strstr(text, "HTTP/1.1 207 Multi-Status") != NULL);
        CHECK(strstr(text, "tail.ts.net") != NULL);
    }
    bt_drive_free(d);
}

int main(void)
{
    char cmd[400];
    snprintf(root, sizeof(root), "/tmp/bt-td-%ld", (long)getpid());
    snprintf(sdir, sizeof(sdir), "%s/share", root);
    snprintf(store_dir, sizeof(store_dir), "%s/state", root);
    printf("test_taildrive\n");
    RUN(share_names_and_store);
    RUN(netmap_caps_and_permissions);
    RUN(webdav_peer_api);
    RUN(local_quad100_tcp);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
    if (system(cmd) != 0) fprintf(stderr, "cleanup failed\n");
    return t_summary("test_taildrive");
}
