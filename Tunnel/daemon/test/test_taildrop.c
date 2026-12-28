/*
 * Taildrop: names, next-name sequence, peerapi port, netmap grants/tags, storage (partials,
 * duplicates, free-space floor), the /v0/put/ HTTP endpoint over the peer API, and an outgoing
 * PUT to a fake peer's HTTP listener.
 */

#include "test_util.h"
#include "../src/bt_taildrive.h"
#include "../src/bt_taildrop.h"
#include "../src/ts_json.h"
#include "../src/ts_netmap.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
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

static const char* const MAP_LOOP =
    "{\"Node\":{\"ID\":1,\"Name\":\"phone.tail.ts.net.\",\"User\":10,\"Key\":"
    "\"nodekey:0101010101010101010101010101010101010101010101010101010101010101\","
    "\"Addresses\":[\"127.0.0.2/32\"],\"CapMap\":{\"https://tailscale.com/cap/file-sharing\":null}},"
    "\"Peers\":[{\"ID\":2,\"Name\":\"nas.tail.ts.net.\",\"User\":10,\"Key\":"
    "\"nodekey:0202020202020202020202020202020202020202020202020202020202020202\","
    "\"Addresses\":[\"127.0.0.1/32\"],\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":41641}]},"
    "\"Online\":true}],\"Domain\":\"tail.ts.net\"}";

static char event_action[32], event_name[256], event_peer[256];
static uint64_t event_size;
static int event_count;

static void on_event(void* ctx, const bt_taildrop_event* ev)
{
    (void)ctx;
    event_count++;
    snprintf(event_action, sizeof(event_action), "%s", ev->action ? ev->action : "");
    snprintf(event_name, sizeof(event_name), "%s", ev->name ? ev->name : "");
    snprintf(event_peer, sizeof(event_peer), "%s", ev->peer ? ev->peer : "");
    event_size = ev->size;
}

static void drive_pump(bt_drive* d)
{
    struct pollfd pf[32];
    int n = bt_drive_pollfds(d, pf, 32), i;
    if (n <= 0) return;
    poll(pf, (nfds_t)n, 0);
    for (i = 0; i < n; i++)
        if (pf[i].revents) bt_drive_io(d, &pf[i], NOW_NS);
}

static int http_call(bt_drive* d, uint16_t port, const char* req, char* out, size_t outcap)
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
    out[got] = '\0';
    close(fd);
    return ok;
}

TEST(names_and_ports)
{
    char out[300];
    CHECK(bt_taildrop_name_valid("foo", 3));
    CHECK(bt_taildrop_name_valid("Foo Bar.dat", 11));
    CHECK(bt_taildrop_name_valid("\xd0\xa2\xd0\xbe\xd0\xbc\xd0\xb0\xd1\x81.mp3", 14));
    CHECK(bt_taildrop_name_valid("\xf0\x9f\x98\x8b", 4));
    CHECK(!bt_taildrop_name_valid("", 0));
    CHECK(!bt_taildrop_name_valid("foo/bar", 7));
    CHECK(!bt_taildrop_name_valid("foo\\bar", 7));
    CHECK(!bt_taildrop_name_valid("foo:bar", 7));
    CHECK(!bt_taildrop_name_valid(" foo", 4));
    CHECK(!bt_taildrop_name_valid("foo ", 4));
    CHECK(!bt_taildrop_name_valid("foo.partial", 11));
    CHECK(!bt_taildrop_name_valid("foo.deleted", 11));
    CHECK(!bt_taildrop_name_valid(".", 1));
    CHECK(!bt_taildrop_name_valid("..", 2));
    CHECK(!bt_taildrop_name_valid("a\x01", 2));
    CHECK(!bt_taildrop_name_valid("\xde\xad\xbe\xef", 4));
    CHECK(!bt_taildrop_name_valid("nul:", 4));

    CHECK(bt_taildrop_next_name("foo", out, sizeof(out)) && strcmp(out, "foo (1)") == 0);
    CHECK(bt_taildrop_next_name("foo (1)", out, sizeof(out)) && strcmp(out, "foo (2)") == 0);
    CHECK(bt_taildrop_next_name("foo(1)", out, sizeof(out)) && strcmp(out, "foo(1) (1)") == 0);
    CHECK(bt_taildrop_next_name("foo.tar", out, sizeof(out)) && strcmp(out, "foo (1).tar") == 0);
    CHECK(bt_taildrop_next_name("foo.tar.gz", out, sizeof(out)) && strcmp(out, "foo (1).tar.gz") == 0);
    CHECK(bt_taildrop_next_name(".bashrc", out, sizeof(out)) && strcmp(out, ".bashrc (1)") == 0);
    CHECK(bt_taildrop_next_name("rawr 2023.12.15.txt", out, sizeof(out)) &&
          strcmp(out, "rawr 2023.12.15 (1).txt") == 0);
    CHECK(bt_taildrop_next_name("archive.7z", out, sizeof(out)) && strcmp(out, "archive (1).7z") == 0);

    {
        static const uint8_t a4[4] = { 100, 100, 101, 102 };
        uint16_t p0 = bt_taildrop_peerapi_port(4, a4, 0);
        uint16_t p1 = bt_taildrop_peerapi_port(4, a4, 1);
        CHECK(p0 >= (32 << 10));
        CHECK(p1 != p0);
    }
}

TEST(netmap_taildrop_caps)
{
    static const uint8_t peer[4] = { 127, 0, 0, 1 };
    char json[4096];

    fresh_dirs();
    netmap_init();
    REQUIRE(apply_json(MAP_LOOP));
    CHECK(ts_netmap_self_file_sharing(&NM));
    CHECK(!ts_netmap_self_tagged(&NM));
    CHECK(ts_netmap_peer_can_put_file(&NM, 4, peer));
    CHECK(ts_netmap_can_send_file_to(&NM, ts_netmap_at(&NM, 0)));

    /* same user but our node tagged: not allowed without a grant */
    REQUIRE(apply_json("{\"Node\":{\"ID\":1,\"Name\":\"phone.tail.ts.net.\",\"User\":10,\"Tags\":[\"tag:phone\"],"
                       "\"Addresses\":[\"127.0.0.2/32\"],"
                       "\"CapMap\":{\"https://tailscale.com/cap/file-sharing\":null}}}"));
    CHECK(ts_netmap_self_tagged(&NM));
    CHECK(!ts_netmap_peer_can_put_file(&NM, 4, peer));

    /* a file-send grant for the peer allows it */
    REQUIRE(apply_json("{\"PacketFilter\":[{\"SrcIPs\":[\"127.0.0.1/32\"],\"CapGrant\":[{\"Dsts\":[\"127.0.0.2/32\"],"
                       "\"CapMap\":{\"https://tailscale.com/cap/file-send\":null}}]}]}"));
    CHECK(ts_netmap_peer_has_file_send(&NM, 4, peer));
    CHECK(ts_netmap_peer_can_put_file(&NM, 4, peer));

    /* different user without file-sharing-target: not a send target; grant makes it one */
    REQUIRE(apply_json("{\"Node\":{\"ID\":1,\"Name\":\"phone.tail.ts.net.\",\"User\":10,"
                       "\"Addresses\":[\"127.0.0.2/32\"],"
                       "\"CapMap\":{\"https://tailscale.com/cap/file-sharing\":null}},"
                       "\"Peers\":[{\"ID\":2,\"Name\":\"nas.tail.ts.net.\",\"User\":11,\"Key\":"
                       "\"nodekey:0202020202020202020202020202020202020202020202020202020202020202\","
                       "\"Addresses\":[\"127.0.0.1/32\"],\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":41641}]}}]}"));
    CHECK(!ts_netmap_can_send_file_to(&NM, ts_netmap_at(&NM, 0)));
    REQUIRE(apply_json("{\"PacketFilters\":{\"base\":[{\"SrcIPs\":[\"127.0.0.1/32\"],\"CapGrant\":[{\"Dsts\":[\"127.0.0.2/32\"],"
                       "\"CapMap\":{\"https://tailscale.com/cap/file-sharing-target\":null}}]}]}}"));
    CHECK(ts_netmap_can_send_file_to(&NM, ts_netmap_at(&NM, 0)));
    (void)json;
}

TEST(storage_and_http)
{
    bt_store st;
    bt_drive_io_hooks io;
    bt_drive* d;
    char svc[256], resp[8192], path[600];
    uint16_t port;

    fresh_dirs();
    REQUIRE(bt_store_open(&st, store_dir));
    netmap_init();
    REQUIRE(apply_json(MAP_LOOP));
    memset(&io, 0, sizeof(io));
    io.taildrop_dir = sdir;
    io.taildrop_uid = -1;
    io.taildrop_gid = -1;
    io.taildrop_event = on_event;
    event_count = 0;
    d = bt_drive_new(&st, "deadbeef", "ts test", &io);
    REQUIRE(d != NULL);
    bt_drive_set_netmap(d, &NM);
    REQUIRE(bt_drive_hostinfo_services(d, svc, sizeof(svc)) > 0);
    port = bt_drive_peerapi_port(d);
    REQUIRE(port != 0);

    CHECK(http_call(d, port, "PUT /v0/put/foo HTTP/1.1\r\nHost: peer\r\nContent-Length: 5\r\n\r\nhello",
                    resp, sizeof(resp)));
    CHECK(strstr(resp, "200 OK") != NULL);
    snprintf(path, sizeof(path), "%s/foo", sdir);
    CHECK(read_file(path) && strcmp(read_file(path), "hello") == 0);
    CHECK(event_count == 1 && strcmp(event_action, "received") == 0 && strcmp(event_name, "foo") == 0);

    /* duplicate gets the next name */
    CHECK(http_call(d, port, "PUT /v0/put/foo HTTP/1.1\r\nHost: peer\r\nContent-Length: 3\r\n\r\nbye",
                    resp, sizeof(resp)));
    CHECK(strstr(resp, "200 OK") != NULL);
    snprintf(path, sizeof(path), "%s/foo (1)", sdir);
    CHECK(read_file(path) && strcmp(read_file(path), "bye") == 0);

    /* empty body without Content-Length makes an empty file */
    CHECK(http_call(d, port, "PUT /v0/put/empty HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp)));
    CHECK(strstr(resp, "200 OK") != NULL);
    snprintf(path, sizeof(path), "%s/empty", sdir);
    CHECK(read_file(path) && strcmp(read_file(path), "") == 0);

    /* chunked body */
    CHECK(http_call(d, port, "PUT /v0/put/chunked.txt HTTP/1.1\r\nHost: peer\r\nTransfer-Encoding: chunked\r\n\r\n"
                    "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", resp, sizeof(resp)));
    CHECK(strstr(resp, "200 OK") != NULL);
    snprintf(path, sizeof(path), "%s/chunked.txt", sdir);
    CHECK(read_file(path) && strcmp(read_file(path), "hello world") == 0);

    /* invalid names */
    CHECK(http_call(d, port, "PUT /v0/put/ HTTP/1.1\r\nHost: peer\r\nContent-Length: 0\r\n\r\n", resp, sizeof(resp)));
    CHECK(strstr(resp, "400") != NULL && strstr(resp, "invalid filename") != NULL);
    CHECK(http_call(d, port, "PUT /v0/put/foo%2Fbar HTTP/1.1\r\nHost: peer\r\nContent-Length: 0\r\n\r\n", resp, sizeof(resp)));
    CHECK(strstr(resp, "400") != NULL);
    CHECK(http_call(d, port, "PUT /v0/put/foo.partial HTTP/1.1\r\nHost: peer\r\nContent-Length: 0\r\n\r\n", resp, sizeof(resp)));
    CHECK(strstr(resp, "400") != NULL);
    CHECK(http_call(d, port, "GET /v0/put/foo HTTP/1.1\r\nHost: peer\r\n\r\n", resp, sizeof(resp)));
    CHECK(strstr(resp, "405") != NULL);
    CHECK(http_call(d, port, "PUT /v0/put/foo HTTP/1.1\r\nHost: peer\r\nOrigin: http://x\r\nContent-Length: 0\r\n\r\n", resp, sizeof(resp)));
    CHECK(strstr(resp, "403") != NULL);

    /* at most two headings / transfers at once: a third gets 503 */
    {
        int s1, s2;
        struct sockaddr_in sa;
        const char* h = "PUT /v0/put/slow HTTP/1.1\r\nHost: peer\r\nContent-Length: 10\r\n\r\nabc";
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        s1 = socket(AF_INET, SOCK_STREAM, 0);
        s2 = socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE(s1 >= 0 && s2 >= 0);
        REQUIRE(connect(s1, (struct sockaddr*)&sa, sizeof(sa)) == 0);
        REQUIRE(connect(s2, (struct sockaddr*)&sa, sizeof(sa)) == 0);
        send(s1, h, strlen(h), 0);
        send(s2, h, strlen(h), 0);
        drive_pump(d);
        CHECK(http_call(d, port, "PUT /v0/put/third HTTP/1.1\r\nHost: peer\r\nContent-Length: 1\r\n\r\nx",
                        resp, sizeof(resp)));
        CHECK(strstr(resp, "503") != NULL);
        close(s1);
        close(s2);
        drive_pump(d);
        snprintf(path, sizeof(path), "%s/slow.partial", sdir);
        CHECK(access(path, F_OK) != 0);
    }

    /* free-space floor: refuse and leave no partial */
    {
        bt_taildrop_recv r;
        int stt = 0;
        char err[128] = "";
        bt_taildrop_cfg c;
        bt_taildrop_config_defaults(&c);
        snprintf(c.dir, sizeof(c.dir), "%s", sdir);
        c.min_free = (uint64_t)1 << 60;
        CHECK(!bt_taildrop_recv_begin(&c, "big", 10, &r, &stt, err, sizeof(err)));
        CHECK(stt == 507);
        snprintf(path, sizeof(path), "%s/big.partial", sdir);
        CHECK(access(path, F_OK) != 0);
    }

    bt_drive_free(d);
}

TEST(outgoing_send)
{
    bt_store st;
    bt_drive_io_hooks io;
    bt_drive* d;
    char json[4096], path[600], got[4096];
    int srv, one = 1, cfd = -1;
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    char resp[8192];
    uint16_t port;
    char err[256] = "";
    int i;

    fresh_dirs();
    snprintf(path, sizeof(path), "%s/send.txt", root);
    put_file(path, "file payload");
    srv = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(srv >= 0);
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    REQUIRE(bind(srv, (struct sockaddr*)&sa, sizeof(sa)) == 0);
    REQUIRE(listen(srv, 4) == 0);
    REQUIRE(getsockname(srv, (struct sockaddr*)&sa, &sl) == 0);
    port = ntohs(sa.sin_port);

    netmap_init();
    snprintf(json, sizeof(json),
        "{\"Node\":{\"ID\":1,\"Name\":\"phone.tail.ts.net.\",\"User\":10,\"Key\":"
        "\"nodekey:0101010101010101010101010101010101010101010101010101010101010101\","
        "\"Addresses\":[\"127.0.0.2/32\"],"
        "\"CapMap\":{\"https://tailscale.com/cap/file-sharing\":null}},"
        "\"Peers\":[{\"ID\":2,\"Name\":\"nas.tail.ts.net.\",\"User\":10,\"Key\":"
        "\"nodekey:0202020202020202020202020202020202020202020202020202020202020202\","
        "\"Addresses\":[\"127.0.0.1/32\"],\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":%u}]},"
        "\"Online\":true}],\"Domain\":\"tail.ts.net\"}", (unsigned)port);
    REQUIRE(apply_json(json));

    REQUIRE(bt_store_open(&st, store_dir));
    memset(&io, 0, sizeof(io));
    io.taildrop_dir = sdir;
    io.taildrop_uid = -1;
    io.taildrop_gid = -1;
    io.taildrop_event = on_event;
    event_count = 0;
    d = bt_drive_new(&st, "deadbeef", "ts test", &io);
    REQUIRE(d != NULL);
    bt_drive_set_netmap(d, &NM);
    CHECK(bt_drive_drop_target_count(d) == 1);

    CHECK(bt_drive_drop_send(d, "nas", path, err, sizeof(err)));
    for (i = 0; i < 200 && cfd < 0; i++) {
        struct pollfd p = { srv, POLLIN, 0 };
        drive_pump(d);
        poll(&p, 1, 2);
        if (p.revents & POLLIN) cfd = accept(srv, NULL, NULL);
    }
    REQUIRE(cfd >= 0);
    memset(got, 0, sizeof(got));
    {
        size_t glen = 0;
        for (i = 0; i < 200; i++) {
            struct pollfd p = { cfd, POLLIN, 0 };
            drive_pump(d);
            poll(&p, 1, 2);
            if (p.revents & (POLLIN | POLLHUP)) {
                ssize_t n = recv(cfd, got + glen, sizeof(got) - 1 - glen, 0);
                if (n <= 0) break;
                glen += (size_t)n;
            }
            if (strstr(got, "file payload")) break;
        }
        CHECK(strstr(got, "PUT /v0/put/send.txt HTTP/1.1") != NULL);
        CHECK(strstr(got, "Host: peer") != NULL);
        CHECK(strstr(got, "Content-Length: 12") != NULL);
        CHECK(strstr(got, "file payload") != NULL);
    }
    send(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n{}\n", 60, 0);
    close(cfd);
    for (i = 0; i < 100 && event_count == 0; i++) drive_pump(d);
    CHECK(event_count == 1 && strcmp(event_action, "sent") == 0 && strcmp(event_name, "send.txt") == 0);
    CHECK(strcmp(event_peer, "nas") == 0);
    close(srv);
    bt_drive_free(d);
    (void)resp;
}

int main(void)
{
    char cmd[400];
    snprintf(root, sizeof(root), "/tmp/bt-tdrop-%ld", (long)getpid());
    snprintf(sdir, sizeof(sdir), "%s/drop", root);
    snprintf(store_dir, sizeof(store_dir), "%s/state", root);
    printf("test_taildrop\n");
    RUN(names_and_ports);
    RUN(netmap_taildrop_caps);
    RUN(storage_and_http);
    RUN(outgoing_send);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
    if (system(cmd) != 0) fprintf(stderr, "cleanup failed\n");
    return t_summary("test_taildrop");
}
