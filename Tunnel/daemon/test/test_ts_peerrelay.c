/*
 * Peer relays: the Geneve header, the disco messages around a UDP relay endpoint, the netmap
 * capability grants that make a peer a relay server, and the path preference (a direct path beats
 * a peer relay, a trusted direct path is not replaced by a relay). Network end-to-end behavior is
 * covered by the Tailscale stand; this keeps the sans-IO pieces honest.
 */

#include "test_util.h"
#include "../src/ts_disco.h"
#include "../src/ts_geneve.h"
#include "../src/ts_json.h"
#include "../src/ts_netmap.h"
#include "../src/ts_path.h"

static void ep4(wg_endpoint* e, uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port)
{
    memset(e, 0, sizeof(*e));
    e->family = 4;
    e->addr[0] = a;
    e->addr[1] = b;
    e->addr[2] = c;
    e->addr[3] = d;
    e->port = port;
}

TEST(geneve)
{
    uint8_t b[TS_GENEVE_LEN + 2];
    uint32_t vni = 0;
    uint16_t proto = 0;
    int control = 0;

    CHECK(!ts_geneve_put(b, 7, 1, TS_GENEVE_PROTO_WG, 0));
    CHECK(ts_geneve_put(b, sizeof(b), 0x123456, TS_GENEVE_PROTO_DISCO, 1));
    CHECK(b[0] == 0 && b[1] == 0x80 && b[2] == 0x7a && b[3] == 0x11 && b[4] == 0x12 && b[5] == 0x34 &&
          b[6] == 0x56 && b[7] == 0);
    CHECK(ts_geneve_get(b, sizeof(b), &vni, &proto, &control));
    CHECK(vni == 0x123456 && proto == TS_GENEVE_PROTO_DISCO && control == 1);
    b[7] = 1;
    CHECK(!ts_geneve_get(b, sizeof(b), &vni, &proto, &control));
    b[7] = 0;
    b[3] = 0x13;
    CHECK(!ts_geneve_get(b, sizeof(b), &vni, &proto, &control));
}

TEST(disco_relay_messages)
{
    wg_key apriv, bpriv, apub, bpub;
    uint8_t shared[WG_BOX_KEY_LEN], nonce[WG_BOX_NONCE_LEN];
    ts_disco_msg m, back;
    uint8_t frame[TS_DISCO_FRAME_MAX];
    size_t n;
    int i;

    REQUIRE(wg_key_generate(&apriv, &apub) && wg_key_generate(&bpriv, &bpub));
    REQUIRE(ts_disco_shared(shared, bpub.b, &apriv));
    for (i = 0; i < WG_BOX_NONCE_LEN; i++) nonce[i] = (uint8_t)(i + 1);

    /* Bind / Challenge / Answer common 72-byte body. */
    memset(&m, 0, sizeof(m));
    m.type = TS_DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER;
    m.bind.vni = 0xabcdef;
    m.bind.generation = 0x10203040u;
    memcpy(m.bind.remote_key, bpub.b, 32);
    for (i = 0; i < TS_DISCO_CHALLENGE_LEN; i++) m.bind.challenge[i] = (uint8_t)(0x55 + i);
    n = ts_disco_seal(frame, sizeof(frame), &m, apub.b, shared, nonce);
    REQUIRE(n > 0);
    REQUIRE(ts_disco_open(frame, n, shared, &back));
    CHECK(back.type == m.type && back.bind.vni == m.bind.vni &&
          back.bind.generation == m.bind.generation &&
          memcmp(back.bind.remote_key, m.bind.remote_key, 32) == 0 &&
          memcmp(back.bind.challenge, m.bind.challenge, 32) == 0);

    /* Allocate request. */
    memset(&m, 0, sizeof(m));
    m.type = TS_DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST;
    memcpy(m.alloc.client_disco[0], apub.b, 32);
    memcpy(m.alloc.client_disco[1], bpub.b, 32);
    m.alloc.generation = 77;
    n = ts_disco_seal(frame, sizeof(frame), &m, apub.b, shared, nonce);
    REQUIRE(n > 0);
    REQUIRE(ts_disco_open(frame, n, shared, &back));
    CHECK(back.type == m.type && back.alloc.generation == 77 &&
          memcmp(back.alloc.client_disco[0], apub.b, 32) == 0 &&
          memcmp(back.alloc.client_disco[1], bpub.b, 32) == 0);

    /* Allocate response / CallMeMaybeVia with a relay endpoint (two IPv4 addresses). */
    memset(&m, 0, sizeof(m));
    m.type = TS_DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE;
    m.alloc.generation = 88;
    memcpy(m.alloc.endpoint.server_disco, apub.b, 32);
    memcpy(m.alloc.endpoint.client_disco[0], apub.b, 32);
    memcpy(m.alloc.endpoint.client_disco[1], bpub.b, 32);
    m.alloc.endpoint.lamport_id = 1234;
    m.alloc.endpoint.vni = 0x111111;
    m.alloc.endpoint.bind_lifetime_ns = 30000000000ULL;
    m.alloc.endpoint.steady_state_lifetime_ns = 300000000000ULL;
    m.alloc.endpoint.n_addr = 2;
    ep4(&m.alloc.endpoint.addr[0], 192, 168, 1, 2, 41641);
    ep4(&m.alloc.endpoint.addr[1], 203, 0, 113, 4, 51820);
    n = ts_disco_seal(frame, sizeof(frame), &m, apub.b, shared, nonce);
    REQUIRE(n > 0);
    REQUIRE(ts_disco_open(frame, n, shared, &back));
    CHECK(back.type == m.type && back.alloc.generation == 88);
    CHECK(memcmp(back.alloc.endpoint.server_disco, apub.b, 32) == 0);
    CHECK(back.alloc.endpoint.lamport_id == 1234 && back.alloc.endpoint.vni == 0x111111);
    CHECK(back.alloc.endpoint.bind_lifetime_ns == 30000000000ULL);
    CHECK(back.alloc.endpoint.steady_state_lifetime_ns == 300000000000ULL);
    CHECK(back.alloc.endpoint.n_addr == 2 && back.alloc.endpoint.addr[1].port == 51820);

    memset(&m, 0, sizeof(m));
    m.type = TS_DISCO_CALL_ME_MAYBE_VIA;
    m.relay = back.alloc.endpoint;
    n = ts_disco_seal(frame, sizeof(frame), &m, apub.b, shared, nonce);
    REQUIRE(n > 0);
    REQUIRE(ts_disco_open(frame, n, shared, &back));
    CHECK(back.type == TS_DISCO_CALL_ME_MAYBE_VIA && back.relay.n_addr == 2 &&
          back.relay.vni == 0x111111);

    /* A relay endpoint with no address is refused on the wire, as Go's decode refuses it. */
    memset(&m, 0, sizeof(m));
    m.type = TS_DISCO_CALL_ME_MAYBE_VIA;
    m.relay.server_disco[0] = 1;
    n = ts_disco_seal(frame, sizeof(frame), &m, apub.b, shared, nonce);
    REQUIRE(n > 0);
    CHECK(!ts_disco_open(frame, n, shared, &back));
}

static jsmntok_t tok[4096];
static ts_json doc;
static ts_netmap_result res;
static ts_node nodes[16];
static uint16_t idx[32];
static uint8_t arena[8192];
static ts_netmap nm;

static int apply(const char* json)
{
    if (!ts_json_parse(&doc, json, strlen(json), tok, sizeof(tok) / sizeof(tok[0]))) return 0;
    return ts_netmap_apply(&nm, &doc, ts_time_zero(), &res);
}

TEST(netmap_relay)
{
    const char* js =
        "{\"Node\":{\"ID\":1,\"Name\":\"me.ts.net.\",\"Key\":\"nodekey:"
        "1111111111111111111111111111111111111111111111111111111111111111\","
        "\"Addresses\":[\"100.64.0.1/32\"],\"Cap\":130},"
        "\"Peers\":["
        "{\"ID\":2,\"Name\":\"relay.ts.net.\",\"Key\":\"nodekey:"
        "2222222222222222222222222222222222222222222222222222222222222222\","
        "\"DiscoKey\":\"discokey:"
        "2222222222222222222222222222222222222222222222222222222222222222\","
        "\"Addresses\":[\"100.64.0.2/32\"],\"Hostinfo\":{\"PeerRelay\":true},\"Cap\":130},"
        "{\"ID\":3,\"Name\":\"old.ts.net.\",\"Key\":\"nodekey:"
        "3333333333333333333333333333333333333333333333333333333333333333\","
        "\"DiscoKey\":\"discokey:"
        "3333333333333333333333333333333333333333333333333333333333333333\","
        "\"Addresses\":[\"100.64.0.3/32\"],\"Cap\":120}],"
        "\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"CapGrant\":[{\"Dsts\":[\"0.0.0.0/0\",\"::/0\"],"
        "\"CapMap\":{\"tailscale.com/cap/relay-target\":null,\"tailscale.com/cap/relay\":null}}]}]}";
    const ts_node* list[4];
    const ts_node* relay;
    uint8_t addr4[4] = { 100, 64, 0, 2 };
    uint8_t old4[4] = { 100, 64, 0, 3 };

    ts_netmap_init(&nm, nodes, idx, 16, arena, sizeof(arena));
    REQUIRE(apply(js));
    CHECK(ts_netmap_count(&nm) == 2);
    CHECK(ts_netmap_relay_servers(&nm, list, 4) == 1);
    relay = ts_netmap_find_id(&nm, 2);
    REQUIRE(relay);
    CHECK(ts_node_relay_capable(relay));
    CHECK(ts_netmap_node_is_relay_server(&nm, relay));
    CHECK(ts_netmap_peer_has_relay(&nm, 4, addr4));
    CHECK(!ts_netmap_node_is_relay_server(&nm, ts_netmap_find_id(&nm, 1)));
    CHECK(!ts_netmap_node_is_relay_server(&nm, ts_netmap_find_id(&nm, 3)));
    (void)old4;

    /* The real control (v1.104) writes CapGrant before SrcIPs: key order must not matter. */
    REQUIRE(apply("{\"Node\":{\"ID\":1,\"Name\":\"me.ts.net.\",\"Key\":\"nodekey:"
                  "1111111111111111111111111111111111111111111111111111111111111111\","
                  "\"Addresses\":[\"100.64.0.1/32\"],\"Cap\":130},"
                  "\"Peers\":[{\"ID\":2,\"Name\":\"relay.ts.net.\",\"Key\":\"nodekey:"
                  "2222222222222222222222222222222222222222222222222222222222222222\","
                  "\"DiscoKey\":\"discokey:"
                  "2222222222222222222222222222222222222222222222222222222222222222\","
                  "\"Addresses\":[\"100.64.0.2/32\"],\"Cap\":152}],"
                  "\"PacketFilter\":[{\"CapGrant\":[{\"CapMap\":{\"tailscale.com/cap/relay-target\":null},"
                  "\"Dsts\":[\"100.64.0.1/32\",\"fd7a:115c:a1e0::1/128\"]}],"
                  "\"SrcIPs\":[\"100.64.0.2\",\"fd7a:115c:a1e0::2\"]}]}"));
    CHECK(ts_netmap_relay_servers(&nm, list, 4) == 1);
    CHECK(ts_netmap_node_is_relay_server(&nm, ts_netmap_find_id(&nm, 2)));

    /* A node attribute disables our relay client / server roles. */
    REQUIRE(apply("{\"Node\":{\"ID\":1,\"Name\":\"me.ts.net.\",\"Key\":\"nodekey:"
                  "1111111111111111111111111111111111111111111111111111111111111111\","
                  "\"Addresses\":[\"100.64.0.1/32\"],\"CapMap\":{\"disable-relay-client\":null,"
                  "\"disable-relay-server\":null},\"Cap\":130}}"));
    CHECK(ts_netmap_self_relay_client_disabled(&nm));
    CHECK(ts_netmap_self_relay_server_disabled(&nm));
}

TEST(path_relay)
{
    ts_path p;
    wg_endpoint eps[1], srv, to;
    uint32_t vni = 0;
    uint8_t sd[32] = { 9 };

    ep4(&eps[0], 192, 168, 1, 15, 41641);
    ep4(&srv, 203, 0, 113, 9, 40000);
    ts_path_init(&p);
    ts_path_netmap(&p, eps, 1);
    ts_path_relay_ready(&p, &srv, 0x1234, sd, 5000000ULL, 1000000000ULL);
    CHECK(ts_path_best(&p, 1000000000ULL, &to, &vni) && vni == 0x1234);
    CHECK(!ts_path_direct(&p, 1000000000ULL, &to));
    /* a trusted direct path wins over a peer relay */
    {
        uint8_t txid[TS_PATH_INFLIGHT][TS_PATH_TXID_LEN];
        wg_endpoint sent[TS_PATH_INFLIGHT];
        size_t n;
        ts_path_reset(&p);
        memset(txid, 2, sizeof(txid));
        n = ts_path_send_v(&p, 2000000000ULL, sent, NULL,
                           (const uint8_t(*)[TS_PATH_TXID_LEN])txid, TS_PATH_INFLIGHT);
        REQUIRE(n == 1);
        CHECK(ts_path_pong(&p, txid[0], 2000000000ULL + 1000000ULL));
        CHECK(ts_path_direct(&p, 2000000000ULL + 1000000ULL, &to));
        ts_path_relay_ready(&p, &srv, 0x1234, sd, 1000000ULL, 2000000000ULL + 1000000ULL);
        CHECK(ts_path_direct(&p, 2000000000ULL + 1000000ULL, &to));
    }
}

int main(void)
{
    if (!wg_crypto_init()) {
        fprintf(stderr, "wg_crypto_init failed\n");
        return 1;
    }
    printf("test_ts_peerrelay\n");
    RUN(geneve);
    RUN(disco_relay_messages);
    RUN(netmap_relay);
    RUN(path_relay);
    return t_summary("test_ts_peerrelay");
}
