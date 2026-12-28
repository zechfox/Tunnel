/*
 * ts_disco - see ts_disco.h.
 */

#include "ts_disco.h"

#include <string.h>

static const uint8_t disco_magic[TS_DISCO_MAGIC_LEN] = { 'T', 'S', 0xf0, 0x9f, 0x92, 0xac };

#define EP_WIRE_LEN     18          /* IP (16) and port (2) */
#define PONG_BODY_LEN   (TS_DISCO_TXID_LEN + EP_WIRE_LEN)
#define BIND_BODY_LEN   (4 + 4 + TS_DISCO_KEY_LEN + TS_DISCO_CHALLENGE_LEN)    /* 72 */
#define RELAY_FIXED_LEN (TS_DISCO_KEY_LEN + 2 * TS_DISCO_KEY_LEN + 8 + 4 + 8 + 8)  /* 124 */
#define ALLOC_REQ_LEN   (2 * TS_DISCO_KEY_LEN + 4)                              /* 68 */

static void put32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put64(uint8_t* p, uint64_t v)
{
    put32(p, (uint32_t)(v >> 32));
    put32(p + 4, (uint32_t)v);
}

static uint32_t get32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t get64(const uint8_t* p)
{
    return ((uint64_t)get32(p) << 32) | (uint64_t)get32(p + 4);
}

int ts_disco_is(const uint8_t* pkt, size_t len)
{
    return pkt && len >= TS_DISCO_HEADER_LEN && memcmp(pkt, disco_magic, TS_DISCO_MAGIC_LEN) == 0;
}

const uint8_t* ts_disco_sender(const uint8_t* pkt)
{
    return pkt + TS_DISCO_MAGIC_LEN;
}

int ts_disco_shared(uint8_t shared[WG_BOX_KEY_LEN], const uint8_t their_pub[TS_DISCO_KEY_LEN], const wg_key* our_priv)
{
    wg_key pub;

    memcpy(pub.b, their_pub, TS_DISCO_KEY_LEN);
    return wg_box_beforenm(shared, &pub, our_priv);
}

/* An endpoint as 18 bytes: IPv4 as v4-mapped IPv6. 0 for an endpoint of no family. */
static int ep_put(uint8_t* p, const wg_endpoint* e)
{
    if (e->family == 4) {
        memset(p, 0, 10);
        p[10] = p[11] = 0xff;
        memcpy(p + 12, e->addr, 4);
    } else if (e->family == 6) {
        memcpy(p, e->addr, 16);
    } else {
        return 0;
    }
    p[16] = (uint8_t)(e->port >> 8);
    p[17] = (uint8_t)e->port;
    return 1;
}

/* 18 bytes as an endpoint; a v4-mapped address comes out IPv4, as netip's Unmap does. */
static void ep_get(wg_endpoint* e, const uint8_t* p)
{
    static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

    memset(e, 0, sizeof(*e));
    if (memcmp(p, mapped, sizeof(mapped)) == 0) {
        e->family = 4;
        memcpy(e->addr, p + 12, 4);
    } else {
        e->family = 6;
        memcpy(e->addr, p, 16);
    }
    e->port = (uint16_t)((p[16] << 8) | p[17]);
}

/* BindUDPRelayEndpointCommon into 72 bytes. */
static void bind_put(uint8_t* p, const ts_disco_bind* b)
{
    put32(p, b->vni);
    put32(p + 4, b->generation);
    memcpy(p + 8, b->remote_key, TS_DISCO_KEY_LEN);
    memcpy(p + 8 + TS_DISCO_KEY_LEN, b->challenge, TS_DISCO_CHALLENGE_LEN);
}

/* A UDPRelayEndpoint into `p`; 0 when it has too many or an invalid address. */
static size_t relay_put(uint8_t* p, size_t cap, const ts_disco_relay_endpoint* r)
{
    size_t i, len = RELAY_FIXED_LEN;

    if (r->n_addr > TS_DISCO_RELAY_EPS_MAX) return 0;
    if (cap < len + r->n_addr * EP_WIRE_LEN) return 0;
    memcpy(p, r->server_disco, TS_DISCO_KEY_LEN);
    memcpy(p + TS_DISCO_KEY_LEN, r->client_disco[0], TS_DISCO_KEY_LEN);
    memcpy(p + 2 * TS_DISCO_KEY_LEN, r->client_disco[1], TS_DISCO_KEY_LEN);
    put64(p + 3 * TS_DISCO_KEY_LEN, r->lamport_id);
    put32(p + 3 * TS_DISCO_KEY_LEN + 8, r->vni);
    put64(p + 3 * TS_DISCO_KEY_LEN + 12, r->bind_lifetime_ns);
    put64(p + 3 * TS_DISCO_KEY_LEN + 20, r->steady_state_lifetime_ns);
    for (i = 0; i < r->n_addr; i++) {
        if (!ep_put(p + len, &r->addr[i])) return 0;
        len += EP_WIRE_LEN;
    }
    return len;
}

/* The message inside the box: type, version 0, body. Returns its length, 0 when it cannot be. */
static size_t plain_put(uint8_t* p, size_t cap, const ts_disco_msg* m)
{
    size_t len = 2, i;

    if (cap < 2) return 0;
    p[0] = (uint8_t)m->type;
    p[1] = 0;
    switch (m->type) {
    case TS_DISCO_PING:
        if (m->padding > TS_DISCO_PLAIN_MAX ||
            len + TS_DISCO_TXID_LEN + (m->has_node_key ? TS_DISCO_KEY_LEN : 0) + m->padding > cap)
            return 0;
        memcpy(p + len, m->txid, TS_DISCO_TXID_LEN);
        len += TS_DISCO_TXID_LEN;
        if (m->has_node_key) {
            memcpy(p + len, m->node_key, TS_DISCO_KEY_LEN);
            len += TS_DISCO_KEY_LEN;
        }
        memset(p + len, 0, m->padding);
        return len + m->padding;
    case TS_DISCO_PONG:
        if (len + PONG_BODY_LEN > cap) return 0;
        memcpy(p + len, m->txid, TS_DISCO_TXID_LEN);
        len += TS_DISCO_TXID_LEN;
        if (!ep_put(p + len, &m->src)) return 0;
        return len + EP_WIRE_LEN;
    case TS_DISCO_CALL_ME_MAYBE:
        if (m->n_eps > TS_DISCO_EPS_MAX || len + m->n_eps * EP_WIRE_LEN > cap) return 0;
        for (i = 0; i < m->n_eps; i++) {
            if (!ep_put(p + len, &m->eps[i])) return 0;
            len += EP_WIRE_LEN;
        }
        return len;
    case TS_DISCO_BIND_UDP_RELAY_ENDPOINT:
    case TS_DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE:
    case TS_DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER:
        if (len + BIND_BODY_LEN > cap) return 0;
        bind_put(p + len, &m->bind);
        return len + BIND_BODY_LEN;
    case TS_DISCO_CALL_ME_MAYBE_VIA: {
        size_t n = relay_put(p + len, cap - len, &m->relay);
        return n ? len + n : 0;
    }
    case TS_DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST:
        if (len + ALLOC_REQ_LEN > cap) return 0;
        memcpy(p + len, m->alloc.client_disco[0], TS_DISCO_KEY_LEN);
        memcpy(p + len + TS_DISCO_KEY_LEN, m->alloc.client_disco[1], TS_DISCO_KEY_LEN);
        put32(p + len + 2 * TS_DISCO_KEY_LEN, m->alloc.generation);
        return len + ALLOC_REQ_LEN;
    case TS_DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE: {
        size_t n;
        if (len + 4 > cap) return 0;
        put32(p + len, m->alloc.generation);
        len += 4;
        n = relay_put(p + len, cap - len, &m->alloc.endpoint);
        return n ? len + n : 0;
    }
    default:
        return 0;
    }
}

size_t ts_disco_seal(uint8_t* out, size_t cap, const ts_disco_msg* m, const uint8_t our_pub[TS_DISCO_KEY_LEN],
                     const uint8_t shared[WG_BOX_KEY_LEN], const uint8_t nonce[WG_BOX_NONCE_LEN])
{
    uint8_t plain[TS_DISCO_PLAIN_MAX];
    size_t len = plain_put(plain, sizeof(plain), m);

    if (!len || cap < TS_DISCO_HEADER_LEN + WG_BOX_TAG_LEN + len) return 0;
    memcpy(out, disco_magic, TS_DISCO_MAGIC_LEN);
    memcpy(out + TS_DISCO_MAGIC_LEN, our_pub, TS_DISCO_KEY_LEN);
    memcpy(out + TS_DISCO_MAGIC_LEN + TS_DISCO_KEY_LEN, nonce, WG_BOX_NONCE_LEN);
    if (!wg_secretbox_seal(out + TS_DISCO_HEADER_LEN, plain, len, nonce, shared)) return 0;
    return TS_DISCO_HEADER_LEN + WG_BOX_TAG_LEN + len;
}

/* Bind common 72 bytes. */
static int bind_get(const uint8_t* p, size_t len, ts_disco_bind* b)
{
    if (len < BIND_BODY_LEN) return 0;
    memset(b, 0, sizeof(*b));
    b->vni = get32(p);
    b->generation = get32(p + 4);
    memcpy(b->remote_key, p + 8, TS_DISCO_KEY_LEN);
    memcpy(b->challenge, p + 8 + TS_DISCO_KEY_LEN, TS_DISCO_CHALLENGE_LEN);
    return 1;
}

/* A UDPRelayEndpoint body; as Go's decode: at least one AddrPort, whole 18-byte entries. */
static int relay_get(const uint8_t* p, size_t len, ts_disco_relay_endpoint* r)
{
    size_t i, n;

    if (len < RELAY_FIXED_LEN + EP_WIRE_LEN || (len - RELAY_FIXED_LEN) % EP_WIRE_LEN != 0) return 0;
    memset(r, 0, sizeof(*r));
    memcpy(r->server_disco, p, TS_DISCO_KEY_LEN);
    memcpy(r->client_disco[0], p + TS_DISCO_KEY_LEN, TS_DISCO_KEY_LEN);
    memcpy(r->client_disco[1], p + 2 * TS_DISCO_KEY_LEN, TS_DISCO_KEY_LEN);
    r->lamport_id = get64(p + 3 * TS_DISCO_KEY_LEN);
    r->vni = get32(p + 3 * TS_DISCO_KEY_LEN + 8);
    r->bind_lifetime_ns = get64(p + 3 * TS_DISCO_KEY_LEN + 12);
    r->steady_state_lifetime_ns = get64(p + 3 * TS_DISCO_KEY_LEN + 20);
    n = (len - RELAY_FIXED_LEN) / EP_WIRE_LEN;
    for (i = 0; i < n && i < TS_DISCO_RELAY_EPS_MAX; i++)
        ep_get(&r->addr[i], p + RELAY_FIXED_LEN + i * EP_WIRE_LEN);
    r->n_addr = n < TS_DISCO_RELAY_EPS_MAX ? n : TS_DISCO_RELAY_EPS_MAX;
    return 1;
}

/* disco.Parse on what was inside the box. */
static int plain_read(const uint8_t* p, size_t len, ts_disco_msg* m)
{
    uint8_t type, ver;
    size_t i;

    memset(m, 0, sizeof(*m));
    if (len < 2) return 0;
    type = p[0];
    ver = p[1];
    p += 2;
    len -= 2;
    switch (type) {
    case TS_DISCO_PING:
        if (len < TS_DISCO_TXID_LEN) return 0;
        m->type = TS_DISCO_PING;
        memcpy(m->txid, p, TS_DISCO_TXID_LEN);
        m->padding = len - TS_DISCO_TXID_LEN;
        if (len >= TS_DISCO_TXID_LEN + TS_DISCO_KEY_LEN) {
            /* 32 zero bytes are no key (Go's IsZero) - also when they were padding after no key */
            static const uint8_t zero[TS_DISCO_KEY_LEN];
            memcpy(m->node_key, p + TS_DISCO_TXID_LEN, TS_DISCO_KEY_LEN);
            m->has_node_key = memcmp(m->node_key, zero, TS_DISCO_KEY_LEN) != 0;
            m->padding -= TS_DISCO_KEY_LEN;
        }
        return 1;
    case TS_DISCO_PONG:
        if (len < PONG_BODY_LEN) return 0;
        m->type = TS_DISCO_PONG;
        memcpy(m->txid, p, TS_DISCO_TXID_LEN);
        ep_get(&m->src, p + TS_DISCO_TXID_LEN);
        return 1;
    case TS_DISCO_CALL_ME_MAYBE:
        m->type = TS_DISCO_CALL_ME_MAYBE;
        if (len % EP_WIRE_LEN != 0 || ver != 0 || len == 0) return 1;
        for (i = 0; i < len / EP_WIRE_LEN && m->n_eps < TS_DISCO_EPS_MAX; i++)
            ep_get(&m->eps[m->n_eps++], p + i * EP_WIRE_LEN);
        return 1;
    case TS_DISCO_BIND_UDP_RELAY_ENDPOINT:
    case TS_DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE:
    case TS_DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER:
        m->type = (ts_disco_type)type;
        return bind_get(p, len, &m->bind);
    case TS_DISCO_CALL_ME_MAYBE_VIA:
        m->type = TS_DISCO_CALL_ME_MAYBE_VIA;
        if (ver != 0) return 1;             /* Go returns an empty message, no error */
        return relay_get(p, len, &m->relay);
    case TS_DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST:
        m->type = TS_DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST;
        if (ver != 0) return 1;
        if (len < ALLOC_REQ_LEN) return 0;
        memcpy(m->alloc.client_disco[0], p, TS_DISCO_KEY_LEN);
        memcpy(m->alloc.client_disco[1], p + TS_DISCO_KEY_LEN, TS_DISCO_KEY_LEN);
        m->alloc.generation = get32(p + 2 * TS_DISCO_KEY_LEN);
        return 1;
    case TS_DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE:
        m->type = TS_DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE;
        if (ver != 0) return 1;
        if (len < 4) return 0;
        m->alloc.generation = get32(p);
        return relay_get(p + 4, len - 4, &m->alloc.endpoint);
    default:
        m->type = TS_DISCO_OTHER;
        return 1;
    }
}

int ts_disco_open(const uint8_t* pkt, size_t len, const uint8_t shared[WG_BOX_KEY_LEN], ts_disco_msg* m)
{
    uint8_t plain[TS_DISCO_PLAIN_MAX];
    size_t blen;

    memset(m, 0, sizeof(*m));
    if (!ts_disco_is(pkt, len)) return 0;
    blen = len - TS_DISCO_HEADER_LEN;
    if (blen < WG_BOX_TAG_LEN || blen - WG_BOX_TAG_LEN > sizeof(plain)) return 0;
    if (!wg_secretbox_open(plain, pkt + TS_DISCO_HEADER_LEN, blen, pkt + TS_DISCO_MAGIC_LEN + TS_DISCO_KEY_LEN, shared))
        return 0;
    return plain_read(plain, blen - WG_BOX_TAG_LEN, m);
}
