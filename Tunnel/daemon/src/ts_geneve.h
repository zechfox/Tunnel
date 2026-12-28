/*
 * ts_geneve - the fixed 8-byte Geneve header Tailscale's peer relays (UDP relays) put before
 * disco and WireGuard packets (docs/TAILSCALE.md section 11a; refs/tailscale/net/packet/geneve.go),
 * without I/O:
 *
 *   ver (2 bits, 0) | opt len (6 bits, 0) | O control (1) | reserved (6 bits, 0) | protocol (16, BE)
 *   VNI (24, BE) | reserved (8, 0)
 *
 * Every packet sent with a VNI carries the header: protocol 0x7A11 for disco and 0x7A12 for
 * WireGuard. Bind/Challenge/Answer disco messages have the control bit set; forwarded data and
 * Ping/Pong do not.
 */

#ifndef TS_GENEVE_H
#define TS_GENEVE_H

#include <stddef.h>
#include <stdint.h>

#define TS_GENEVE_LEN           8
#define TS_GENEVE_PROTO_DISCO   0x7A11
#define TS_GENEVE_PROTO_WG      0x7A12

/* Encodes a header with version and reserved bits zero. `vni` is 24 bits. 1 on success; 0 when
 * `cap` < TS_GENEVE_LEN or `vni` has bits above 24. */
int ts_geneve_put(uint8_t* out, size_t cap, uint32_t vni, uint16_t proto, int control);

/* Whether `b` looks like a well-formed Geneve header as Tailscale sends them (version 0, no
 * options, reserved zero, one of our two protocols). Does not require len >= whole datagram. */
int ts_geneve_get(const uint8_t* b, size_t len, uint32_t* vni, uint16_t* proto, int* control);

#endif /* TS_GENEVE_H */
