/*
 * ts_geneve - see ts_geneve.h.
 */

#include "ts_geneve.h"

int ts_geneve_put(uint8_t* out, size_t cap, uint32_t vni, uint16_t proto, int control)
{
    if (!out || cap < TS_GENEVE_LEN || (vni & 0xff000000u)) return 0;
    out[0] = 0;
    out[1] = control ? (uint8_t)0x80 : 0;
    out[2] = (uint8_t)(proto >> 8);
    out[3] = (uint8_t)proto;
    out[4] = (uint8_t)(vni >> 16);
    out[5] = (uint8_t)(vni >> 8);
    out[6] = (uint8_t)vni;
    out[7] = 0;
    return 1;
}

int ts_geneve_get(const uint8_t* b, size_t len, uint32_t* vni, uint16_t* proto, int* control)
{
    uint16_t p;

    if (!b || len < TS_GENEVE_LEN) return 0;
    if ((b[0] & 0xc0) != 0 || (b[1] & 0x3f) != 0 || b[7] != 0) return 0;
    p = (uint16_t)(((uint16_t)b[2] << 8) | b[3]);
    if (p != TS_GENEVE_PROTO_DISCO && p != TS_GENEVE_PROTO_WG) return 0;
    if (vni) *vni = ((uint32_t)b[4] << 16) | ((uint32_t)b[5] << 8) | b[6];
    if (proto) *proto = p;
    if (control) *control = (b[1] & 0x80) != 0;
    return 1;
}
