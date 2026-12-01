#include <string.h>
#include <stdint.h>

#define MAX_PAYLOAD 64

int parse(const uint8_t *pkt, size_t received, uint8_t out[MAX_PAYLOAD]) {
    if (received < 1)
        return -1;
    size_t len = pkt[0];
    if (len > MAX_PAYLOAD || len > received - 1)
        return -1;
    memcpy(out, pkt + 1, len);
    return (int)len;
}
