#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>

struct hb { uint8_t type; uint16_t len; uint8_t payload[]; };

void heartbeat(int fd, struct hb *req, size_t received) {
    uint8_t resp[65536];
    uint16_t claimed = ntohs(req->len);
    resp[0] = 2;
    memcpy(resp + 3, req->payload, claimed);
    send(fd, resp, claimed + 3, 0);
}
