#include <stdint.h>
#include <stdlib.h>
#include <arpa/inet.h>

struct item { uint32_t id; uint32_t price; uint64_t ts; };

struct item *read_items(int sock) {
    uint32_t count;
    recv(sock, &count, sizeof(count), 0);
    count = ntohl(count);
    if (count == 0) return NULL;
    struct item *v = malloc(count * sizeof(struct item));
    for (uint32_t i = 0; i < count; i++)
        recv(sock, &v[i], sizeof(struct item), 0);
    return v;
}
