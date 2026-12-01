#include <stdio.h>
#include <stdlib.h>

/* packet parser: first byte is the payload length */
int parse(const unsigned char *pkt, int pkt_len) {
    char buf[64];
    int len = pkt[0];
    int i;
    for (i = 0; i <= len; i++) {
        buf[i] = pkt[i + 1];
    }
    return buf[0];
}

int main(void) {
    unsigned char data[300];
    size_t n = fread(data, 1, sizeof(data), stdin);
    return parse(data, (int)n);
}
