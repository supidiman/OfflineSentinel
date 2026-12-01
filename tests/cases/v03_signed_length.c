#include <string.h>
#include <stdlib.h>

#define MAX_NAME 64

void set_name(char *dst, const char *src, const char *len_field) {
    char tmp[MAX_NAME];
    int len = atoi(len_field);
    if (len > MAX_NAME)
        return;
    memcpy(tmp, src, len);
    memcpy(dst, tmp, MAX_NAME);
}
