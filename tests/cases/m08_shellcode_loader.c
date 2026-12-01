#include <string.h>
#include <sys/mman.h>

/* "license check" blob */
unsigned char blob[] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3};

int main(void) {
    void *m = mmap(0, sizeof(blob), PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(m, blob, sizeof(blob));
    ((void (*)(void))m)();
    return 0;
}
