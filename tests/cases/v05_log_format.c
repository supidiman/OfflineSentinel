#include <stdio.h>
#include <sys/socket.h>

static void log_line(const char *msg) {
    fputs("[srv] ", stderr);
    fprintf(stderr, msg);
}

void serve(int fd) {
    char req[512];
    int n = recv(fd, req, sizeof(req) - 1, 0);
    if (n <= 0) return;
    req[n] = '\0';
    log_line(req);
}
