#include <stdlib.h>
#include <string.h>
#include <stdio.h>

struct session { char *user; int audit; };

int handle(struct session *s, const char *input) {
    s->user = strdup(input);
    if (strlen(input) > 32) {
        free(s->user);
        s->audit = 1;
    }
    if (s->audit) {
        /* write audit log entry */
        printf("audit: %s\n", s->user);
    }
    return 0;
}
