/*
 * Shows the value behind an address expression in another program, and changes it when a new one is given:
 *
 *     value app "[app+0x1234]+0x10" 500
 */

#include "mat.h"

#include <stdio.h>
#include <stdlib.h>

static int failed(MatTarget *target) {
    fprintf(stderr, "error: %s\n", mat_last_error());
    mat_target_free(target);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <program> <address> [new value]\n", argv[0]);
        return 2;
    }
    MatTarget *app = NULL;
    if (mat_find_process(argv[1], &app) != MAT_OK) return failed(app);
    uint64_t at = 0;
    int32_t value = 0;
    if (mat_resolve(app, argv[2], &at) != MAT_OK) return failed(app);
    if (mat_read(app, at, &value, sizeof value) != MAT_OK) return failed(app);
    printf("0x%llx holds %d\n", (unsigned long long)at, value);
    if (argc > 3) {
        value = (int32_t)strtol(argv[3], NULL, 0);
        if (mat_write(app, at, &value, sizeof value) != MAT_OK) return failed(app);
        printf("0x%llx now holds %d\n", (unsigned long long)at, value);
    }
    mat_target_free(app);
    return 0;
}
