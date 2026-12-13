/* A ready/release barrier with no guest, filesystem activity or descendant. */
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    if (puts("ready") == EOF || fflush(stdout) != 0 || getchar() != 'g') return 1;
    if (puts("released") == EOF || fflush(stdout) != 0) return 2;
    _Exit(42);
}
