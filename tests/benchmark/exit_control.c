#include <stdio.h>
#include <stdlib.h>
int main(void) { fputs("minimal\n", stdout); fflush(NULL); _Exit(42); }
