/* Same executable, same writes, different process exit entry points. */
#include <windows.h>
#include <stdlib.h>
#include <string.h>

static void mark(void) {
    FILETIME now;
    DWORD written;
    GetSystemTimePreciseAsFileTime(&now);
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), &now, sizeof now, &written, NULL);
}

static void NTAPI on_event(void *module, DWORD reason, void *reserved) {
    if (reason == DLL_PROCESS_DETACH) mark();
}

__attribute__((section(".CRT$XLB"), used))
PIMAGE_TLS_CALLBACK exit_callback = on_event;

int main(int argc, char **argv) {
    DWORD written;
    if (argc != 2) return 1;
    int native = strcmp(argv[1], "api") == 0;
    if (!native && strcmp(argv[1], "crt")) return 1;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "minimal\n", 8, &written, NULL)
        || written != 8) return 2;
    mark();
    if (native) ExitProcess(42);
    _Exit(42);
}
