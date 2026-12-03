#define _POSIX_C_SOURCE 200809L

#include "../../src/platform/slices.h"

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

enum { START = 1, NEXT, REPLY, SET_FS, GET_CONTEXT, ENTER_CONTEXT };
enum { CONTEXT_WORDS = 20, FXSAVE_BYTES = 512, CONTEXT_MAILBOX = 768 };
enum { GUEST = 1, LINUX_EIO = 5, LINUX_EPROTO = 71, LINUX_ETIMEDOUT = 110 };

static struct {
    struct knix_bytes ram;
    int channel;
    int64_t deadline;
    int stop_event;
    bool pages_changed;
    bool snapshot_ready;
    uint64_t context_offset;
} guest;

struct response {
    int64_t status;
    uint64_t frame[7];
};

int32_t knix_native_machine(void) { return 62; }
int32_t knix_native_partition(void) { return 1; }

int64_t knix_partition_monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return -LINUX_EIO;
    return now.tv_sec * INT64_C(1000) + now.tv_nsec / 1000000;
}

static int descriptor(const char *name) {
    const char *value = getenv(name);
    if (!value || !*value) return -1;
    char *end;
    long fd = strtol(value, &end, 10);
    return *end || fd < 0 || fd > 1024 ? -1 : (int)fd;
}

static int exchange(uint64_t operation, const uint64_t *args, size_t count, struct response *response) {
    uint64_t packet[13] = {operation};
    memcpy(packet + 1, args, count * sizeof(uint64_t));
    if (knix_partition_monotonic_ms() >= guest.deadline) return -LINUX_ETIMEDOUT;
    for (size_t sent = 0; sent < sizeof(packet);) {
        const ssize_t written = write(guest.channel, (const uint8_t *)packet + sent, sizeof(packet) - sent);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return -LINUX_EIO;
        sent += (size_t)written;
    }
    for (size_t received = 0; received < sizeof(*response);) {
        const int64_t remaining = guest.deadline - knix_partition_monotonic_ms();
        if (remaining <= 0) return -LINUX_ETIMEDOUT;
        struct pollfd channel = {.fd = guest.channel, .events = POLLIN};
        const int ready = poll(&channel, 1, (int)remaining);
        if (ready < 0 && errno == EINTR) continue;
        if (ready == 0) return -LINUX_ETIMEDOUT;
        if (ready < 0 || !(channel.revents & POLLIN)) return -LINUX_EIO;
        const ssize_t bytes = read(guest.channel, (uint8_t *)response + received, sizeof(*response) - received);
        if (bytes < 0 && errno == EINTR) continue;
        if (bytes <= 0) return -LINUX_EIO;
        received += (size_t)bytes;
    }
    return (int)response->status;
}

void knix_native_stop(int32_t pid) {
    if (pid != GUEST || !guest.ram.data) return;
    munmap(guest.ram.data, (size_t)guest.ram.len);
    memset(&guest, 0, sizeof(guest));
}

int64_t knix_partition_start(struct knix_bytes ram, int64_t ram_size, struct knix_words registers, int64_t deadline) {
    const int backing = descriptor("KNIX_TEST_RAM_FD");
    const int channel = descriptor("KNIX_TEST_CONTROLLER_FD");
    if (backing < 0 || channel < 0 || registers.len != 12 || ram_size < ram.len || guest.ram.data) return -LINUX_EPROTO;
    void *memory = mmap(NULL, (size_t)ram_size, PROT_READ | PROT_WRITE, MAP_SHARED, backing, (off_t)registers.data[0]);
    if (memory == MAP_FAILED) return -LINUX_EIO;
    memcpy(memory, ram.data, (size_t)ram.len);
    guest.ram = (struct knix_bytes){memory, ram_size};
    guest.channel = channel;
    guest.deadline = deadline;
    guest.context_offset = registers.data[11];
    struct response response;
    const int status = exchange(START, registers.data, 12, &response);
    if (status < 0) knix_native_stop(GUEST);
    return status < 0 ? status : GUEST;
}

int32_t knix_native_next(int32_t group, int32_t pid, int64_t deadline, struct knix_words frame,
                         int32_t delivery, int32_t quantum_ms) {
    if (group != GUEST || pid != GUEST || guest.stop_event || frame.len != 7 || delivery || quantum_ms < 0)
        return -LINUX_EPROTO;
    guest.deadline = deadline;
    struct response response;
    const uint64_t quantum = (uint64_t)quantum_ms;
    const int status = exchange(NEXT, &quantum, 1, &response);
    if (status == 1 || status == 3 || status == 5) {
        memcpy(frame.data, response.frame, sizeof(response.frame));
        guest.stop_event = status;
    }
    return status;
}

int32_t knix_native_reply(int32_t pid, int64_t result) {
    if (pid != GUEST || guest.stop_event != 1) return -LINUX_EPROTO;
    struct response response;
    const uint64_t args[] = {(uint64_t)result, guest.pages_changed};
    const int status = exchange(REPLY, args, 2, &response);
    if (status == 0) {
        guest.stop_event = 0;
        guest.pages_changed = false;
    }
    return status;
}

int32_t knix_native_set_fs(int32_t pid, uint64_t address) {
    if (pid != GUEST || guest.stop_event != 1) return -LINUX_EPROTO;
    struct response response;
    return exchange(SET_FS, &address, 1, &response);
}

int64_t knix_partition_memory(int32_t pid, int32_t change_pages) {
    if (pid != GUEST || !guest.stop_event || (change_pages && guest.stop_event != 1)) return -LINUX_EPROTO;
    if (change_pages) guest.pages_changed = true;
    return guest.ram.len;
}

int32_t knix_partition_transfer(int32_t pid, int64_t offset, struct knix_bytes out,
                                struct knix_bytes input, int32_t writing) {
    const struct knix_bytes bytes = writing ? input : out;
    if (pid != GUEST || !guest.stop_event || (writing && guest.stop_event != 1 && !guest.snapshot_ready) ||
        offset < 0 || offset > guest.ram.len ||
        bytes.len < 0 || bytes.len > guest.ram.len - offset) return -LINUX_EPROTO;
    if (bytes.len && writing) memcpy(guest.ram.data + offset, bytes.data, (size_t)bytes.len);
    if (bytes.len && !writing) memcpy(bytes.data, guest.ram.data + offset, (size_t)bytes.len);
    return 0;
}

int32_t knix_partition_get_context(int32_t pid, struct knix_words regs, struct knix_bytes float_state) {
    if (pid != GUEST || !guest.stop_event || regs.len != CONTEXT_WORDS || float_state.len != FXSAVE_BYTES)
        return -LINUX_EPROTO;
    struct response response;
    const uint64_t unused = 0;
    const int status = exchange(GET_CONTEXT, &unused, 0, &response);
    if (status < 0) return status;
    if (guest.stop_event == 3 || guest.stop_event == 5) guest.snapshot_ready = true;
    memcpy(regs.data, guest.ram.data + guest.context_offset + CONTEXT_MAILBOX, CONTEXT_WORDS * sizeof(uint64_t));
    memcpy(float_state.data, guest.ram.data + guest.context_offset, FXSAVE_BYTES);
    return 0;
}

int32_t knix_partition_enter_context(int32_t pid, struct knix_words regs, struct knix_bytes float_state) {
    if (pid != GUEST || (guest.stop_event != 1 && !guest.snapshot_ready) || regs.len != CONTEXT_WORDS ||
        float_state.len != FXSAVE_BYTES) return -LINUX_EPROTO;
    const uint64_t frame[] = {regs.data[16], 0x23, regs.data[17], regs.data[15], 0x1b};
    memcpy(guest.ram.data + guest.context_offset, float_state.data, FXSAVE_BYTES);
    memcpy(guest.ram.data + guest.context_offset + FXSAVE_BYTES, frame, sizeof(frame));
    memcpy(guest.ram.data + guest.context_offset + CONTEXT_MAILBOX, regs.data, CONTEXT_WORDS * sizeof(uint64_t));
    struct response response;
    const uint64_t unused = 0;
    const int status = exchange(ENTER_CONTEXT, &unused, 0, &response);
    if (status == 0) {
        guest.stop_event = 0;
        guest.snapshot_ready = false;
        guest.pages_changed = false;
    }
    return status;
}

int64_t knix_native_stream(int32_t fd, struct knix_bytes data, int64_t deadline) {
    if (knix_partition_monotonic_ms() >= deadline) return -LINUX_ETIMEDOUT;
    const ssize_t count = write(fd, data.data, (size_t)data.len);
    return count < 0 ? -LINUX_EIO : count;
}
