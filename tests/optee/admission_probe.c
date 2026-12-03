#include <stddef.h>
#include <stdint.h>

enum {
    OPEN_SESSION = 0, INVOKE = 1, CLOSE_SESSION = 2,
    META_VALUE_INPUT = 0x101, VALUE_OUTPUT = 2, TMEM_INPUT = 9,
};
static const uint32_t get_shared_memory = 0xb2000007;
static const uint32_t call_with_arg = 0x32000004;
static const uint32_t error_bad_format = 0xffff0005;
static const uint32_t error_bad_parameters = 0xffff0006;
static const uint32_t error_not_supported = 0xffff000a;
static const uint8_t knix_uuid[16] = {
    0xec, 0x7c, 0x55, 0xb1, 0xf4, 0x8f, 0x41, 0x29,
    0xb1, 0x02, 0x27, 0x95, 0x49, 0x88, 0xf3, 0xbc,
};

extern const uint8_t fixture_start[], fixture_end[];

struct values {
    uint64_t a, b, c, d;
};

struct parameter {
    uint64_t attributes;
    uint64_t value[3];
};

struct request {
    uint32_t command, function, session, cancel_id, padding, status, origin, count;
    struct parameter params[2];
};

extern void call_monitor(uint64_t function, uint64_t a, uint64_t b, struct values *result);

static struct values smc(uint32_t function, uint64_t a, uint64_t b) {
    struct values values;
    call_monitor(function, a, b, &values);
    return values;
}

static void clear_request(volatile struct request *request) {
    volatile uint8_t *bytes = (volatile uint8_t *)request;
    for (size_t i = 0; i < sizeof(*request); ++i) bytes[i] = 0;
}

static uint32_t invoke(volatile struct request *request) {
    const uintptr_t address = (uintptr_t)request;
    const struct values outcome = smc(call_with_arg, address >> 32, (uint32_t)address);
    return outcome.a == 0 ? request->status : (uint32_t)outcome.a;
}

static uint32_t admit(volatile struct request *request, uint32_t session, uint32_t function,
                      uint64_t attributes, uintptr_t input, size_t length) {
    clear_request(request);
    request->command = INVOKE;
    request->function = function;
    request->session = session;
    request->count = 2;
    request->params[0].attributes = attributes;
    request->params[0].value[0] = input;
    request->params[0].value[1] = length;
    request->params[1].attributes = VALUE_OUTPUT;
    return invoke(request);
}

static uint64_t read_entry(const uint8_t *elf) {
    uint64_t entry = 0;
    for (unsigned i = 0; i < 8; ++i) entry |= (uint64_t)elf[24 + i] << (8 * i);
    return entry;
}

int verify_admission(void) {
    const size_t length = (uintptr_t)fixture_end - (uintptr_t)fixture_start;
    const struct values memory = smc(get_shared_memory, 0, 0);
    if (length < 64 || memory.a != 0 || !memory.b || memory.b % 4096 ||
        memory.c < 4096 || length > memory.c - 4096) return 1;

    volatile struct request *request = (volatile struct request *)(uintptr_t)memory.b;
    volatile uint8_t *input = (volatile uint8_t *)(uintptr_t)(memory.b + 4096);
    for (size_t i = 0; i < length; ++i) input[i] = fixture_start[i];
    clear_request(request);
    request->command = OPEN_SESSION;
    request->count = 2;
    request->params[0].attributes = META_VALUE_INPUT;
    request->params[1].attributes = META_VALUE_INPUT;
    volatile uint8_t *uuid = (volatile uint8_t *)request->params[0].value;
    for (size_t i = 0; i < sizeof(knix_uuid); ++i) uuid[i] = knix_uuid[i];
    if (invoke(request) != 0 || request->session == 0) return 2;

    const uint32_t session = request->session;
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, 4) != error_bad_format) return 3;
    input[18] = 62; // x86-64 instead of the AArch64 fixture.
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, length) != error_bad_format) return 4;
    input[18] = fixture_start[18];
    if (admit(request, session, 0, VALUE_OUTPUT, (uintptr_t)input, length) != error_bad_parameters) return 5;
    if (admit(request, session, 1, TMEM_INPUT, (uintptr_t)input, length) != error_not_supported) return 6;
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, length) != 0) return 7;
    const uint64_t entry = (request->params[1].value[0] << 32) | request->params[1].value[1];
    if (entry != read_entry(fixture_start)) return 8;

    clear_request(request);
    request->command = CLOSE_SESSION;
    request->session = session;
    return invoke(request) != 0 ? 9 : 0;
}
