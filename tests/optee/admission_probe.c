#include <stddef.h>
#include <stdint.h>

enum {
    OPEN_SESSION = 0, INVOKE = 1, CLOSE_SESSION = 2,
    META_VALUE_INPUT = 0x101, VALUE_OUTPUT = 2, TMEM_INPUT = 9, TMEM_OUTPUT = 10,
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
    struct parameter params[4];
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

static uint32_t open_session(volatile struct request *request, const uint8_t id[16]) {
    clear_request(request);
    request->command = OPEN_SESSION;
    request->count = 2;
    request->params[0].attributes = META_VALUE_INPUT;
    request->params[1].attributes = META_VALUE_INPUT;
    volatile uint8_t *uuid = (volatile uint8_t *)request->params[0].value;
    for (size_t i = 0; i < 16; ++i) uuid[i] = id[i];
    if (invoke(request) != 0) return 0;
    return request->session;
}

static uint32_t close_session(volatile struct request *request, uint32_t session) {
    clear_request(request);
    request->command = CLOSE_SESSION;
    request->session = session;
    return invoke(request);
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

#ifdef KNIX_EXECUTION
extern const uint8_t run_image_start[], run_image_end[];
extern const uint8_t loop_image_start[], loop_image_end[];
extern const uint8_t resource_io_start[], resource_io_end[];
extern const uint8_t resource_denied_start[], resource_denied_end[];
extern const uint8_t resource_empty_start[], resource_empty_end[];
extern const uint8_t resource_timeout_start[], resource_timeout_end[];
extern const uint8_t resource_fault_start[], resource_fault_end[];

static uint32_t launch(volatile struct request *request, uint32_t session, uint32_t fixture, uint64_t type) {
    clear_request(request);
    request->command = INVOKE;
    request->function = fixture;
    request->session = session;
    request->count = 1;
    request->params[0].attributes = type;
    return invoke(request);
}

static uint64_t count_ticks(void) {
    uint64_t count;
    asm volatile ("isb; mrs %0, cntpct_el0" : "=r" (count) :: "memory");
    return count;
}

static int within_deadline_window(uint64_t elapsed) {
    uint64_t frequency;
    asm volatile ("mrs %0, cntfrq_el0" : "=r" (frequency));
    return frequency != 0 && elapsed >= frequency / 25 && elapsed <= 2 * frequency;
}

static int verify_supplied_image(volatile struct request *request, uint32_t session,
                                 volatile uint8_t *input, size_t capacity) {
    const uint32_t run_command = 0x100;
    const uint32_t cancelled = 0xffff0002;
    const size_t too_large = 64 * 1024 + 1;
    const size_t run_size = (uintptr_t)run_image_end - (uintptr_t)run_image_start;
    const size_t loop_size = (uintptr_t)loop_image_end - (uintptr_t)loop_image_start;
    const uintptr_t address = (uintptr_t)input;
    uint64_t before;

    if (capacity < too_large || run_size < 64 || loop_size < 64 ||
        run_size >= too_large || loop_size >= too_large) return 24;
    for (size_t i = 0; i < run_size; ++i) input[i] = run_image_start[i];
    if (admit(request, session, run_command, VALUE_OUTPUT, address, run_size) != error_bad_parameters) return 32;
    if (admit(request, session, run_command, TMEM_INPUT, address, 0) != error_bad_parameters) return 25;
    if (admit(request, session, run_command, TMEM_INPUT, address, too_large) != error_bad_parameters) return 26;
    if (admit(request, session, run_command, TMEM_INPUT, address, 4) != error_bad_format) return 27;
    if (admit(request, session, run_command, TMEM_INPUT, address, 64) != error_bad_format) return 34;
    input[18] = 62;
    if (admit(request, session, run_command, TMEM_INPUT, address, run_size) != error_bad_format) return 28;
    input[18] = run_image_start[18];
    if (admit(request, session, run_command, TMEM_INPUT, address, run_size) != 0 ||
        request->params[1].value[0] != 42) return 29;
    for (size_t i = run_size; i < too_large - 1; ++i) input[i] = 0;
    if (admit(request, session, run_command, TMEM_INPUT, address, too_large - 1) != 0 ||
        request->params[1].value[0] != 42) return 33;
    for (size_t i = 0; i < loop_size; ++i) input[i] = loop_image_start[i];
    before = count_ticks();
    if (admit(request, session, run_command, TMEM_INPUT, address, loop_size) != cancelled ||
        !within_deadline_window(count_ticks() - before)) return 30;
    for (size_t i = 0; i < run_size; ++i) input[i] = run_image_start[i];
    if (admit(request, session, run_command, TMEM_INPUT, address, run_size) != 0 ||
        request->params[1].value[0] != 42) return 31;
    return 0;
}

static uint32_t run_with_resources(volatile struct request *request, uint32_t session,
                                   const struct parameter memory[3]) {
    clear_request(request);
    request->command = INVOKE;
    request->function = 0x101;
    request->session = session;
    request->count = 4;
    for (unsigned int i = 0; i < 3; ++i) request->params[i] = memory[i];
    request->params[3].attributes = VALUE_OUTPUT;
    return invoke(request);
}

static int verify_resources(volatile struct request *request, uint32_t session,
                            volatile uint8_t *shared, size_t capacity) {
    enum { IMAGE_BYTES = 65536, IO_BYTES = 16384, OBSERVED_BYTES = 8 };
    static const uint8_t contents[] = "abcdef";
    static const struct resource_case {
        const uint8_t *start, *end;
        uint64_t input_type, output_type;
        size_t input_size, output_size, written;
        uint32_t expected;
    } cases[] = {
        { resource_io_start, resource_io_end, TMEM_INPUT, TMEM_OUTPUT, 6, 4, 4, 0 },
        { resource_denied_start, resource_denied_end, 0, 0, 0, 0, 0, 0 },
        { resource_empty_start, resource_empty_end, TMEM_INPUT, TMEM_OUTPUT, 0, 0, 0, 0 },
        { resource_timeout_start, resource_timeout_end, TMEM_INPUT, TMEM_OUTPUT, 6, 4, 0, 0xffff0002 },
        { resource_fault_start, resource_fault_end, TMEM_INPUT, TMEM_OUTPUT, 6, 4, 0, 0xffff3024 },
        { resource_io_start, resource_io_end, TMEM_INPUT, TMEM_OUTPUT, 6, 4, 4, 0 },
    };

    if (capacity < IMAGE_BYTES + 2 * IO_BYTES + OBSERVED_BYTES + 1) return 34;
    volatile uint8_t *input = shared + IMAGE_BYTES;
    volatile uint8_t *output = input + IO_BYTES + OBSERVED_BYTES;
    for (unsigned int i = 0; i < sizeof(contents) - 1; ++i) input[i] = contents[i];

    for (unsigned int c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
        const struct resource_case *test = &cases[c];
        const size_t size = (uintptr_t)test->end - (uintptr_t)test->start;
        if (size < 64 || size > IMAGE_BYTES) return 35;
        for (size_t i = 0; i < size; ++i) shared[i] = test->start[i];
        for (size_t i = 0; i < OBSERVED_BYTES; ++i) output[i] = 0xa5;
        const struct parameter memory[3] = {
            { TMEM_INPUT, { (uintptr_t)shared, size, 0 } },
            { test->input_type, { (uintptr_t)input, test->input_size, 0 } },
            { test->output_type, { (uintptr_t)output, test->output_size, 0 } },
        };
        if (run_with_resources(request, session, memory) != test->expected ||
            (test->expected == 0 && request->params[3].value[0] != 42) ||
            (test->output_type && request->params[2].value[1] != test->written)) return 36 + (int)c;
        for (size_t i = 0; i < OBSERVED_BYTES; ++i) {
            const uint8_t expected = i < test->written ? contents[i] : 0xa5;
            if (output[i] != expected) return 42 + (int)c;
        }
    }

    const size_t size = (uintptr_t)resource_io_end - (uintptr_t)resource_io_start;
    struct parameter invalid[3] = {
        { TMEM_INPUT, { (uintptr_t)shared, size, 0 } },
        { VALUE_OUTPUT, { 0, 0, 0 } },
        { TMEM_OUTPUT, { (uintptr_t)output, 4, 0 } },
    };
    for (size_t i = 0; i < OBSERVED_BYTES; ++i) output[i] = 0xa5;
    if (run_with_resources(request, session, invalid) != error_bad_parameters ||
        request->params[2].value[1] != 4) return 48;
    invalid[1] = (struct parameter){ TMEM_INPUT, { (uintptr_t)input, IO_BYTES + 1, 0 } };
    invalid[0].value[1] = IMAGE_BYTES;
    for (unsigned int attempt = 0; attempt < 4; ++attempt) {
        if (run_with_resources(request, session, invalid) != error_bad_parameters ||
            request->params[2].value[1] != 0) return 49;
    }
    invalid[0].value[1] = size;
    invalid[1].value[1] = 6;
    invalid[2].value[1] = IO_BYTES + 1;
    if (run_with_resources(request, session, invalid) != error_bad_parameters ||
        request->params[2].value[1] != 0) return 50;
    for (size_t i = 0; i < OBSERVED_BYTES; ++i) {
        if (output[i] != 0xa5) return 54;
    }
    invalid[2].value[1] = 4;
    if (run_with_resources(request, session, invalid) != 0 || request->params[2].value[1] != 4 ||
        request->params[3].value[0] != 42) return 55;
    for (size_t i = 0; i < OBSERVED_BYTES; ++i) {
        if (output[i] != (i < 4 ? contents[i] : 0xa5)) return 56;
    }
    return 0;
}

static int verify_execution(volatile struct request *request, volatile uint8_t *input, size_t capacity) {
    static const uint8_t execution_uuid[16] = {
        0x61, 0xad, 0x73, 0xa8, 0xa0, 0xe7, 0x44, 0xbe,
        0x84, 0x81, 0xab, 0x3e, 0xc2, 0x29, 0x52, 0x65,
    };
    const uint32_t target_dead = 0xffff3024;
    const uint32_t cancelled = 0xffff0002;
    const uint32_t session = open_session(request, execution_uuid);
    if (session == 0) return 10;
    if (launch(request, session, 7, VALUE_OUTPUT) != error_not_supported) return 11;
    if (launch(request, session, 0, 1) != error_bad_parameters) return 12;
    if (launch(request, session, 0, VALUE_OUTPUT) != 0 || request->params[0].value[0] != 42) return 13;
    for (uint32_t fixture = 1; fixture <= 4; ++fixture) {
        if (launch(request, session, fixture, VALUE_OUTPUT) != target_dead) return 13 + (int)fixture;
        if (launch(request, session, 0, VALUE_OUTPUT) != 0 || request->params[0].value[0] != 42) return 18;
    }
    for (uint32_t fixture = 5; fixture <= 6; ++fixture) {
        const uint64_t before = count_ticks();
        if (launch(request, session, fixture, VALUE_OUTPUT) != cancelled ||
            !within_deadline_window(count_ticks() - before)) return 14 + (int)fixture;
    }
    if (launch(request, session, 0, VALUE_OUTPUT) != 0 || request->params[0].value[0] != 42) return 21;
    const int supplied = verify_supplied_image(request, session, input, capacity);
    if (supplied) return supplied;
    const int resources = verify_resources(request, session, input, capacity);
    if (resources) return resources;
    return close_session(request, session) != 0 ? 22 : 0;
}
#endif

int verify_admission(void) {
    const size_t maximum = 1024 * 1024;
    const size_t length = (uintptr_t)fixture_end - (uintptr_t)fixture_start;
    const struct values memory = smc(get_shared_memory, 0, 0);
    if (length < 64 || memory.a != 0 || !memory.b || memory.b % 4096 ||
        memory.c < 4096 || memory.c - 4096 <= maximum || length > maximum) return 1;

    volatile struct request *request = (volatile struct request *)(uintptr_t)memory.b;
    volatile uint8_t *input = (volatile uint8_t *)(uintptr_t)(memory.b + 4096);
    for (size_t i = 0; i < length; ++i) input[i] = fixture_start[i];
    const uint32_t session = open_session(request, knix_uuid);
    if (session == 0) return 2;
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, 4) != error_bad_format) return 3;
    input[18] = 62; // x86-64 instead of the AArch64 fixture.
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, length) != error_bad_format) return 4;
    input[18] = fixture_start[18];
    if (admit(request, session, 0, VALUE_OUTPUT, (uintptr_t)input, length) != error_bad_parameters) return 5;
    if (admit(request, session, 1, TMEM_INPUT, (uintptr_t)input, length) != error_not_supported) return 6;
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, length) != 0) return 7;
    const uint64_t entry = (request->params[1].value[0] << 32) | request->params[1].value[1];
    if (entry != read_entry(fixture_start)) return 8;
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, 0) != error_bad_parameters) return 51;
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, maximum + 1) != error_bad_parameters) return 52;
    for (size_t i = length; i < maximum; ++i) input[i] = 0;
    for (unsigned int run = 0; run < 2; ++run) {
        if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, maximum) != 0 ||
            ((request->params[1].value[0] << 32) | request->params[1].value[1]) != entry) return 53;
    }

#ifdef KNIX_EXECUTION
    const int execution = verify_execution(request, input, memory.c - 4096);
    if (execution) return execution;
    for (size_t i = 0; i < length; ++i) input[i] = fixture_start[i];
    if (admit(request, session, 0, TMEM_INPUT, (uintptr_t)input, length) != 0) return 23;
#endif
    return close_session(request, session) != 0 ? 9 : 0;
}
