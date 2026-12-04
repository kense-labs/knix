let OPEN_SESSION: u32 = 0;
let INVOKE: u32 = 1;
let CLOSE_SESSION: u32 = 2;
let META_VALUE_INPUT: u64 = 0x101;
let VALUE_OUTPUT: u64 = 2;
let MEMORY_INPUT: u64 = 9;
let MEMORY_OUTPUT: u64 = 10;
let BAD_FORMAT: u32 = 0xffff0005;
let BAD_PARAMETERS: u32 = 0xffff0006;
let NOT_SUPPORTED: u32 = 0xffff000a;
let CANCELLED: u32 = 0xffff0002;
let TARGET_DEAD: u32 = 0xffff3024;

struct Values {
    a: u64 = 0,
    b: u64 = 0,
    c: u64 = 0,
    d: u64 = 0,
}

struct Parameter {
    attributes: u64 = 0,
    value: u64[3] = [0; 3],
}

struct Request {
    command: u32 = 0,
    function: u32 = 0,
    session: u32 = 0,
    cancel_id: u32 = 0,
    reserved: u32 = 0,
    status: u32 = 0,
    origin: u32 = 0,
    count: u32 = 0,
    parameters: Parameter[4] = [Parameter {}; 4],
}

struct Image {
    address: u64 = 0,
    length: u64 = 0,
}

struct Resources {
    image: u32 = 0,
    input_type: u64 = 0,
    output_type: u64 = 0,
    received: u64 = 0,
    capacity: u64 = 0,
    written: u64 = 0,
    expected: u32 = 0,
}

extern fn call_monitor(function: u64, a: u64, b: u64, result: Values&);
extern fn knix_probe_image(index: u32, image: Image&);
extern fn knix_probe_store_request(address: u64, request: const Request&, bytes: u64);
extern fn knix_probe_load_request(request: Request&, address: u64, bytes: u64);
extern fn knix_probe_copy(destination: u64, source: u64, bytes: u64);
extern fn knix_probe_fill(address: u64, value: u8, bytes: u64);
extern fn knix_probe_byte(address: u64) -> u8;
extern fn knix_probe_ticks() -> u64;
extern fn knix_probe_frequency() -> u64;

fn smc(function: u64, a: u64 = 0, b: u64 = 0) -> Values {
    var result = Values {};
    call_monitor(function, a, b, result);
    return result;
}

fn image(index: u32) -> Image {
    var result = Image {};
    knix_probe_image(index, result);
    return result;
}

fn invoke(shared: u64, request: Request&) -> u32 {
    knix_probe_store_request(shared, request, 160);
    let response = smc(0x32000004, shared >> 32, shared & 0xffffffff);
    knix_probe_load_request(request, shared, 160);
    return if response.a == 0 { request.status } else { response.a as! u32 };
}

fn open_session(shared: u64, uuid: const u64[2]&) -> u32 {
    var request = Request { command: OPEN_SESSION, count: 2 };
    request.parameters[0] = Parameter { META_VALUE_INPUT, [uuid[0], uuid[1], 0] };
    request.parameters[1].attributes = META_VALUE_INPUT;
    return if invoke(shared, request) == 0 { request.session } else { 0 };
}

fn close_session(shared: u64, session: u32) -> u32 {
    var request = Request { command: CLOSE_SESSION, session: session };
    return invoke(shared, request);
}

fn admit(shared: u64, request: Request&, session: u32, function: u32, attributes: u64, input: u64, length: u64) -> u32 {
    request = Request { command: INVOKE, function: function, session: session, count: 2 };
    request.parameters[0] = Parameter { attributes, [input, length, 0] };
    request.parameters[1].attributes = VALUE_OUTPUT;
    return invoke(shared, request);
}

fn launch(shared: u64, request: Request&, session: u32, fixture: u32, kind: u64) -> u32 {
    request = Request { command: INVOKE, function: fixture, session: session, count: 1 };
    request.parameters[0].attributes = kind;
    return invoke(shared, request);
}

fn in_deadline_window(elapsed: u64) -> bool {
    let frequency = knix_probe_frequency();
    return frequency != 0 && elapsed >= frequency / 25 && elapsed <= 2 * frequency;
}

fn verify_supplied(shared: u64, session: u32, input: u64, capacity: u64) -> i32 {
    let command: u32 = 0x100;
    let too_large: u64 = 65537;
    let success = image(1);
    let looping = image(2);
    if capacity < too_large || success.length < 64 || looping.length < 64 ||
       success.length >= too_large || looping.length >= too_large { return 24; }
    var request = Request {};
    knix_probe_copy(input, success.address, success.length);
    if admit(shared, request, session, command, VALUE_OUTPUT, input, success.length) != BAD_PARAMETERS { return 32; }
    if admit(shared, request, session, command, MEMORY_INPUT, input, 0) != BAD_PARAMETERS { return 25; }
    if admit(shared, request, session, command, MEMORY_INPUT, input, too_large) != BAD_PARAMETERS { return 26; }
    if admit(shared, request, session, command, MEMORY_INPUT, input, 4) != BAD_FORMAT { return 27; }
    if admit(shared, request, session, command, MEMORY_INPUT, input, 64) != BAD_FORMAT { return 34; }
    knix_probe_fill(input + 18, 62, 1);
    if admit(shared, request, session, command, MEMORY_INPUT, input, success.length) != BAD_FORMAT { return 28; }
    knix_probe_fill(input + 18, knix_probe_byte(success.address + 18), 1);
    if admit(shared, request, session, command, MEMORY_INPUT, input, success.length) != 0 ||
       request.parameters[1].value[0] != 42 { return 29; }
    knix_probe_fill(input + success.length, 0, too_large - 1 - success.length);
    if admit(shared, request, session, command, MEMORY_INPUT, input, too_large - 1) != 0 ||
       request.parameters[1].value[0] != 42 { return 33; }
    knix_probe_copy(input, looping.address, looping.length);
    let before = knix_probe_ticks();
    if admit(shared, request, session, command, MEMORY_INPUT, input, looping.length) != CANCELLED ||
       !in_deadline_window(knix_probe_ticks() - before) { return 30; }
    knix_probe_copy(input, success.address, success.length);
    if admit(shared, request, session, command, MEMORY_INPUT, input, success.length) != 0 ||
       request.parameters[1].value[0] != 42 { return 31; }
    return 0;
}

fn with_resources(shared: u64, request: Request&, session: u32, memory: const Parameter[3]&) -> u32 {
    request = Request { command: INVOKE, function: 0x101, session: session, count: 4 };
    for i in memory.len { request.parameters[i] = memory[i]; }
    request.parameters[3].attributes = VALUE_OUTPUT;
    return invoke(shared, request);
}

fn outputs_match(output: u64, written: u64, contents: const u8[:]) -> bool {
    for i in 8 {
        let expected: u8 = if (i as u64) < written { contents[i] } else { 0xa5 };
        if knix_probe_byte(output + (i as u64)) != expected { return false; }
    }
    return true;
}

fn verify_resources(shared: u64, session: u32, bytes: u64, capacity: u64) -> i32 {
    let image_bytes: u64 = 65536;
    let io_bytes: u64 = 16384;
    let contents = "abcdef";
    let tests = [Resources { 3, MEMORY_INPUT, MEMORY_OUTPUT, 6, 4, 4, 0 }, Resources { 4, 0, 0, 0, 0, 0, 0 },
                 Resources { 5, MEMORY_INPUT, MEMORY_OUTPUT, 0, 0, 0, 0 },
                 Resources { 6, MEMORY_INPUT, MEMORY_OUTPUT, 6, 4, 0, CANCELLED },
                 Resources { 7, MEMORY_INPUT, MEMORY_OUTPUT, 6, 4, 0, TARGET_DEAD },
                 Resources { 3, MEMORY_INPUT, MEMORY_OUTPUT, 6, 4, 4, 0 }];
    if capacity < image_bytes + 2 * io_bytes + 9 { return 34; }
    let input = bytes + image_bytes;
    let output = input + io_bytes + 8;
    for i in contents.len { knix_probe_fill(input + (i as u64), contents[i], 1); }
    var request = Request {};
    for i in tests.len {
        let fixture = image(tests[i].image);
        let test = tests[i];
        if fixture.length < 64 || fixture.length > image_bytes { return 35; }
        knix_probe_copy(bytes, fixture.address, fixture.length);
        knix_probe_fill(output, 0xa5, 8);
        let memory = [Parameter { MEMORY_INPUT, [bytes, fixture.length, 0] },
                      Parameter { test.input_type, [input, test.received, 0] },
                      Parameter { test.output_type, [output, test.capacity, 0] }];
        if with_resources(shared, request, session, memory) != test.expected ||
           (test.expected == 0 && request.parameters[3].value[0] != 42) ||
           (test.output_type != 0 && request.parameters[2].value[1] != test.written) { return 36 + (i as i32); }
        if !outputs_match(output, test.written, contents) { return 42 + (i as i32); }
    }

    let size = image(3).length;
    var invalid = [Parameter { MEMORY_INPUT, [bytes, size, 0] }, Parameter { VALUE_OUTPUT, [0; 3] },
                   Parameter { MEMORY_OUTPUT, [output, 4, 0] }];
    knix_probe_fill(output, 0xa5, 8);
    if with_resources(shared, request, session, invalid) != BAD_PARAMETERS || request.parameters[2].value[1] != 4 { return 48; }
    invalid[1] = Parameter { MEMORY_INPUT, [input, io_bytes + 1, 0] };
    invalid[0].value[1] = image_bytes;
    for _ in 4 {
        if with_resources(shared, request, session, invalid) != BAD_PARAMETERS ||
           request.parameters[2].value[1] != 0 { return 49; }
    }
    invalid[0].value[1] = size;
    invalid[1].value[1] = 6;
    invalid[2].value[1] = io_bytes + 1;
    if with_resources(shared, request, session, invalid) != BAD_PARAMETERS || request.parameters[2].value[1] != 0 { return 50; }
    if !outputs_match(output, 0, contents) { return 54; }
    invalid[2].value[1] = 4;
    if with_resources(shared, request, session, invalid) != 0 || request.parameters[2].value[1] != 4 ||
       request.parameters[3].value[0] != 42 { return 55; }
    return if outputs_match(output, 4, contents) { 0 } else { 56 };
}

fn verify_execution(shared: u64, input: u64, capacity: u64) -> i32 {
    let uuid: u64[2] = [0xbe44e7a0a873ad61, 0x655229c23eab8184];
    let session = open_session(shared, uuid);
    if session == 0 { return 10; }
    var request = Request {};
    if launch(shared, request, session, 7, VALUE_OUTPUT) != NOT_SUPPORTED { return 11; }
    if launch(shared, request, session, 0, 1) != BAD_PARAMETERS { return 12; }
    if launch(shared, request, session, 0, VALUE_OUTPUT) != 0 || request.parameters[0].value[0] != 42 { return 13; }
    for i in 4 {
        let fixture = (i + 1) as u32;
        if launch(shared, request, session, fixture, VALUE_OUTPUT) != TARGET_DEAD { return 13 + (fixture as i32); }
        if launch(shared, request, session, 0, VALUE_OUTPUT) != 0 || request.parameters[0].value[0] != 42 { return 18; }
    }
    for i in 2 {
        let fixture = (i + 5) as u32;
        let before = knix_probe_ticks();
        if launch(shared, request, session, fixture, VALUE_OUTPUT) != CANCELLED ||
           !in_deadline_window(knix_probe_ticks() - before) { return 14 + (fixture as i32); }
    }
    if launch(shared, request, session, 0, VALUE_OUTPUT) != 0 || request.parameters[0].value[0] != 42 { return 21; }
    let supplied = verify_supplied(shared, session, input, capacity);
    if supplied != 0 { return supplied; }
    let resources = verify_resources(shared, session, input, capacity);
    if resources != 0 { return resources; }
    return if close_session(shared, session) == 0 { 0 } else { 22 };
}

export fn verify_admission(execute: u32) -> i32 {
    let uuid: u64[2] = [0x29418ff4b1557cec, 0xbcf38849952702b1];
    let maximum: u64 = 1024 * 1024;
    let fixture = image(0);
    let memory = smc(0xb2000007);
    let shared = memory.b;
    let input = shared + 4096;
    if fixture.length < 64 || fixture.length > maximum || memory.a != 0 || shared == 0 || (shared % 4096) != 0 ||
       memory.c < 4096 || memory.c - 4096 <= maximum { return 1; }
    knix_probe_copy(input, fixture.address, fixture.length);
    let session = open_session(shared, uuid);
    if session == 0 { return 2; }
    var request = Request {};
    if admit(shared, request, session, 0, MEMORY_INPUT, input, 4) != BAD_FORMAT { return 3; }
    knix_probe_fill(input + 18, 62, 1);
    if admit(shared, request, session, 0, MEMORY_INPUT, input, fixture.length) != BAD_FORMAT { return 4; }
    knix_probe_fill(input + 18, knix_probe_byte(fixture.address + 18), 1);
    if admit(shared, request, session, 0, VALUE_OUTPUT, input, fixture.length) != BAD_PARAMETERS { return 5; }
    if admit(shared, request, session, 1, MEMORY_INPUT, input, fixture.length) != NOT_SUPPORTED { return 6; }
    if admit(shared, request, session, 0, MEMORY_INPUT, input, fixture.length) != 0 { return 7; }
    let entry = (request.parameters[1].value[0] << 32) | request.parameters[1].value[1];
    var expected: u64 = 0;
    for i in 8 { expected |= (knix_probe_byte(fixture.address + 24 + (i as u64)) as u64) << (8 * i); }
    if entry != expected { return 8; }
    if admit(shared, request, session, 0, MEMORY_INPUT, input, 0) != BAD_PARAMETERS { return 51; }
    if admit(shared, request, session, 0, MEMORY_INPUT, input, maximum + 1) != BAD_PARAMETERS { return 52; }
    knix_probe_fill(input + fixture.length, 0, maximum - fixture.length);
    for _ in 2 {
        if admit(shared, request, session, 0, MEMORY_INPUT, input, maximum) != 0 ||
           ((request.parameters[1].value[0] << 32) | request.parameters[1].value[1]) != entry { return 53; }
    }
    if execute != 0 {
        let result = verify_execution(shared, input, memory.c - 4096);
        if result != 0 { return result; }
        knix_probe_copy(input, fixture.address, fixture.length);
        if admit(shared, request, session, 0, MEMORY_INPUT, input, fixture.length) != 0 { return 23; }
    }
    return if close_session(shared, session) == 0 { 0 } else { 9 };
}
