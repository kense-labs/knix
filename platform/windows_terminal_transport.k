import std;
import platform.windows_api;

namespace knix_terminal_transport;

let CAPACITY: i64 = 65536;
let CHUNK: i64 = 4096;
let SERIALIZED_BYTES: u64 = 64;
let MAPPING_BYTES: u64 = SERIALIZED_BYTES + (2 * CAPACITY) as u64;

let IN_READ: i64 = 0;
let IN_WRITE: i64 = 1;
let OUT_READ: i64 = 2;
let OUT_WRITE: i64 = 3;
let WINDOW: i64 = 4;
let INPUT_EOF: i64 = 5;
let DISCONNECTED: i64 = 6;

struct Handles {
    mutex: u64 = 0,
    wake: u64 = 0,
}

struct Link {
    base: u64 = 0,
    handles: Handles = Handles {},
}

struct State {
    words: u64[8] = [0; 8],
}

fn enabled(link: Link) -> bool { return link.base != 0; }

// The mutex protects the mapped cursors and bytes. Host I/O runs after releasing it.
fn lock(link: Link, state: State&) -> bool {
    let waited = knix_win::wait(link.handles.mutex, 1000);
    if waited == 128 { knix_win::release_mutex(link.handles.mutex); }
    if waited != 0 { return false; }
    knix_win::read_native_word_slice(state.words[..], link.base, SERIALIZED_BYTES);
    for read_index in [IN_READ, OUT_READ] {
        let read = state.words[read_index];
        let write = state.words[read_index + 1];
        if write < read || write - read > (CAPACITY as u64) {
            knix_win::release_mutex(link.handles.mutex);
            return false;
        }
    }
    return true;
}

fn save(link: Link, state: const State&) {
    knix_win::copy_native_word_slice(link.base, state.words[..], SERIALIZED_BYTES);
}

fn count(state: const State&, input: bool) -> i64 {
    let index = if input { IN_READ } else { OUT_READ };
    return (state.words[index + 1] - state.words[index]) as i64;
}

fn room(state: const State&, input: bool) -> i64 { return CAPACITY - count(state, input); }

fn peek(link: Link, state: const State&, input: bool, bytes: u8[:]) -> i64 {
    let length = min(bytes.len, count(state, input));
    if length == 0 { return 0; }
    let index = if input { IN_READ } else { OUT_READ };
    let offset = (state.words[index] % (CAPACITY as u64)) as i64;
    let data = link.base + SERIALIZED_BYTES + (if input { 0 } else { CAPACITY as u64 });
    let head = min(length, CAPACITY - offset);
    knix_win::read_native_bytes(bytes[0], data + (offset as u64), head as u64);
    if head != length { knix_win::read_native_bytes(bytes[head], data, (length - head) as u64); }
    return length;
}

fn consume(state: State&, input: bool, length: i64) {
    let index = if input { IN_READ } else { OUT_READ };
    state.words[index] += length as u64;
}

fn append(link: Link, state: State&, input: bool, bytes: const u8[:]) {
    if bytes.len == 0 { return; }
    let index = if input { IN_WRITE } else { OUT_WRITE };
    let offset = (state.words[index] % (CAPACITY as u64)) as i64;
    let data = link.base + SERIALIZED_BYTES + (if input { 0 } else { CAPACITY as u64 });
    let head = min(bytes.len, CAPACITY - offset);
    knix_win::copy_native_bytes(data + (offset as u64), bytes[0], head as u64);
    if head != bytes.len { knix_win::copy_native_bytes(data, bytes[head], (bytes.len - head) as u64); }
    state.words[index] += bytes.len as u64;
}
