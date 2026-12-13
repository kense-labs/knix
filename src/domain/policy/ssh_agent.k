namespace knix_ssh_agent;

// RFC draft-miller-ssh-agent constants & fail-closed security bounds.
let SSH_AGENT_FAILURE: u8 = 5;
let SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
let SSH_AGENTC_SIGN_REQUEST: u8 = 13;

let MAX_MSG_BYTES: u32 = 262144;    // 256 KiB (matches OpenSSH MAX_AGENT_MSG_LEN)
let MAX_CONNS: i64 = 16;
let MAX_ENDPOINT_BYTES: i64 = 256;

enum Decision { Allow, RejectFailure, ProtocolError }

// Parse 4-byte big-endian SSH Agent length header (`1..=262144`).
fn parse_frame_header(b0: u8, b1: u8, b2: u8, b3: u8) -> u32, bool {
    let len: u32 = ((b0 as u32) << 24) | ((b1 as u32) << 16) | ((b2 as u32) << 8) | b3;
    if len == 0 || len > MAX_MSG_BYTES { return 0, false; }
    return len, true;
}

// Fail-closed opcode classifier: permits ONLY LIST (11) and SIGN (13) with valid length.
// All mutating, extension, legacy v1, or unknown opcodes receive RejectFailure (reply 5
// directly without contacting host SSH agent). Zero/oversize frames receive ProtocolError.
fn classify_client_message(msg_len: u32, opcode: u8) -> Decision {
    if msg_len == 0 || msg_len > MAX_MSG_BYTES { return .ProtocolError; }
    if opcode == SSH_AGENTC_REQUEST_IDENTITIES || opcode == SSH_AGENTC_SIGN_REQUEST {
        return .Allow;
    }
    return .RejectFailure;
}

fn is_ascii_space(b: u8) -> bool {
    return b == 32 || b == 9 || b == 10 || b == 13 || b == 11 || b == 12;
}

// Validate a configured host SSH Agent endpoint (`auto`, Unix absolute socket path, or
// Windows `\\.\pipe\<name>`). Rejects traversal (`..`), control/NUL bytes, trailing `/`.
fn validate_endpoint(raw: const u8[:], is_windows: bool) -> bool {
    if raw.len == 0 || raw.len > MAX_ENDPOINT_BYTES { return false; }
    if is_ascii_space(raw[0]) || is_ascii_space(raw[raw.len - 1]) { return false; }
    for i in raw.len {
        let b = raw[i];
        if b < 0x20 || b == 0x7f { return false; }
    }
    // Literal "auto"
    if raw.len == 4 && raw[0] == 97 && raw[1] == 117 && raw[2] == 116 && raw[3] == 111 {
        return true;
    }
    if is_windows {
        // Must start with "\\.\pipe\" (9 bytes: 92, 92, 46, 92, 112, 105, 112, 101, 92)
        if raw.len <= 9 { return false; }
        if raw[0] != 92 || raw[1] != 92 || raw[2] != 46 || raw[3] != 92 ||
           raw[4] != 112 || raw[5] != 105 || raw[6] != 112 || raw[7] != 101 || raw[8] != 92 {
            return false;
        }
        var prev_dot = false;
        for i in 9..raw.len {
            let b = raw[i];
            if b == 47 || b == 92 { return false; }
            if b == 46 && prev_dot { return false; }
            prev_dot = b == 46;
        }
        return true;
    }
    // Unix: absolute path starting with '/', not ending with '/', no '..' path segment.
    if raw[0] != 47 || raw[raw.len - 1] == 47 { return false; }
    var seg_start: i64 = 0;
    for i in 0..(raw.len + 1) {
        if i == raw.len || raw[i] == 47 {
            if i - seg_start == 2 && raw[seg_start] == 46 && raw[seg_start + 1] == 46 {
                return false;
            }
            seg_start = i + 1;
        }
    }
    return true;
}
