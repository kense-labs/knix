namespace knix_policy;

struct GrantSet {
    stdout: bool = false,
    stderr: bool = false,
    output_limit: u64 = 4 * 1024 * 1024,
    timeout_ms: i64 = 5000,
}

fn permits_stream(grants: GrantSet, descriptor: u64) -> bool {
    if descriptor == 1 { return grants.stdout; }
    if descriptor == 2 { return grants.stderr; }
    return false;
}
