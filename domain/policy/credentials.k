import domain.policy.identity;

namespace knix_policy;

let UNCHANGED_ID: u32 = 0xffffffff;
let SUPPLEMENTARY_GROUP_LIMIT: i64 = 65536;

struct CredentialIds {
    real: u32 = 1000,
    effective: u32 = 1000,
    saved: u32 = 1000,
    filesystem: u32 = 1000,
}

struct Credentials {
    user: CredentialIds = CredentialIds {},
    group: CredentialIds = CredentialIds {},
    supplementary: i64 = -1,
}

fn launch_credentials(identity: Identity = Identity {}) -> Credentials {
    let user = identity.uid;
    let group = identity.gid;
    return Credentials { CredentialIds { user, user, user, user }, CredentialIds { group, group, group, group } };
}

enum CredentialOperation { SetId, SetRealEffective, SetAll, SetFilesystem }
enum CredentialResult { Applied, Denied, Invalid }

struct CredentialChange {
    operation: CredentialOperation = .SetId,
    user: bool = true,
    first: u32 = UNCHANGED_ID,
    second: u32 = UNCHANGED_ID,
    third: u32 = UNCHANGED_ID,
}

fn values_contain(current: CredentialIds, desired: u32) -> bool {
    return desired == current.real || desired == current.effective || desired == current.saved;
}

fn update_ids(current: CredentialIds, operation: CredentialOperation, privileged: bool,
              first: u32, second: u32, third: u32) -> CredentialIds, CredentialResult {
    var next = current;
    if operation == .SetId {
        if first == UNCHANGED_ID { return current, .Invalid; }
        if !privileged && first != current.real && first != current.saved { return current, .Denied; }
        if privileged { next.real = first; next.saved = first; }
        next.effective = first;
    } else if operation == .SetFilesystem {
        if first != UNCHANGED_ID && (privileged || values_contain(current, first) || first == current.filesystem) {
            next.filesystem = first;
        }
        return next, .Applied;
    } else {
        if operation == .SetRealEffective {
            if !privileged && first != UNCHANGED_ID && first != current.real && first != current.effective { return current, .Denied; }
        } else if !privileged && ((first != UNCHANGED_ID && !values_contain(current, first)) ||
                  (third != UNCHANGED_ID && !values_contain(current, third))) { return current, .Denied; }
        if !privileged && second != UNCHANGED_ID && !values_contain(current, second) { return current, .Denied; }
        if first != UNCHANGED_ID { next.real = first; }
        if second != UNCHANGED_ID { next.effective = second; }
        if operation == .SetRealEffective {
            if first != UNCHANGED_ID || (second != UNCHANGED_ID && second != current.real) { next.saved = next.effective; }
        } else {
            if third != UNCHANGED_ID { next.saved = third; }
            if next == current && (second == UNCHANGED_ID || second == current.filesystem) { return current, .Applied; }
        }
    }
    next.filesystem = next.effective;
    return next, .Applied;
}

fn change_credentials(current: Credentials, change: CredentialChange) -> Credentials, CredentialResult {
    let ids = if change.user { current.user } else { current.group };
    let next_ids, result = update_ids(ids, change.operation, current.user.effective == 0,
                                      change.first, change.second, change.third);
    var next = current;
    if change.user { next.user = next_ids; }
    else { next.group = next_ids; }
    return next, result;
}

