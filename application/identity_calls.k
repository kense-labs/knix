import application.credential_store;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.policy.credentials;
import domain.policy.identity;
import shim.elf64;
import shim.linux_x86_64.syscall;
import slice_pool;

namespace knix_identity_calls;
namespace groups = knix_credential_store;

struct IdentityGrant {
    identity: knix_policy::Identity = knix_policy::Identity {},
}

fn identity_grant(grant: IdentityGrant&, argument: const u8[:], value: const u8[:]) -> bool {
    let id = knix_policy::parse_guest_id(value);
    if id == knix_policy::UNCHANGED_ID { return false; }
    if argument == "--uid" { grant.identity.uid = id; }
    else { grant.identity.gid = id; }
    return true;
}

fn accepts(operation: u64) -> bool {
    return operation == knix_abi::SYS_GETUID || operation == knix_abi::SYS_GETEUID ||
           operation == knix_abi::SYS_GETGID || operation == knix_abi::SYS_GETEGID ||
           operation == knix_abi::SYS_GETRESUID || operation == knix_abi::SYS_GETRESGID ||
           operation == knix_abi::SYS_GETGROUPS;
}

fn dispatch<Write>(identity: knix_policy::Identity, memory: const knix_execution::GuestMemory&,
                   operation: u64, arg0: u64, arg1: u64, arg2: u64, write: Write) -> i64 {
    return query(knix_policy::launch_credentials(identity), [], memory, operation, arg0, arg1, arg2, write);
}

fn query<Write>(credentials: knix_policy::Credentials, groups: const u32[:],
                memory: const knix_execution::GuestMemory&, operation: u64,
                arg0: u64, arg1: u64, arg2: u64, write: Write) -> i64 {
    if operation == knix_abi::SYS_GETUID { return credentials.user.real; }
    if operation == knix_abi::SYS_GETEUID { return credentials.user.effective; }
    if operation == knix_abi::SYS_GETGID { return credentials.group.real; }
    if operation == knix_abi::SYS_GETEGID { return credentials.group.effective; }
    if operation == knix_abi::SYS_GETGROUPS {
        let size = (arg0 & 0xffffffff) as! i32;
        if size == 0 { return groups.len; }
        if size < groups.len { return knix_abi::ERR_INVAL; }
        return write_groups(memory, arg1, groups, write);
    }

    let ids = if operation == knix_abi::SYS_GETRESUID { credentials.user } else { credentials.group };
    let values: u32[3] = [ids.real, ids.effective, ids.saved];
    let addresses: u64[3] = [arg0, arg1, arg2];
    for address, index in addresses {
        let value: u32[1] = [values[index]];
        if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 4 ||
           write(address, bytes_of(value)) != 4 { return knix_abi::ERR_FAULT; }
    }
    return 0;
}

fn write_groups<Write>(memory: const knix_execution::GuestMemory&, address: u64, groups: const u32[:], write: Write) -> i64 {
    var offset: i64 = 0;
    var buffer: u32[256] = [0; 256];
    while offset < groups.len {
        let target = address + (offset as u64) * 4;
        let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { target }, knix_execution::CAN_WRITE);
        let count = min(groups.len - offset, min((writable / 4) as i64, buffer.len));
        if count == 0 { return knix_abi::ERR_FAULT; }
        for i in count { buffer[i] = groups[offset + i]; }
        if write(target, bytes_of(buffer)[..count * 4]) != count * 4 { return knix_abi::ERR_FAULT; }
        offset += count;
    }
    return groups.len;
}

fn changes(operation: u64) -> bool {
    return operation == knix_abi::SYS_SETUID || operation == knix_abi::SYS_SETGID ||
           operation == knix_abi::SYS_SETREUID || operation == knix_abi::SYS_SETREGID ||
           operation == knix_abi::SYS_SETRESUID || operation == knix_abi::SYS_SETRESGID ||
           operation == knix_abi::SYS_SETFSUID || operation == knix_abi::SYS_SETFSGID || operation == knix_abi::SYS_SETGROUPS;
}

fn decode_change(operation: u64, arg0: u64, arg1: u64, arg2: u64) -> knix_policy::CredentialChange {
    let user = operation == knix_abi::SYS_SETUID || operation == knix_abi::SYS_SETREUID ||
               operation == knix_abi::SYS_SETRESUID || operation == knix_abi::SYS_SETFSUID;
    let command = if operation == knix_abi::SYS_SETUID || operation == knix_abi::SYS_SETGID { knix_policy::CredentialOperation.SetId }
                  else if operation == knix_abi::SYS_SETREUID || operation == knix_abi::SYS_SETREGID { knix_policy::CredentialOperation.SetRealEffective }
                  else if operation == knix_abi::SYS_SETRESUID || operation == knix_abi::SYS_SETRESGID { knix_policy::CredentialOperation.SetAll }
                  else { knix_policy::CredentialOperation.SetFilesystem };
    return knix_policy::CredentialChange { command, user, arg0 as! u32, arg1 as! u32, arg2 as! u32 };
}

fn load_groups<Read>(memory: const knix_execution::GuestMemory&, address: u64, groups: u32[:], read: Read) -> i64 {
    var buffer: u8[4096] = [0; 4096];
    var offset: i64 = 0;
    while offset < groups.len {
        let source = address + (offset as u64) * 4;
        let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { source }, knix_execution::CAN_READ);
        let count = min(groups.len - offset, min((readable / 4) as i64, buffer.len / 4));
        if count == 0 || read(source, buffer[..count * 4]) != count * 4 { return knix_abi::ERR_FAULT; }
        for i in count {
            let id = knix_elf::le32(buffer[..], i * 4);
            if id == knix_policy::UNCHANGED_ID { return knix_abi::ERR_INVAL; }
            groups[offset + i] = id;
        }
        offset += count;
    }
    groups::sort_groups(groups);
    return 0;
}

fn set_groups<Read, Publish>(credentials: knix_policy::Credentials&, store: groups::GroupStore&, storage: slice_pool<u32>&,
                             memory: const knix_execution::GuestMemory&, size: u64, address: u64, read: Read, publish: Publish) -> i64 {
    if credentials.user.effective != 0 { return knix_abi::ERR_PERM; }
    let count = (size as! i32) as i64;
    if count < 0 || count > knix_policy::SUPPLEMENTARY_GROUP_LIMIT { return knix_abi::ERR_INVAL; }
    var next: i64 = -1;
    if count != 0 {
        next = groups::new_group_set(store, storage, count);
        if next < 0 { return knix_abi::ERR_NOMEM; }
        let result = load_groups(memory, address, store.sets[next].members, read);
        if result < 0 { groups::release_groups(store, storage, next); return result; }
    }
    let status = publish(groups::group_members(store, next));
    if status < 0 { groups::release_groups(store, storage, next); return status; }
    groups::release_groups(store, storage, credentials.supplementary);
    credentials.supplementary = next;
    return 0;
}

fn set_ids<Publish>(credentials: knix_policy::Credentials&, request: knix_policy::CredentialChange, publish: Publish) -> i64 {
    let next, result = knix_policy::change_credentials(credentials, request);
    if result == .Denied { return knix_abi::ERR_PERM; }
    if result == .Invalid { return knix_abi::ERR_INVAL; }
    let previous_fs = if request.user { credentials.user.filesystem } else { credentials.group.filesystem };
    if next != credentials {
        let status = publish(request);
        if status < 0 { return status; }
        credentials = next;
    }
    return if request.operation == .SetFilesystem { previous_fs } else { 0 };
}
