import domain.execution.address_space;
import domain.execution.page_arena;
import domain.policy.identity;
import shim.linux_x86_64.syscall;

namespace knix_identity_calls;

fn accepts(operation: u64) -> bool {
    return operation == knix_abi::SYS_GETUID || operation == knix_abi::SYS_GETEUID ||
           operation == knix_abi::SYS_GETGID || operation == knix_abi::SYS_GETEGID ||
           operation == knix_abi::SYS_GETRESUID || operation == knix_abi::SYS_GETRESGID ||
           operation == knix_abi::SYS_GETGROUPS;
}

fn dispatch<Write>(identity: knix_policy::Identity, memory: const knix_execution::GuestMemory&,
                   operation: u64, arg0: u64, arg1: u64, arg2: u64, write: Write) -> i64 {
    if operation == knix_abi::SYS_GETUID || operation == knix_abi::SYS_GETEUID { return identity.uid; }
    if operation == knix_abi::SYS_GETGID || operation == knix_abi::SYS_GETEGID { return identity.gid; }
    if operation == knix_abi::SYS_GETGROUPS {
        let size = (arg0 & 0xffffffff) as! i32;
        return if size < 0 { knix_abi::ERR_INVAL } else { 0 };
    }

    let id: u32[1] = [if operation == knix_abi::SYS_GETRESUID { identity.uid } else { identity.gid }];
    let bytes = bytes_of(id);
    let addresses: u64[3] = [arg0, arg1, arg2];
    for address in addresses {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < bytes.len ||
           write(address, bytes) != bytes.len { return knix_abi::ERR_FAULT; }
    }
    return 0;
}
