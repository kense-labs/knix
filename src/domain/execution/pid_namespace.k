namespace knix_pid_ns;

let NEWPID: u64 = 0x20000000;

// A namespace's first task has local ID 1. Other processes retain their
// unique backing IDs, so the parent can wait on a child in either scope.
struct Scope {
    init: i32 = 0,
    parent: i32 = 1,
    outer_init: i32 = 0,
}

fn visible(scope: Scope, backing: i32) -> i32 {
    return if scope.init != 0 && backing == scope.init { 1 } else { backing };
}

fn child(scope: Scope, parent: i32, backing: i32, fresh: bool) -> Scope {
    if fresh { return Scope {backing,0,scope.init}; }
    return Scope {scope.init,visible(scope,parent),scope.outer_init};
}

fn inode(scope: Scope) -> u64 {
    return 0x200000000+(scope.init as u64);
}
