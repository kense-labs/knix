import slice_pool;
import std;

namespace knix_credential_store;

struct GroupSet {
    members: u32[:] = default<u32[:]>(),
    references: i64 = 0,
    generation: u64 = 0,
}

struct GroupStore {
    sets: GroupSet[257] = [GroupSet {}; 257],
    next_generation: u64 = 1,
}

fn group_members(store: const GroupStore&, index: i64) -> const u32[:] {
    return if index < 0 { default<const u32[:]>() } else { store.sets[index].members };
}

fn group_generation(store: const GroupStore&, index: i64) -> u64 {
    return if index < 0 { 0 } else { store.sets[index].generation };
}

fn new_group_set(store: GroupStore&, storage: slice_pool<u32>&, count: i64) -> i64 {
    for slot in store.sets.len {
        let set: GroupSet& = store.sets[slot];
        if set.references != 0 { continue; }
        set.members = storage.alloc_slice(count);
        set.references = 1;
        set.generation = store.next_generation;
        store.next_generation += 1;
        return slot;
    }
    return -1;
}

fn retain_groups(store: GroupStore&, index: i64) {
    if index >= 0 { store.sets[index].references += 1; }
}

fn release_groups(store: GroupStore&, storage: slice_pool<u32>&, index: i64) {
    if index < 0 { return; }
    let set: GroupSet& = store.sets[index];
    set.references -= 1;
    if set.references == 0 {
        storage.free_slice(set.members);
        set = GroupSet {};
    }
}

fn sort_groups(members: u32[:]) { sort(members); }
