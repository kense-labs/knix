#include "generated.h"

#define REQUIRE(c,what) __CPROVER_assert((c),what)
#define ASSUME(c) __CPROVER_assume(c)

#ifdef WITNESSES
#define COVER(c) __CPROVER_cover(c)
#else
#define COVER(c) ((void)0)
#endif

#ifndef CONTROLLER
void streams(void) {
    GrantSet g;
    uint64_t fd;
    ASSUME(g.stdout_g <= 1 && g.stderr_g <= 1);
    COVER(knix_policy_permits_stream(g, fd));
    COVER(!knix_policy_permits_stream(g, fd));
    REQUIRE(knix_policy_permits_stream(g, fd) ==
            ((fd == 1 && g.stdout_g) || (fd == 2 && g.stderr_g)), "exact descriptor grant");
}

#endif

static int same(CredentialIds a, CredentialIds b) {
    return a.real_g == b.real_g && a.saved_g == b.saved_g &&
           a.effective_g == b.effective_g && a.filesystem_g == b.filesystem_g;
}

static int member(CredentialIds a, uint32_t v) {
    return v == a.real_g || v == a.effective_g || v == a.saved_g;
}

void credentials(void) {
    Credentials before;
    CredentialChange c;
    CredentialResult result;
    ASSUME(c.operation_g.tag < 4 && c.user_g <= 1);
    Credentials after = knix_policy_change_credentials(before, c, &result);
    COVER(!result.tag && before.user_g.effective_g != 0);
    COVER(result.tag != 0);
    CredentialIds a = c.user_g ? before.user_g : before.group_g;
    CredentialIds b = c.user_g ? after.user_g : after.group_g;
    REQUIRE(after.supplementary_g == before.supplementary_g, "supplementary groups preserved");
    REQUIRE(c.user_g ? same(before.group_g, after.group_g) : same(before.user_g, after.user_g),
            "unselected identity unchanged");
    REQUIRE(result.tag <= 2, "defined status");
    if (result.tag != 0) REQUIRE(same(a, b), "rejection is atomic");
    if (before.user_g.effective_g != 0) {
        REQUIRE(member(a, b.real_g) && member(a, b.effective_g) && member(a, b.saved_g),
                "unprivileged identity closure");
        REQUIRE(member(a, b.filesystem_g) || b.filesystem_g == a.filesystem_g,
                "unprivileged filesystem identity closure");
    }
    if (c.operation_g.tag == 3)
        REQUIRE(b.real_g == a.real_g && b.effective_g == a.effective_g && b.saved_g == a.saved_g,
                "filesystem operation preserves primary IDs");
    if (c.operation_g.tag == 0 && c.first_g == 0xffffffffU)
        REQUIRE(result.tag == 2, "invalid set-id rejected");
    if (c.operation_g.tag == 0 && c.first_g != 0xffffffffU && before.user_g.effective_g == 0)
        REQUIRE(!result.tag && b.real_g == c.first_g && b.effective_g == c.first_g &&
                b.saved_g == c.first_g && b.filesystem_g == c.first_g, "privileged set-id applied");
}

#ifndef CONTROLLER
void limits(void) {
    Limits before;
    Resource key;
    Limit request;
    ASSUME(key.tag < 11);
    Limits after = before;
    LimitError status = knix_limits_change(&after, key, request);
    COVER(!status.tag);
    COVER(status.tag == 1);
    COVER(status.tag == 2);
#define FIELD(id,field) { \
    int expected = request.soft_g > request.hard_g ? 1 : request.hard_g > before.field.hard_g ? 2 : 0; \
    if (key.tag == id) REQUIRE(status.tag == expected, "status " #field); \
    Limit value = (key.tag == id && !expected) ? request : before.field; \
    REQUIRE(after.field.soft_g == value.soft_g && after.field.hard_g == value.hard_g, "atomic " #field); \
    REQUIRE(after.field.hard_g <= before.field.hard_g, "hard ceiling " #field); }
    FIELD(0,cpu_g)
    FIELD(1,file_size_g)
    FIELD(2,data_g)
    FIELD(3,stack_g)
    FIELD(4,core_g)
    FIELD(5,processes_g)
    FIELD(6,open_files_g)
    FIELD(7,memory_lock_g)
    FIELD(8,address_space_g)
    FIELD(9,nice_g)
    FIELD(10,realtime_g)
}

#endif

void bounds(void) {
    GuestAddress addr;
    uint64_t size, start, end;
    COVER(knix_execution_within(addr, size, start, end));
    COVER(!knix_execution_within(addr, size, start, end));
    REQUIRE(knix_execution_within(addr, size, start, end) ==
            (start <= addr.value_g && (unsigned __int128)addr.value_g + size <= end),
            "range agrees with widened sum");
#ifndef CONTROLLER
    uint32_t p;
    REQUIRE(knix_execution_valid_permissions(p) ==
            (p == 0 || p == 1 || p == 2 || p == 4 || p == 5 || p == 6), "W xor X and no unknown bits");
#endif
}

#define MAX_USER (1ULL << 47)
#define BUDGET (256ULL << 20)
static int in_user(LoadSegment s) {
    return s.memory_size_g > 0 && s.address_g.value_g >= 65536 &&
           (unsigned __int128)s.address_g.value_g + s.memory_size_g <= MAX_USER;
}

// Separate arithmetic lemma avoids repeating the page rounding proof at each slot.
void rounding(void) {
    LoadSegment s;
    ASSUME(in_user(s));
    PageRange pages = knix_execution_page_range(s.address_g, s.memory_size_g);
    COVER(pages.limit_g == MAX_USER);
    COVER(pages.start_g == 65536);
    REQUIRE(pages.start_g == (s.address_g.value_g >> 12) * 4096, "first page rounded down");
    REQUIRE(pages.limit_g == ((s.address_g.value_g + s.memory_size_g - 1) / 4096 + 1) * 4096,
            "last byte rounded up");
    REQUIRE(pages.start_g < pages.limit_g && pages.limit_g <= MAX_USER, "nonempty page range");
    REQUIRE(s.address_g.value_g < MAX_USER && s.memory_size_g < MAX_USER, "component bounds");
}

void segments(void) {
    LoadPlan plan;
    LoadSegment s;
    unsigned n = plan.segments_g.len;
    uint64_t old = plan.mapped_bytes_g;
    uint64_t limit;
    ASSUME(n <= 32 && limit <= (512ULL << 20) && old <= (512ULL << 20));
    for (unsigned i = 0; i < n; i++) {
        // Rounding lemma proves both fields fit in 47 bits. We can even
        // drop the joint range assumption for prior segments here.
        plan.segments_g.e[i].address_g.value_g &= MAX_USER - 1;
        plan.segments_g.e[i].memory_size_g &= MAX_USER - 1;
    }
    LoadPlan initial = plan;
    int ok = knix_execution_add_segment(&plan, s, limit);
    COVER(ok && n == 31 && limit == BUDGET);
    COVER(!ok && n == 32);
    COVER(!ok && n == 0 && old <= limit);
    COVER(!ok && old > limit);
    REQUIRE(plan.entry_g.value_g == initial.entry_g.value_g &&
            plan.program_headers_g.value_g == initial.program_headers_g.value_g &&
            plan.header_count_g == initial.header_count_g &&
            plan.interpreter_base_g == initial.interpreter_base_g, "plan metadata unchanged");
    REQUIRE(plan.segments_g.len == n + ok && plan.segments_g.len <= 32, "capacity and length");
    for (unsigned index = 0; index < n; index++) {
        LoadSegment prev = initial.segments_g.e[index];
        LoadSegment now = plan.segments_g.e[index];
        REQUIRE(prev.address_g.value_g == now.address_g.value_g &&
                prev.memory_size_g == now.memory_size_g && prev.file_size_g == now.file_size_g &&
                prev.file_offset_g == now.file_offset_g && prev.permissions_g == now.permissions_g,
                "previous segment unchanged");
    }
    if (!ok) {
        REQUIRE(plan.mapped_bytes_g == old, "rejection preserves charge");
        return;
    }
    LoadSegment appended = plan.segments_g.e[n];
    REQUIRE(appended.address_g.value_g == s.address_g.value_g &&
            appended.memory_size_g == s.memory_size_g && appended.file_size_g == s.file_size_g &&
            appended.file_offset_g == s.file_offset_g && appended.permissions_g == s.permissions_g,
            "new slot contains requested segment");
    REQUIRE(in_user(s), "nonempty segment in user range");
    REQUIRE(s.permissions_g <= 7 && (s.permissions_g & 3) != 3, "no writable executable segment");
    PageRange pages = knix_execution_page_range(s.address_g, s.memory_size_g);
    REQUIRE(plan.mapped_bytes_g == old + (pages.limit_g - pages.start_g) &&
            plan.mapped_bytes_g <= limit, "exact page accounting within budget");
    REQUIRE(pages.limit_g <= 0x500000000000ULL || pages.start_g >= 0x500010000000ULL, "arena excluded");
    REQUIRE(pages.limit_g <= 0x6fffffeff000ULL || pages.start_g >= 0x700000000000ULL, "stack and guard excluded");
    for (unsigned index = 0; index < n; index++) {
        LoadSegment prev = initial.segments_g.e[index];
        PageRange prior = knix_execution_page_range(prev.address_g, prev.memory_size_g);
        REQUIRE(pages.limit_g <= prior.start_g || pages.start_g >= prior.limit_g,
                "no page shared with a previous segment");
    }
}

#ifndef CONTROLLER
static int grant_valid(SchedulingGrant g) {
    return g.nice_g <= 40 && g.realtime_g <= 99 && g.deadline_g <= 1 &&
           g.mem_limit_mb_g <= 2047 && (g.max_fds_g == 0 || (g.max_fds_g >= 8 && g.max_fds_g <= 256)) &&
           g.max_procs_g <= 64;
}

void grants(void) {
    uint64_t word;
    uint8_t valid;
    SchedulingGrant decoded = knix_limit_calls_unpack_grant(word, &valid);
    REQUIRE(decoded.nice_g == (word & 255) && decoded.mem_limit_mb_g == ((word >> 8) & 2047) &&
            decoded.max_fds_g == ((word >> 19) & 511) && decoded.realtime_g == ((word >> 32) & 255) &&
            decoded.max_procs_g == ((word >> 40) & 255) && decoded.deadline_g == (word >> 63),
            "wire fields are independent");
    REQUIRE(!decoded.output_limit_mb_g && !decoded.timeout_ms_g, "no out-of-band limits injected");
    REQUIRE(valid == (grant_valid(decoded) && knix_limit_calls_pack_grant(decoded) == word),
            "only canonical in-range grants accepted");
    COVER(!valid && (word & (1ULL << 48)));
    COVER(!valid && decoded.max_fds_g == 7);
    COVER(!valid && word == (65ULL << 40));
    SchedulingGrant g;
    ASSUME(grant_valid(g));
    decoded = knix_limit_calls_unpack_grant(knix_limit_calls_pack_grant(g), &valid);
    REQUIRE(valid && g.deadline_g == decoded.deadline_g && g.nice_g == decoded.nice_g &&
            g.realtime_g == decoded.realtime_g && g.mem_limit_mb_g == decoded.mem_limit_mb_g &&
            g.max_fds_g == decoded.max_fds_g && g.max_procs_g == decoded.max_procs_g,
            "grant round trip preserves all six fields");
    COVER(valid && g.deadline_g && g.max_fds_g == 256 && g.mem_limit_mb_g == 2047 && g.max_procs_g == 16);
    COVER(valid && g.deadline_g && g.max_fds_g == 256 && g.mem_limit_mb_g == 2047 && g.max_procs_g == 64);
}

void snapshot(void) {
    SnapshotHeader hdr;
    uint16_t host_arch;
    uint32_t host_page;
    uint64_t host_feat, total_len;
    SnapshotError herr = knix_snapshot_domain_validate_header(&hdr, host_arch, host_page, host_feat, total_len);
    if (herr.tag == 0) {
        REQUIRE(hdr.magic_g == 0x50414e5358494e4bULL && hdr.version_g == 1, "valid snapshot magic and version");
        REQUIRE((hdr.arch_g == 62 || hdr.arch_g == 183) && hdr.arch_g == host_arch, "exact arch match");
        REQUIRE(hdr.page_size_g == 4096 && host_page == 4096, "strict 4KiB page size");
        REQUIRE(hdr.cpu_features_hash_g != 0 && hdr.cpu_features_hash_g == host_feat, "exact CPU feature match");
        REQUIRE(total_len >= 96 && total_len - 96 == hdr.payload_len_g && hdr.payload_len_g > 0 && hdr.payload_len_g <= 301989888ULL,
                "exact file length and bounded payload");
    }
    COVER(herr.tag == 0);
    COVER(herr.tag != 0 && hdr.arch_g != host_arch);

    uint64_t vaddr, data_off, plen;
    uint32_t perms;
    SnapshotError perr = knix_snapshot_domain_validate_page_entry(vaddr, perms, data_off, plen);
    if (perr.tag == 0) {
        REQUIRE((vaddr & 4095ULL) == 0 && vaddr >= 0x10000ULL && vaddr <= 0x7ffffffff000ULL - 4096ULL,
                "aligned in-bounds guest page");
        REQUIRE(perms <= 7 && plen <= 301989888ULL && data_off <= plen && plen - data_off >= 4096ULL,
                "bounded page offset without overflow");
    }
    COVER(perr.tag == 0);
    COVER(perr.tag != 0 && (vaddr & 4095ULL) != 0);

    uint8_t fkind;
    uint8_t is_ext;
    ASSUME(is_ext <= 1);
    SnapshotError ferr = knix_snapshot_domain_validate_fd_kind(fkind, is_ext);
    if (is_ext || fkind == 4) {
        REQUIRE(ferr.tag != 0, "active external socket always rejected fail-closed");
    }
    COVER(ferr.tag == 0);

    uint8_t pol, lock;
    ASSUME(pol <= 1 && lock <= 1);
    SnapshotError oerr = knix_snapshot_domain_validate_restore_order(pol, lock);
    REQUIRE((oerr.tag == 0) == (pol && lock), "policy and sandbox lock required before restore");
    COVER(oerr.tag != 0);
}
#endif
