#include <stdint.h>
#include <string.h>

typedef uint16_t k_u16;
typedef int32_t k_i32;
typedef uint32_t k_u32;
typedef int64_t k_i64;
typedef uint64_t k_u64;
typedef k_u16 *r_u16;
typedef k_u64 *r_u64;
typedef struct { uint8_t *data; int64_t len; } sl_u8;
typedef struct { k_u16 e[32]; } a32_u16;
typedef struct { k_u64 e[2]; } a2_u64;
typedef struct { k_u64 e[4]; } a4_u64;
typedef struct { k_u64 e[6]; } a6_u64;
typedef a32_u16 *r_a32_u16;
typedef a2_u64 *r_a2_u64;
typedef a4_u64 *r_a4_u64;
typedef a6_u64 *r_a6_u64;
typedef struct { r_u64 root_g; r_u64 lock_g; r_u64 scratch_g; } WorkspaceModel;

#define K_UNREACHABLE(...) __CPROVER_assert(0, "unreachable")
#define K_RANGE(x, lo, hi, ...) (__CPROVER_assert((x) >= (lo) && (x) <= (hi), "range"), (x))
#define K_IDX(i, n, ...) (__CPROVER_assert((i) >= 0 && (i) < (n), "index"), (i))

static uint8_t scratch_mem[128];
static k_i32 nt_status_in;
static k_u64 nt_handle_in;
static k_i32 lock_ok_in;

static k_u32 create_calls, lock_calls, close_calls;
static k_u64 create_root, create_attr_flags, create_obj_len, create_name_ptr;
static k_u32 create_access, create_share, create_disp, create_opts;
static k_u64 lock_handle, close_handle;
static k_u32 lock_flags, lock_reserved, lock_low, lock_high;
static k_u64 lock_ov[4];

static k_u64 copy_words(k_u64 dst, const a2_u64 *src, k_u64 n) {
    __CPROVER_assert(dst == (k_u64)(scratch_mem) && n == 16, "unicode string header copy");
    memcpy((void *)dst, src->e, (size_t)n);
    return dst;
}

static k_u64 copy_wide(k_u64 dst, const a32_u16 *src, k_u64 n) {
    __CPROVER_assert(dst == (k_u64)(scratch_mem + 16) && n == 40, "stream wide name copy");
    memcpy((void *)dst, src->e, (size_t)n);
    return dst;
}

static k_i32 mock_nt_create(k_u64 *handle, k_u32 access, const a6_u64 *attr, a2_u64 *status,
                            k_u64 alloc, k_u32 file_attr, k_u32 share, k_u32 disp,
                            k_u32 opts, k_u64 ea, k_u32 ea_size) {
    (void)status; (void)alloc; (void)file_attr; (void)ea; (void)ea_size;
    create_calls++;
    create_obj_len = attr->e[0];
    create_root = attr->e[1];
    create_name_ptr = attr->e[2];
    create_attr_flags = attr->e[3];
    create_access = access;
    create_share = share;
    create_disp = disp;
    create_opts = opts;
    if (nt_status_in >= 0) {
        *handle = nt_handle_in;
    }
    return nt_status_in;
}

static k_i32 mock_lock_file(k_u64 handle, k_u32 flags, k_u32 reserved,
                            k_u32 low, k_u32 high, a4_u64 *overlap) {
    lock_calls++;
    lock_handle = handle;
    lock_flags = flags;
    lock_reserved = reserved;
    lock_low = low;
    lock_high = high;
    for (int i = 0; i < 4; i++) lock_ov[i] = overlap->e[i];
    return lock_ok_in;
}

static k_i32 mock_close_handle(k_u64 handle) {
    close_calls++;
    close_handle = handle;
    return 1;
}

#include "windows_lock.h"

void check_windows_lock(void) {
    k_u64 root, h_in;
    k_i32 st_in, ok_in;
    uint8_t has_scratch, exclusive;
    __CPROVER_assume(has_scratch <= 1 && exclusive <= 1);
    nt_status_in = st_in;
    nt_handle_in = h_in;
    lock_ok_in = ok_in;
    k_u64 scratch = has_scratch ? (k_u64)(scratch_mem) : 0;
    k_u64 lock_slot = 0;
    WorkspaceModel ws = { &root, &lock_slot, &scratch };

    int status = acquire_windows(ws, exclusive);
    int allowed = status == 0;
    int ready = root != 0 && scratch != 0;
    int opened = ready && nt_status_in >= 0 && nt_handle_in != 0;

    __CPROVER_assert(create_calls == (k_u32)ready, "NtCreateFile called iff root and scratch present");
    if (ready) {
        __CPROVER_assert(create_obj_len == 48 && create_root == root
                         && create_name_ptr == (k_u64)(scratch_mem)
                         && create_attr_flags == 4096, "relative OBJ_DONT_REPARSE attributes");
        __CPROVER_assert(create_access == 0x100001 && create_share == 7
                         && create_disp == 3 && create_opts == 0x200060,
                         "non-directory ADS FILE_OPEN_IF options");
        k_u64 us_len_word;
        k_u64 us_buf_word;
        memcpy(&us_len_word, scratch_mem, 8);
        memcpy(&us_buf_word, scratch_mem + 8, 8);
        __CPROVER_assert(us_len_word == (40ULL | (40ULL << 16))
                         && us_buf_word == (k_u64)(scratch_mem + 16), "UNICODE_STRING header");
        const char expected[21] = ":knix-workspace-lock";
        for (int i = 0; i < 20; i++) {
            k_u16 ch;
            memcpy(&ch, scratch_mem + 16 + i * 2, 2);
            __CPROVER_assert(ch == (k_u16)(unsigned char)expected[i], "ADS stream name");
        }
    }
    __CPROVER_assert(lock_calls == (k_u32)opened, "LockFileEx called iff stream handle opened");
    if (opened) {
        __CPROVER_assert(lock_handle == nt_handle_in, "lock on opened stream handle");
        __CPROVER_assert(lock_flags == (exclusive ? 3U : 1U), "nonblocking lock mode");
        __CPROVER_assert(lock_reserved == 0 && lock_low == 1 && lock_high == 0, "1-byte lock range");
        __CPROVER_assert(lock_ov[0] == 0 && lock_ov[1] == 0 && lock_ov[2] == 0 && lock_ov[3] == 0,
                         "zeroed OVERLAPPED offset");
    }
    __CPROVER_assert(close_calls == (opened && lock_ok_in == 0), "lock failure closes stream handle");
    __CPROVER_assert(close_calls == 0 || close_handle == nt_handle_in, "closed exact handle");
    __CPROVER_assert(allowed == (opened && lock_ok_in != 0), "only successful lock admits");
    __CPROVER_assert(lock_slot == (allowed ? nt_handle_in : 0), "lock handle stored iff admitted");
    __CPROVER_assert(allowed || status == 126, "denial returns 126");

#ifdef WITNESSES
    __CPROVER_cover(!ready && !allowed);
    __CPROVER_cover(ready && nt_status_in < 0 && !allowed);
    __CPROVER_cover(ready && nt_status_in >= 0 && nt_handle_in == 0 && !allowed);
    __CPROVER_cover(opened && lock_ok_in == 0 && !allowed);
    __CPROVER_cover(allowed && !exclusive);
    __CPROVER_cover(allowed && exclusive);
#endif
}
