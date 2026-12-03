#include "slices.h"

#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <windows.h>
#include <winhvplatform.h>

enum {
    GUEST = 1, MAX_IMAGE_RAM = 68 * 1024 * 1024, MAX_RAM = 132 * 1024 * 1024, PAGE_SIZE = 4096,
    SYSCALL_PORT = 0xf4, LINUX_EIO = 5, LINUX_EBADF = 9, LINUX_ENOMEM = 12,
    LINUX_EFAULT = 14, LINUX_EINVAL = 22, LINUX_EPIPE = 32, LINUX_ETIMEDOUT = 110,
    LINUX_EPROTO = 71,
};
static const uint64_t user_end = UINT64_C(0x800000000000);
static const WHV_X64_SEGMENT_REGISTER user_code = {.Limit = UINT32_MAX, .Selector = 0x23, .Attributes = 0xa0fb};
static const WHV_X64_SEGMENT_REGISTER user_data = {.Limit = UINT32_MAX, .Selector = 0x1b, .Attributes = 0xc0f3};

struct vcpu_layout {
    uint64_t page_table;
    uint64_t syscall_entry;
    uint64_t gdt;
    uint64_t tss;
    uint64_t gdt_limit;
    uint64_t entry;
    uint64_t stack;
    uint64_t flush;
    uint64_t reply_offset;
};

_Static_assert(sizeof(struct vcpu_layout) == 9 * sizeof(uint64_t), "vCPU layout");

int64_t knix_partition_read(struct knix_bytes ram, uint64_t address, struct knix_bytes out);
int64_t knix_partition_write(struct knix_bytes ram, uint64_t address, struct knix_bytes data);
int32_t knix_partition_change_pages(struct knix_bytes ram, int32_t action, uint64_t address,
                                    int64_t length, uint32_t permissions, int32_t file, struct knix_bytes contents);
int32_t knix_partition_file_hole(struct knix_bytes ram, uint64_t address, uint32_t error_code);

static struct {
    WHV_PARTITION_HANDLE partition;
    struct knix_bytes ram;
    uint64_t gateway;
    uint64_t flush;
    uint64_t reply_offset;
    uint64_t return_ip;
    uint64_t return_flags;
    bool awaiting_reply;
    bool pages_changed;
} guest;

struct cancellation {
    WHV_PARTITION_HANDLE partition;
    HANDLE io_thread;
};

int64_t knix_monotonic_ms(void) { return (int64_t)GetTickCount64(); }

static VOID CALLBACK cancel_expired(PTP_CALLBACK_INSTANCE instance, PVOID argument, PTP_TIMER timer) {
    (void)instance;
    (void)timer;
    const struct cancellation *action = argument;
    if (action->partition) {
        (void)WHvCancelRunVirtualProcessor(action->partition, 0, 0);
    } else {
        (void)CancelSynchronousIo(action->io_thread);
    }
}

static PTP_TIMER start_timer(struct cancellation *action, int64_t remaining) {
    PTP_TIMER timer = CreateThreadpoolTimer(cancel_expired, action, NULL);
    if (!timer) return NULL;
    const ULARGE_INTEGER relative = {.QuadPart = (uint64_t)(-10000 * remaining)};
    FILETIME due = {relative.LowPart, relative.HighPart};
    // Repeat until the caller drains callbacks, including a cancellation that races entry.
    SetThreadpoolTimer(timer, &due, 1, 0);
    return timer;
}

static void stop_timer(PTP_TIMER timer) {
    SetThreadpoolTimer(timer, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(timer, TRUE);
    CloseThreadpoolTimer(timer);
}

int32_t knix_native_partition(void) { return 1; }

int32_t knix_native_machine(void) {
    WHV_CAPABILITY capability = {0};
    return SUCCEEDED(WHvGetCapability(WHvCapabilityCodeHypervisorPresent, &capability,
                                      sizeof(capability), NULL)) && capability.HypervisorPresent ? 62 : 0;
}

void knix_native_stop(int32_t pid) {
    if (pid != GUEST) return;
    if (guest.partition && FAILED(WHvDeletePartition(guest.partition))) return;
    if (guest.ram.data) VirtualFree(guest.ram.data, 0, MEM_RELEASE);
    memset(&guest, 0, sizeof(guest));
}

static HRESULT initialize_vcpu(const struct vcpu_layout *layout) {
    static const WHV_REGISTER_NAME names[] = {
        WHvX64RegisterCr0, WHvX64RegisterCr3, WHvX64RegisterCr4, WHvX64RegisterEfer,
        WHvX64RegisterGdtr, WHvX64RegisterIdtr, WHvX64RegisterTr, WHvX64RegisterLdtr,
        WHvX64RegisterCs, WHvX64RegisterSs, WHvX64RegisterDs, WHvX64RegisterEs,
        WHvX64RegisterFs, WHvX64RegisterGs, WHvX64RegisterStar, WHvX64RegisterLstar,
        WHvX64RegisterSfmask, WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRflags,
        WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
        WHvX64RegisterRsi, WHvX64RegisterRdi, WHvX64RegisterRbp, WHvX64RegisterR8,
        WHvX64RegisterR9, WHvX64RegisterR10, WHvX64RegisterR11, WHvX64RegisterR12,
        WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
    };
    const WHV_REGISTER_VALUE values[ARRAYSIZE(names)] = {
        {.Reg64 = 0x80010033}, {.Reg64 = layout->page_table}, {.Reg64 = 0x620}, {.Reg64 = 0xd01},
        {.Table = {.Base = layout->gdt, .Limit = (uint16_t)layout->gdt_limit}}, {.Table = {0}},
        {.Segment = {.Base = layout->tss, .Limit = 103, .Selector = 0x28, .Attributes = 0x8b}},
        {.Segment = {0}}, {.Segment = user_code}, {.Segment = user_data}, {.Segment = user_data},
        {.Segment = user_data}, {.Segment = user_data}, {.Segment = user_data},
        {.Reg64 = UINT64_C(0x0010000800000000)}, {.Reg64 = layout->syscall_entry}, {.Reg64 = 0x47700},
        {.Reg64 = layout->entry}, {.Reg64 = layout->stack}, {.Reg64 = 0x202},
    };
    return WHvSetVirtualProcessorRegisters(guest.partition, 0, names, ARRAYSIZE(names), values);
}

int64_t knix_partition_start(struct knix_bytes ram, int64_t ram_size, struct knix_words registers, int64_t deadline) {
    if (guest.partition || guest.ram.data || !ram.data || ram.len <= 0 || ram.len > MAX_IMAGE_RAM ||
        ram.len % PAGE_SIZE || ram_size < ram.len || ram_size > MAX_RAM || ram_size % PAGE_SIZE ||
        !registers.data || registers.len != 9) return -LINUX_EINVAL;
    if (knix_monotonic_ms() >= deadline) return -LINUX_ETIMEDOUT;

    struct vcpu_layout layout;
    memcpy(&layout, registers.data, sizeof(layout));
    if (layout.page_table % PAGE_SIZE || layout.page_table > UINT32_MAX || layout.gdt_limit > UINT16_MAX ||
        layout.entry >= user_end || layout.stack >= user_end ||
        layout.reply_offset > (uint64_t)ram.len - sizeof(uint64_t)) return -LINUX_EINVAL;
    guest.ram.data = VirtualAlloc(NULL, (size_t)ram_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!guest.ram.data) return -LINUX_ENOMEM;
    guest.ram.len = ram_size;
    memcpy(guest.ram.data, ram.data, (size_t)ram.len);
    const UINT32 processors = 1;
    const WHV_EXTENDED_VM_EXITS exits = {.ExceptionExit = 1};
    const UINT64 exceptions = UINT64_C(0xffffffff);
    if (FAILED(WHvCreatePartition(&guest.partition)) ||
        FAILED(WHvSetPartitionProperty(guest.partition, WHvPartitionPropertyCodeProcessorCount,
                                       &processors, sizeof(processors))) ||
        FAILED(WHvSetPartitionProperty(guest.partition, WHvPartitionPropertyCodeExtendedVmExits,
                                       &exits, sizeof(exits))) ||
        FAILED(WHvSetPartitionProperty(guest.partition, WHvPartitionPropertyCodeExceptionExitBitmap,
                                       &exceptions, sizeof(exceptions))) ||
        FAILED(WHvSetupPartition(guest.partition)) ||
        FAILED(WHvMapGpaRange(guest.partition, guest.ram.data, layout.page_table, (uint64_t)ram_size,
                             WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute)) ||
        FAILED(WHvCreateVirtualProcessor(guest.partition, 0, 0)) || FAILED(initialize_vcpu(&layout))) {
        knix_native_stop(GUEST);
        return -LINUX_EIO;
    }
    guest.gateway = layout.syscall_entry;
    guest.flush = layout.flush;
    guest.reply_offset = layout.reply_offset;
    return GUEST;
}

int32_t knix_native_next(int32_t group, int32_t pid, int64_t deadline, struct knix_words frame,
                         int32_t delivery, int32_t quantum_ms) {
    if (!guest.partition || guest.awaiting_reply || group != GUEST || pid != GUEST || !frame.data || frame.len != 7 ||
        delivery != 0 || quantum_ms != 0) return -LINUX_EPROTO;
    const int64_t remaining = deadline - knix_monotonic_ms();
    if (remaining <= 0) return -LINUX_ETIMEDOUT;
    struct cancellation action = {.partition = guest.partition};
    PTP_TIMER timer = start_timer(&action, remaining);
    if (!timer) return -LINUX_ENOMEM;
    WHV_RUN_VP_EXIT_CONTEXT exit = {0};
    const HRESULT run = WHvRunVirtualProcessor(guest.partition, 0, &exit, sizeof(exit));
    stop_timer(timer);
    if (knix_monotonic_ms() >= deadline) return -LINUX_ETIMEDOUT;
    if (FAILED(run)) return -LINUX_EIO;
    const unsigned privilege = exit.VpContext.Cs.DescriptorPrivilegeLevel;
    if (exit.ExitReason == WHvRunVpExitReasonException && privilege == 3) {
        const unsigned vector = exit.VpException.ExceptionType;
        frame.data[0] = vector == 6 ? 132 : vector == 0 ? 136 : vector == 3 ? 133 : 139;
        if (vector == 14 && exit.VpException.ExceptionInfo.ErrorCodeValid && !(exit.VpException.ErrorCode & 1) &&
            knix_partition_file_hole(guest.ram, exit.VpException.ExceptionParameter, exit.VpException.ErrorCode))
            frame.data[0] = 135;
        return 3;
    }
    if (exit.ExitReason == WHvRunVpExitReasonMemoryAccess && privilege == 3) {
        frame.data[0] = 139;
        return 3;
    }
    if (exit.ExitReason != WHvRunVpExitReasonX64IoPortAccess || privilege != 0 ||
        exit.VpContext.Rip != guest.gateway || exit.IoPortAccess.PortNumber != SYSCALL_PORT ||
        !exit.IoPortAccess.AccessInfo.IsWrite || exit.IoPortAccess.AccessInfo.AccessSize != 1 ||
        exit.IoPortAccess.AccessInfo.StringOp || exit.IoPortAccess.AccessInfo.RepPrefix) return -LINUX_EPROTO;

    static const WHV_REGISTER_NAME names[] = {
        WHvX64RegisterRax, WHvX64RegisterRdi, WHvX64RegisterRsi, WHvX64RegisterRdx,
        WHvX64RegisterR10, WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterRcx, WHvX64RegisterR11,
    };
    WHV_REGISTER_VALUE values[ARRAYSIZE(names)];
    if (FAILED(WHvGetVirtualProcessorRegisters(guest.partition, 0, names, ARRAYSIZE(names), values))) return -LINUX_EIO;
    if (values[7].Reg64 >= user_end) return -LINUX_EPROTO;
    frame.data[0] = (uint32_t)values[0].Reg64;
    for (size_t i = 1; i < 7; ++i) frame.data[i] = values[i].Reg64;
    guest.return_ip = values[7].Reg64;
    guest.return_flags = values[8].Reg64;
    guest.awaiting_reply = true;
    return 1;
}

int32_t knix_native_reply(int32_t pid, int64_t result) {
    if (!guest.partition || !guest.awaiting_reply || pid != GUEST) return -LINUX_EPROTO;
    const uint64_t user_flags = (guest.return_flags & 0x240fd5) | 2;
    if (guest.pages_changed) {
        // The supervisor trampoline reloads CR3 before SYSRETQ. CR4 disables PCID,
        // and the K page tables have no global mappings.
        static const WHV_REGISTER_NAME resume[] = {WHvX64RegisterRip, WHvX64RegisterRflags, WHvX64RegisterR11};
        const WHV_REGISTER_VALUE values[] = {{.Reg64 = guest.flush}, {.Reg64 = 2}, {.Reg64 = user_flags}};
        memcpy(guest.ram.data + guest.reply_offset, &result, sizeof(result));
        if (FAILED(WHvSetVirtualProcessorRegisters(guest.partition, 0, resume, ARRAYSIZE(resume), values)))
            return -LINUX_EIO;
        guest.pages_changed = false;
        guest.awaiting_reply = false;
        return 0;
    }
    static const WHV_REGISTER_NAME names[] = {
        WHvX64RegisterRax, WHvX64RegisterRip, WHvX64RegisterRflags, WHvX64RegisterCs, WHvX64RegisterSs,
    };
    const WHV_REGISTER_VALUE values[] = {
        {.Reg64 = (uint64_t)result}, {.Reg64 = guest.return_ip}, {.Reg64 = user_flags},
        {.Segment = user_code}, {.Segment = user_data},
    };
    if (FAILED(WHvSetVirtualProcessorRegisters(guest.partition, 0, names, ARRAYSIZE(names), values))) return -LINUX_EIO;
    guest.awaiting_reply = false;
    return 0;
}

int32_t knix_partition_pages(int32_t pid, int32_t action, uint64_t address, int64_t length,
                             uint32_t permissions, int32_t file, struct knix_bytes contents, int64_t deadline) {
    if (!guest.awaiting_reply || pid != GUEST) return -LINUX_EPROTO;
    if (knix_monotonic_ms() >= deadline) return -LINUX_ETIMEDOUT;
    const int32_t status = knix_partition_change_pages(guest.ram, action, address, length, permissions, file, contents);
    if (status < 0) return status;
    guest.pages_changed = true;
    return knix_monotonic_ms() < deadline ? 0 : -LINUX_ETIMEDOUT;
}

int32_t knix_native_set_fs(int32_t pid, uint64_t address) {
    if (!guest.partition || !guest.awaiting_reply || pid != GUEST || address >= user_end) return -LINUX_EINVAL;
    const WHV_REGISTER_NAME name = WHvX64RegisterFs;
    WHV_REGISTER_VALUE value = {.Segment = user_data};
    value.Segment.Base = address;
    return SUCCEEDED(WHvSetVirtualProcessorRegisters(guest.partition, 0, &name, 1, &value)) ? 0 : -LINUX_EIO;
}

int64_t knix_native_read(int32_t pid, uint64_t address, struct knix_bytes out) {
    if (!guest.awaiting_reply || pid != GUEST || out.len < 0) return -LINUX_EFAULT;
    return knix_partition_read(guest.ram, address, out);
}

int64_t knix_native_write(int32_t pid, uint64_t address, struct knix_bytes data) {
    if (!guest.awaiting_reply || pid != GUEST || data.len < 0) return -LINUX_EFAULT;
    return knix_partition_write(guest.ram, address, data);
}

int64_t knix_native_stream(int32_t fd, struct knix_bytes data, int64_t deadline) {
    if ((fd != 1 && fd != 2) || data.len < 0 || data.len > 65536) return -LINUX_EINVAL;
    HANDLE output = GetStdHandle(fd == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
    if (!output || output == INVALID_HANDLE_VALUE) return -LINUX_EBADF;
    const int64_t remaining = deadline - knix_monotonic_ms();
    if (remaining <= 0) return -LINUX_ETIMEDOUT;
    struct cancellation action = {0};
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &action.io_thread,
                         0, FALSE, DUPLICATE_SAME_ACCESS)) return -LINUX_EIO;
    PTP_TIMER timer = start_timer(&action, remaining);
    if (!timer) {
        CloseHandle(action.io_thread);
        return -LINUX_ENOMEM;
    }
    DWORD count = 0;
    const BOOL wrote = WriteFile(output, data.data, (DWORD)data.len, &count, NULL);
    const DWORD error = wrote ? ERROR_SUCCESS : GetLastError();
    stop_timer(timer);
    CloseHandle(action.io_thread);
    if (wrote) return count;
    if (error == ERROR_OPERATION_ABORTED && knix_monotonic_ms() >= deadline) return -LINUX_ETIMEDOUT;
    if (error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA) return -LINUX_EPIPE;
    return -LINUX_EIO;
}
