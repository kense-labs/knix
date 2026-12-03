#include "slices.h"

#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <windows.h>
#include <winhvplatform.h>

enum {
    GUEST = 1, MAX_IMAGE_RAM = 68 * 1024 * 1024, MAX_RAM = 132 * 1024 * 1024, PAGE_SIZE = 4096,
    FXSAVE_BYTES = 512, CONTEXT_WORDS = 20, GP_WORDS = 15,
    SYSCALL_PORT = 0xf4, LINUX_EIO = 5, LINUX_EBADF = 9, LINUX_ENOMEM = 12,
    LINUX_EINVAL = 22, LINUX_EPIPE = 32, LINUX_ETIMEDOUT = 110,
    LINUX_EPROTO = 71,
};
static const uint64_t user_end = UINT64_C(0x800000000000);
static const WHV_X64_SEGMENT_REGISTER user_code = {.Limit = UINT32_MAX, .Selector = 0x23, .Attributes = 0xa0fb};
static const WHV_X64_SEGMENT_REGISTER user_data = {.Limit = UINT32_MAX, .Selector = 0x1b, .Attributes = 0xc0f3};
static const WHV_X64_SEGMENT_REGISTER supervisor_code = {.Limit = UINT32_MAX, .Selector = 0x08, .Attributes = 0xa09b};
static const WHV_X64_SEGMENT_REGISTER supervisor_data = {.Limit = UINT32_MAX, .Selector = 0x10, .Attributes = 0xc093};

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
    uint64_t syscall_save;
    uint64_t context_restore;
    uint64_t context_offset;
};

_Static_assert(sizeof(struct vcpu_layout) == 12 * sizeof(uint64_t), "vCPU layout");

static struct {
    WHV_PARTITION_HANDLE partition;
    struct knix_bytes ram;
    uint64_t gateway;
    uint64_t flush;
    uint64_t reply_offset;
    uint64_t context_save;
    uint64_t context_restore;
    uint64_t context_offset;
    uint64_t return_ip;
    uint64_t return_flags;
    int64_t deadline;
    bool awaiting_reply;
    bool user_stopped;
    bool snapshot_ready;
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
        {.Reg64 = UINT64_C(0x0010000800000000)}, {.Reg64 = layout->syscall_save}, {.Reg64 = 0x47700},
        {.Reg64 = layout->entry}, {.Reg64 = layout->stack}, {.Reg64 = 0x202},
    };
    return WHvSetVirtualProcessorRegisters(guest.partition, 0, names, ARRAYSIZE(names), values);
}

int64_t knix_partition_start(struct knix_bytes ram, int64_t ram_size, struct knix_words registers, int64_t deadline) {
    if (guest.partition || guest.ram.data || !ram.data || ram.len <= 0 || ram.len > MAX_IMAGE_RAM ||
        ram.len % PAGE_SIZE || ram_size < ram.len || ram_size > MAX_RAM || ram_size % PAGE_SIZE ||
        !registers.data || registers.len != 12) return -LINUX_EINVAL;
    if (knix_monotonic_ms() >= deadline) return -LINUX_ETIMEDOUT;

    struct vcpu_layout layout;
    memcpy(&layout, registers.data, sizeof(layout));
    if (layout.page_table % PAGE_SIZE || layout.page_table > UINT32_MAX || layout.gdt_limit > UINT16_MAX ||
        layout.entry >= user_end || layout.stack >= user_end ||
        layout.reply_offset > (uint64_t)ram.len - sizeof(uint64_t) ||
        layout.context_offset % PAGE_SIZE || layout.context_offset > (uint64_t)ram.len - PAGE_SIZE)
        return -LINUX_EINVAL;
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
    guest.context_save = layout.syscall_save;
    guest.context_restore = layout.context_restore;
    guest.context_offset = layout.context_offset;
    return GUEST;
}

static int32_t run_vcpu(int64_t deadline, int32_t quantum_ms, WHV_RUN_VP_EXIT_CONTEXT *exit) {
    const int64_t remaining = deadline - knix_monotonic_ms();
    if (remaining <= 0) return -LINUX_ETIMEDOUT;
    struct cancellation action = {.partition = guest.partition};
    const int64_t budget = quantum_ms > 0 && quantum_ms < remaining ? quantum_ms : remaining;
    PTP_TIMER timer = start_timer(&action, budget);
    if (!timer) return -LINUX_ENOMEM;
    const HRESULT run = WHvRunVirtualProcessor(guest.partition, 0, exit, sizeof(*exit));
    stop_timer(timer);
    if (knix_monotonic_ms() >= deadline) return -LINUX_ETIMEDOUT;
    return FAILED(run) ? -LINUX_EIO : 0;
}

static bool at_syscall_port(const WHV_RUN_VP_EXIT_CONTEXT *exit) {
    return exit->ExitReason == WHvRunVpExitReasonX64IoPortAccess &&
           exit->VpContext.Cs.DescriptorPrivilegeLevel == 0 && exit->VpContext.Rip == guest.gateway &&
           exit->IoPortAccess.PortNumber == SYSCALL_PORT && exit->IoPortAccess.AccessInfo.IsWrite &&
           exit->IoPortAccess.AccessInfo.AccessSize == 1 && !exit->IoPortAccess.AccessInfo.StringOp &&
           !exit->IoPortAccess.AccessInfo.RepPrefix;
}

int32_t knix_native_next(int32_t group, int32_t pid, int64_t deadline, struct knix_words frame,
                         int32_t delivery, int32_t quantum_ms) {
    if (!guest.partition || guest.awaiting_reply || guest.user_stopped || group != GUEST || pid != GUEST || !frame.data || frame.len != 7 ||
        delivery != 0 || quantum_ms < 0) return -LINUX_EPROTO;
    guest.deadline = deadline;
    WHV_RUN_VP_EXIT_CONTEXT exit = {0};
    for (;;) {
        const int32_t run = run_vcpu(deadline, quantum_ms, &exit);
        if (run < 0) return run;
        if (exit.ExitReason != WHvRunVpExitReasonCanceled) break;
        if (exit.VpContext.Cs.DescriptorPrivilegeLevel == 3) {
            guest.return_ip = exit.VpContext.Rip;
            guest.return_flags = exit.VpContext.Rflags;
            guest.user_stopped = true;
            return 5;
        }
        // Finish the bounded supervisor trampoline before switching away from this thread.
    }
    const unsigned privilege = exit.VpContext.Cs.DescriptorPrivilegeLevel;
    if (exit.ExitReason == WHvRunVpExitReasonException && privilege == 3) {
        frame.data[0] = exit.VpException.ExceptionType;
        frame.data[1] = exit.VpException.ExceptionParameter;
        frame.data[2] = exit.VpException.ErrorCode;
        frame.data[3] = exit.VpException.ExceptionInfo.ErrorCodeValid;
        guest.return_ip = exit.VpContext.Rip;
        guest.return_flags = exit.VpContext.Rflags;
        guest.user_stopped = true;
        return 3;
    }
    if (exit.ExitReason == WHvRunVpExitReasonMemoryAccess && privilege == 3) {
        frame.data[0] = 14; // Report a memory fault without a CPU page-fault error code.
        frame.data[1] = 0;
        frame.data[2] = 0;
        frame.data[3] = 0;
        guest.return_ip = exit.VpContext.Rip;
        guest.return_flags = exit.VpContext.Rflags;
        guest.user_stopped = true;
        return 3;
    }
    if (!at_syscall_port(&exit)) return -LINUX_EPROTO;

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

int64_t knix_partition_memory(int32_t pid, int32_t change_pages) {
    if (pid != GUEST || (!guest.awaiting_reply && !guest.user_stopped) ||
        (change_pages && !guest.awaiting_reply)) return -LINUX_EPROTO;
    if (change_pages) guest.pages_changed = true;
    return guest.ram.len;
}

int32_t knix_partition_transfer(int32_t pid, int64_t offset, struct knix_bytes out,
                                struct knix_bytes input, int32_t writing) {
    if (pid != GUEST || (!guest.awaiting_reply && !guest.user_stopped) ||
        (writing && !guest.awaiting_reply && !guest.snapshot_ready)) return -LINUX_EPROTO;
    const struct knix_bytes bytes = writing ? input : out;
    if (offset < 0 || offset > guest.ram.len || bytes.len < 0 || bytes.len > guest.ram.len - offset)
        return -LINUX_EINVAL;
    if (bytes.len && writing) memcpy(guest.ram.data + offset, bytes.data, (size_t)bytes.len);
    if (bytes.len && !writing) memcpy(bytes.data, guest.ram.data + offset, (size_t)bytes.len);
    return 0;
}

// The first 16 words follow Linux x86-64 sigcontext, through RSP.
static const WHV_REGISTER_NAME context_registers[] = {
    WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterR10, WHvX64RegisterR11,
    WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
    WHvX64RegisterRdi, WHvX64RegisterRsi, WHvX64RegisterRbp, WHvX64RegisterRbx,
    WHvX64RegisterRdx, WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRsp,
};
_Static_assert(ARRAYSIZE(context_registers) == GP_WORDS + 1, "context layout includes RSP");

static int32_t capture_stopped_float_state(void) {
    // Faults and preemption bypass SYSCALL. Run only the supervisor FXSAVE and port exit.
    static const WHV_REGISTER_NAME names[] = {WHvX64RegisterRip, WHvX64RegisterRflags, WHvX64RegisterCs, WHvX64RegisterSs};
    const WHV_REGISTER_VALUE values[] = {
        {.Reg64 = guest.context_save}, {.Reg64 = 2}, {.Segment = supervisor_code}, {.Segment = supervisor_data},
    };
    if (FAILED(WHvSetVirtualProcessorRegisters(guest.partition, 0, names, ARRAYSIZE(names), values))) return -LINUX_EIO;
    WHV_RUN_VP_EXIT_CONTEXT exit = {0};
    const int32_t run = run_vcpu(guest.deadline, 0, &exit);
    if (run < 0) return run;
    if (!at_syscall_port(&exit)) return -LINUX_EPROTO;
    guest.snapshot_ready = true;
    return 0;
}

int32_t knix_partition_get_context(int32_t pid, struct knix_words regs, struct knix_bytes float_state) {
    if (pid != GUEST || (!guest.awaiting_reply && !guest.user_stopped) || regs.len != CONTEXT_WORDS ||
        float_state.len != FXSAVE_BYTES)
        return -LINUX_EPROTO;
    WHV_REGISTER_VALUE values[ARRAYSIZE(context_registers)];
    if (FAILED(WHvGetVirtualProcessorRegisters(guest.partition, 0, context_registers, ARRAYSIZE(values), values)))
        return -LINUX_EIO;
    for (size_t i = 0; i < ARRAYSIZE(values); ++i) regs.data[i] = values[i].Reg64;
    regs.data[16] = guest.return_ip;
    regs.data[17] = guest.return_flags;
    static const WHV_REGISTER_NAME bases[] = {WHvX64RegisterFs, WHvX64RegisterGs};
    WHV_REGISTER_VALUE segments[ARRAYSIZE(bases)];
    if (FAILED(WHvGetVirtualProcessorRegisters(guest.partition, 0, bases, ARRAYSIZE(bases), segments)))
        return -LINUX_EIO;
    regs.data[18] = segments[0].Segment.Base;
    regs.data[19] = segments[1].Segment.Base;
    if (guest.user_stopped && !guest.snapshot_ready) {
        const int32_t result = capture_stopped_float_state();
        if (result < 0) return result;
    }
    memcpy(float_state.data, guest.ram.data + guest.context_offset, FXSAVE_BYTES);
    return 0;
}

int32_t knix_partition_enter_context(int32_t pid, struct knix_words regs, struct knix_bytes float_state) {
    if (pid != GUEST || (!guest.awaiting_reply && !guest.snapshot_ready) || regs.len != CONTEXT_WORDS ||
        float_state.len != FXSAVE_BYTES || regs.data[15] >= user_end || regs.data[16] >= user_end ||
        regs.data[18] >= user_end || regs.data[19] >= user_end)
        return -LINUX_EPROTO;
    const uint64_t frame[] = {regs.data[16], 0x23, (regs.data[17] & 0x240fd5) | 2, regs.data[15], 0x1b};
    memcpy(guest.ram.data + guest.context_offset, float_state.data, FXSAVE_BYTES);
    memcpy(guest.ram.data + guest.context_offset + FXSAVE_BYTES, frame, sizeof(frame));
    WHV_REGISTER_VALUE values[GP_WORDS] = {0};
    for (size_t i = 0; i < GP_WORDS; ++i) values[i].Reg64 = regs.data[i];
    static const WHV_REGISTER_NAME resume[] = {WHvX64RegisterRip, WHvX64RegisterRflags, WHvX64RegisterFs, WHvX64RegisterGs};
    WHV_REGISTER_VALUE entry[] = {
        {.Reg64 = guest.context_restore}, {.Reg64 = 2}, {.Segment = user_data}, {.Segment = user_data},
    };
    entry[2].Segment.Base = regs.data[18];
    entry[3].Segment.Base = regs.data[19];
    if (FAILED(WHvSetVirtualProcessorRegisters(guest.partition, 0, context_registers, GP_WORDS, values)) ||
        FAILED(WHvSetVirtualProcessorRegisters(guest.partition, 0, resume, ARRAYSIZE(resume), entry)))
        return -LINUX_EIO;
    guest.awaiting_reply = false;
    guest.user_stopped = false;
    guest.snapshot_ready = false;
    guest.pages_changed = false;
    return 0;
}

int32_t knix_native_set_fs(int32_t pid, uint64_t address) {
    if (!guest.partition || !guest.awaiting_reply || pid != GUEST || address >= user_end) return -LINUX_EINVAL;
    const WHV_REGISTER_NAME name = WHvX64RegisterFs;
    WHV_REGISTER_VALUE value = {.Segment = user_data};
    value.Segment.Base = address;
    return SUCCEEDED(WHvSetVirtualProcessorRegisters(guest.partition, 0, &name, 1, &value)) ? 0 : -LINUX_EIO;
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
