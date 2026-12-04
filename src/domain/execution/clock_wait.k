namespace knix_execution;

enum GuestClock { Monotonic, Realtime, Boottime }

struct ClockWait {
    deadline_ns: i64 = -1,
    clock: GuestClock = .Monotonic,
    remainder: u64 = 0,
}
