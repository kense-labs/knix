import domain.execution.signal_mask;
import shim.linux_stat;
import shim.linux_x86_64.signal_frame;

namespace knix_x64_signal_fd;

let RECORD_SIZE: i64 = 128;

fn write_record(record: u8[:], signal: knix_execution::PendingSignal) {
    knix_stat::put_field(record, 0, signal.number as u64, 4);
    knix_stat::put_field(record, 4, signal.errno, 4);
    knix_stat::put_field(record, 8, signal.code, 4);
    let code = signal.code as! i32;
    let number = signal.number;
    let fault = number == 4 || number == 5 || number == 7 || number == 8 || number == 11;
    let structured = code > 0 && code < 128 && knix_x64_signal_frame::known_info(number as u64, code);
    let sender = (signal.sender as! u32) as u64;
    let address = sender | ((signal.uid as u64) << 32);
    if signal.code == knix_execution::SI_TIMER {
        knix_stat::put_field(record, 24, sender, 4);
        knix_stat::put_field(record, 32, if signal.posix_timer { signal.status } else { signal.uid }, 4);
    } else if structured && fault {
        knix_stat::put_field(record, 72, address, 8);
        if number == 7 && (code == 4 || code == 5) { knix_stat::put_field(record, 80, signal.value, 2); }
    } else if structured && number == 31 {
        knix_stat::put_field(record, 84, signal.value, 4);
        knix_stat::put_field(record, 88, address, 8);
        knix_stat::put_field(record, 96, signal.value >> 32, 4);
    } else if code == -5 || (code > 0 && code <= 6 && number != (knix_execution::SIG_CHILD as i32)) {
        knix_stat::put_field(record, 20, signal.value, 4);
        knix_stat::put_field(record, 28, sender, 4);
    } else {
        knix_stat::put_field(record, 12, sender, 4);
        knix_stat::put_field(record, 16, signal.uid, 4);
        if structured {
            knix_stat::put_field(record, 40, signal.value, 4);
            knix_stat::put_field(record, 56, signal.extra[0], 8);
            knix_stat::put_field(record, 64, signal.extra[1], 8);
        }
    }
    if code < 0 && code != -5 {
        knix_stat::put_field(record, 44, signal.value, 4);
        knix_stat::put_field(record, 48, signal.value, 8);
    }
}
