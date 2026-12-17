import knix_core from "./src";
import net;
import kcli from "../kcli";
import knix_core.adapters.darwin_cli;
import knix_core.platform.darwin_file;
import knix_core.application.inspect;

fn main() {
    let read = fn(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
        return knix_darwin_file::read_image(path, limit, image);
    };
    let inspect = fn(path: const u8[:], limit: i64, structured: bool) -> i64 {
        var size: i64 = 0;
        let fd = knix_darwin_file::open_image(path, limit, size);
        if fd < 0 { return knix_inspect::read_failed(structured); }
        defer knix_darwin_file::close_file(fd);
        let range = fn[fd: i32, size: i64](offset: i64, out: u8[:]) -> bool {
            return knix_darwin_file::read_range(fd, size, offset, out);
        };
        return knix_inspect::inspect_reader(size, range, structured, limit);
    };
    let resolve = fn(name: const u8[:], ips: u8[>..]&) -> bool { return net::resolve(name, ips); };
    exit(knix_darwin_cli::darwin_cli(read, inspect, resolve));
}
