import knix_core from "./src";
import kcli from "../kcli";
import knix_core.adapters.snp_verify;
import knix_core.platform.linux_file;

fn main() {
    let read = fn(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
        return knix_linux_file::read_image_path(path, limit, image);
    };
    exit(knix_snp_verify_cli::run(read));
}
