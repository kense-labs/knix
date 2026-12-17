// Exercise the production Darwin loader without starting guest threads.
import knix_core from "../src";
import knix_core.application.darwin_run;
import knix_core.platform.darwin_file;
import os;
import std;

fn main() {
    let argv = args();
    if argv.len != 2 { write_stderr("usage: darwin-image-plan PROGRAM\n"); exit(2); }
    var image: u8[>..] = [];
    let start = clock_ns();
    if !knix_darwin_file::read_image(argv[1],knix_darwin_run::PROGRAM_LIMIT,image) { exit(1); }
    write_stdout(str("ELF bytes=",image.len," read_ns=",clock_ns()-start,"\n"));
    let size = image.len;
    for i in 3 {
        var loaded = knix_darwin_run::LoadedImage {};
        let begin = clock_ns();
        let ok = if i == 2 { knix_darwin_run::load_owned_elf(image,loaded) }
                 else { knix_darwin_run::load_elf_into_process(image[..],loaded) };
        if !ok || (i == 2 && image.len != 0) || loaded.text_end <= loaded.text_start { exit(1); }
        let elapsed = clock_ns()-begin;
        write_stdout(str("PERF pass=",i+1," load_ns=",elapsed," text=",loaded.text_end-loaded.text_start,
                         " sites=",loaded.wide.count,"\n"));
        knix_darwin_run::unmap_loaded_image(loaded);
    }
    // A rejected candidate must release the same reusable input buffer.
    var rejected = knix_darwin_run::LoadedImage {};
    image.resize(size,0);
    if knix_darwin_run::load_owned_elf(image,rejected) || image.len != 0 || rejected.reserve_len != 0 { exit(1); }
    write_stdout("PASS Darwin ELF scratch reuse after load and rejection\n");
}
