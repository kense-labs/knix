// Exercise the production Darwin loader without starting guest threads.
import knix_core;
import knix_core.application.darwin_run;
import knix_core.application.darwin_text;
import knix_core.application.darwin_fs;
import knix_core.platform.darwin_file;
import os;
import std;

fn main() {
    assert(knix_darwin_run::terminal_join(41,41,0));
    assert(knix_darwin_run::terminal_join(42,41,41));
    assert(!knix_darwin_run::terminal_join(42,41,0));
    assert(!knix_darwin_run::terminal_join(42,0,0));
    assert(!knix_darwin_run::terminal_join(-1,41,41));
    assert(knix_darwin_run::terminal_target(41,41,0));
    assert(knix_darwin_run::terminal_target(42,41,42));
    assert(!knix_darwin_run::terminal_target(42,41,0));
    assert(!knix_darwin_run::terminal_target(0,41,0));
    assert(!knix_darwin_run::terminal_target(-1,41,42));
    assert(!knix_darwin_run::needs_wide_image(1048576,true));
    assert(knix_darwin_run::needs_wide_image(1048577,true));
    assert(!knix_darwin_run::needs_wide_image(67108864,false));
    assert(knix_darwin_run::needs_wide_image(67108865,false));
    assert(knix_darwin_fs::shared_range(0,2457600,2457600));
    assert(!knix_darwin_fs::shared_range(1,2457600,2457600));
    assert(!knix_darwin_fs::shared_range(0xffffffffffffffff,1,2457600));
    // libgcc __clear_cache reads CTR_EL0 into X2. Other MRS must survive.
    var code: u8[8] = [0x22,0x00,0x3b,0xd5,0x40,0xd0,0x3b,0xd5];
    knix_darwin_text::lower_optional_cpu_ops(code[..]);
    assert(code[0] == 2 && code[1] == 0 && code[2] == 0xa6 && code[3] == 0x52);
    assert(code[4] == 0x40 && code[5] == 0xd0 && code[6] == 0x3b && code[7] == 0xd5);
    // ELF64 section table with a NULL section and two RELA entries.
    var rela: u8[240] = [0; 240];
    rela[40] = 64; rela[58] = 64; rela[60] = 2;
    rela[132] = 4; rela[136] = 2; rela[152] = 192;
    rela[160] = 48; rela[184] = 24;
    rela[224] = 8; rela[225] = 4;
    assert(knix_darwin_run::fixed_ifunc_table(rela[..]));
    assert(!knix_darwin_run::fixed_ifunc_table(rela[..239]));
    assert(!knix_darwin_run::fixed_ifunc_table(rela[..63]));
    rela[136] = 0;
    assert(!knix_darwin_run::fixed_ifunc_table(rela[..]));
    rela[136] = 2; rela[225] = 0;
    assert(!knix_darwin_run::fixed_ifunc_table(rela[..]));
    rela[225] = 4; rela[159] = 255;
    assert(!knix_darwin_run::fixed_ifunc_table(rela[..]));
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
