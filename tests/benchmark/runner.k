import std;
import os;
import json;

let WARMUP_PAIRS: i64 = 5;
let BLOCK_SIZE: i64 = 4096;
let INPUT_BYTES: i64 = 64 * BLOCK_SIZE;

struct Workload {
    name: const u8[:],
    checksum: const u8[:],
    needs_file: bool = false,
    repetitions: i64 = 1,
}

let WORKLOADS = [
    Workload { "startup", "" },
    Workload { "compute", "\x7d\x0c\x95\x5a\xd2\x49\xb4\x49" },
    Workload { "compute-mem", "\xec\x18\xba\x5a\x1f\x91\x05\x9d" },
    Workload { "syscall-micro", "\xf5\xab\x65\x3f\xa6\xeb\x8c\xcd", true },
    Workload { "read-blocks", "\x25\x23\xf2\x11\x21\xfc\x23\xa5", true },
    Workload { "compute-mem-16x", "\xec\x18\xba\x5a\x1f\x91\x05\x9d", false, 16 },
    Workload { "read-stream", "\x25\xa3\x41\xbb\x05\x0e\x41\xd8", true },
    Workload { "read-blocks-16x", "\x25\x23\xf2\x11\x21\xfc\x23\xa5", true, 16 },
];

struct Workspace {
    input: const u8[:],
    stdout: const u8[:],
    stderr: const u8[:],
}

fn observe(command: const u8[:], checksum: const u8[:], files: Workspace) -> i64 {
    let start = clock_ns();
    // A zero child timeout uses blocking waitpid. A workload-wide timeout can bound the benchmark.
    let child = spawn(command, files.stdout, files.stderr, 0);
    if child < 0 { return -1; }
    let status = wait(child as u64);
    let elapsed = clock_ns() - start;
    child_close(child as u64);

    var observed: u8[>..] = [];
    if status != 0 || !read_file(files.stdout, observed) || observed[..] != checksum || elapsed <= 0 {
        write_stderr(str("Benchmark child exit ", status, ". Inspect ", files.stderr, "\n"));
        return -1;
    }
    return elapsed;
}

fn format_samples(report: u8[>..]&, samples: i64[:]) {
    var ordered: i64[>..] = [];
    ordered.append(samples);
    sort(ordered[..]);
    let low = ordered[(ordered.len - 1) / 2];
    let median = low + (ordered[ordered.len / 2] - low) / 2;
    let p95 = ordered[(ordered.len * 95 + 99) / 100 - 1];

    report.append(str("{\"median_ns\":", median, ",\"p95_ns\":", p95, ",\"samples_ns\":["));
    for time, index in samples {
        if index != 0 { report.push(','); }
        json::format_int(report, time);
    }
    report.append("]}");
}

fn measure(report: u8[>..]&, scenario: Workload, files: Workspace,
           controller: const u8[:], binary: const u8[:], count: i64) -> bool {
    var argv: u8[>..] = str(binary, "\x00", scenario.name, "\x00");
    var managed: u8[>..] = str(controller, "\x00run\x00");
    if scenario.needs_file {
        argv.append(files.input);
        argv.push(0);
        managed.append(str("--ro\x00", files.input, "\x00", files.input, "\x00"));
    }
    argv.push(0);
    managed.append("--\x00");
    managed.append(argv);

    var expected: u8[>..] = [];
    for _ in scenario.repetitions { expected.append(scenario.checksum); }
    var native_samples: i64[>..] = [];
    var knix_samples: i64[>..] = [];
    for pair in WARMUP_PAIRS + count {
        let native_first = pair % 2 == 0;
        let first = observe(if native_first { argv[..] } else { managed[..] }, expected[..], files);
        if first < 0 { return false; }
        let second = observe(if native_first { managed[..] } else { argv[..] }, expected[..], files);
        if second < 0 { return false; }
        if pair >= WARMUP_PAIRS {
            native_samples.push(if native_first { first } else { second });
            knix_samples.push(if native_first { second } else { first });
        }
    }
    json::format_key(report, scenario.name);
    report.append("{\"native\":");
    format_samples(report, native_samples[..]);
    report.append(",\"knix\":");
    format_samples(report, knix_samples[..]);
    report.push('}');
    return true;
}

fn run() -> i64 {
    let argv = args();
    if argv.len != 6 || (argv[4] != "bare-metal" && argv[4] != "virtual-machine") {
        write_stderr("Usage: knix-benchmark KNIX WORKLOAD EMPTY_SCRATCH_DIR bare-metal|virtual-machine SAMPLES\n");
        return 2;
    }
    let samples, valid = parse_int(argv[5]);
    if !valid || samples < 5 || samples > 500 {
        write_stderr("Expected 5 to 500 measurement pairs per workload\n");
        return 2;
    }
    var scratch: u8[>..] = [];
    var contents: u8[>..] = [];
    if !realpath(argv[3], scratch) || !list_dir(scratch, contents) || contents.len != 0 {
        write_stderr("Expected an empty scratch directory\n");
        return 2;
    }

    let input = str(scratch, "/input.bin");
    let stdout_path = str(scratch, "/stdout.bin");
    let stderr_path = str(scratch, "/stderr.log");
    let files = Workspace { input[..], stdout_path[..], stderr_path[..] };
    var data: u8[>..] = [];
    data.resize(INPUT_BYTES, 0);
    for i in data.len { data[i] = ((i * 31 + (i / BLOCK_SIZE) * 7) % 256) as u8; }
    if !write_file_atomic(files.input, data[..]) {
        write_stderr("Cannot write benchmark input\n");
        return 1;
    }

    let host = spawn("uname\x00-smr\x00\x00", files.stdout, files.stderr, 0);
    if host < 0 { return 1; }
    let host_status = wait(host as u64);
    child_close(host as u64);
    var system: u8[>..] = [];
    if host_status != 0 || !read_file(files.stdout, system) || !starts_with(system[..], "Linux ") {
        write_stderr("The benchmark requires a matching Linux host\n");
        return 1;
    }
    if system.len > 0 && system[system.len - 1] == 10 { system.resize(system.len - 1, 0); }

    var report: u8[>..] = [];
    report.append("{\"schema\":1,\"system\":");
    json::format_string(report, system[..]);
    report.append(",\"environment\":");
    json::format_string(report, argv[4]);
    report.append(str(",\"pairs\":", samples, ",\"warmup_pairs\":", WARMUP_PAIRS, ",\"workloads\":{"));
    for workload, index in WORKLOADS {
        if index != 0 { report.push(','); }
        if !measure(report, workload, files, argv[1], argv[2], samples) {
            write_stderr(str("Benchmark failed for ", workload.name, "\n"));
            return 1;
        }
    }
    report.append("}}\n");
    write_stdout(report[..]);
    return 0;
}

fn main() { exit(run()); }
