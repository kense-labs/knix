"""Extract scalar output accounting. Keep actual branches and the Windows record writer."""
import re


def one(pattern, text):
    found, = re.findall(pattern, text, re.M | re.S)
    return found


def extract(source, windows):
    code = [one(r"^static uint64_t k_sub_u64\([^\n]+", source)]
    if windows:
        code.append(one(r"^static uint64_t k_add_u64\([^\n]+", source))
        code.append(one(r"^static k_u64 knix_windows_admission_worker_output_record_g22\([^\n]+\) \{.*?^\}", source))
        write = one(r"^static k_i64 knix_windows_run_write_guest_stream_g16\([^\n]+\) \{.*?^\}", source)
        code.append(write)
    else:
        block = one(r"^ +if \(k_eq_knix_resources_ResourceKind_g14\(&description_g.kind_g, &t586\)\) \{\n"
                    r"(.*?)^ +\}\n +t595.tag = knix_resources_ResourceKind_g14_HostRoFile_g_k;", source)
        block = "\n".join(line.strip() for line in block.splitlines())
        call = one(r"^t593 = knix_io_write_stream_g7\([^\n]+", block)
        if not call.endswith(", t592[2], count_g, buffer_g.data, buffer_g.len, deadline_g, k_sp + 0);"):
            raise ValueError("unexpected write arguments")
        block = block.replace(call, "t593 = relay(count_g);")
        code.append("""static k_i64 stream(r_u64 output_left_g, k_u64 length) {
k_u64 args[4] = {0, 0, 0, length};
struct { k_u64 *data; } frame_g = {args};
k_i64 t588, t589, t593, t594, result_g;
k_u64 a_g_2, b_g, count_g;
""" + block + "\n}")
    return "\n".join(code) + "\n"


def without_stack(block):
    return block.replace("K_STACK(k_sp + 0)->top = t60;", "").replace("t60 = (uint8_t *)raw_g;", "")


def vectors(source, windows):
    """One decoded iovec. Instrument the loop back edge, retain break and return."""
    helpers = [one(r"^static uint64_t k_sub_u64\([^\n]+", source),
               one(r"^static int64_t k_add_i64\([^\n]+\) \{.*?^\}", source)]
    if windows:
        helpers.append(one(r"^static uint64_t k_add_u64\([^\n]+", source))
        body = one(r"^static k_i64 knix_windows_run_write_guest_vectors_g16\([^\n]+\) \{(.*?)^\}", source)
        decl = one(r"^    (k_i64 result_g;.*?k_u64 size_g_3;)", body)
        step = one(r"^        (memory_g_2 = memory_g;.*?return t32;)", body)
        copy = one(r"^ +(\{\n +used_g_4 = 0;.*?L19:;\n +\})", step)
        step = step.replace(copy, "payload(destination_g_2, size_g_3);")
        step = step.replace("K_STACK(k_sp + 0)->top = spans_g.base;", "")
        edge = "\n    }\n    L4:;"
        params = """
    k_i64 t31, t32;
    struct { k_u64 address_g, size_g; } span_g = {0, length};
    void *memory_g = 0;
    r_u64 used_g = quota;
    k_u64 output_g = 0, output_limit_g = limit;
"""
    else:
        body = one(r"^static K_NOINLINE k_i64 knix_io_write_vectors_g7\([^\n]+\) \{(.*?)^\}", source)
        decl = one(r"^    (k_i64 t39;.*?k_i64 written_g;)", body)
        step = one(r"^        len_g = t38;\n(.*?return t58;)", body)
        relay = one(r"^        (pid_g_2 = pid_g;.*?\n        \})\n        L41:;", step)
        if "length_g = want_g;" not in relay or "knix_linux_stream_relay_g17" not in relay:
            raise ValueError("unexpected relay")
        step = without_stack(step)
        step = step.replace(relay, "written_g = relay(want_g);")
        edge = "\n    }\n    L25:;"
        params = """
    k_i64 t57, t58;
    r_u64 output_left_g = quota;
    k_u64 len_g = length;
"""
    if body.count("total_g = 0;") != 1 or step.count(edge) != 1:
        raise ValueError("vector loop changed")
    step = step.replace(edge, "\n        advance = 1;" + edge.removeprefix("\n    }"))
    return "\n".join(helpers) + """
static k_i64 step(k_i64 total_g, r_u64 quota, k_u64 limit, k_u64 length, k_u64 fd_g) {
""" + params + decl + "\n" + "\n".join(line.rstrip() for line in step.splitlines()) + "\n}\n"


def table(source, windows):
    """Select one reachable row, retaining generated count, size and decoding logic."""
    helpers = [one(r"^static int64_t k_" + op + r"_i64\([^\n]+\) \{.*?^\}", source)
               for op in ("add", "mul")]
    helpers += [one(r"^static uint64_t k_" + op + r"_u64\([^\n]+", source)
                for op in ("shl", "add", "mul")]
    helpers.append(one(r"^static k_u64 knix_elf_le64_g8\([^\n]+\) \{.*?^\}", source))
    if windows:
        body = one(r"^static k_i64 knix_windows_io_load_vectors_g15\([^\n]+\) \{(.*?)^\}", source)
        decl = one(r"^    (k_i64 t0;.*?knix_windows_io_WriteSpan_g15 t30;)", body)
        guard = one(r"^    (if \(.*?return t4;\n    \})", body)
        row = one(r"^        (start_g = k_mul_i64.*?t30 = t23;)", body)
        code = decl + "\n" + guard + """
    vectors_g.base = raw.e;
    vectors_g.len = bytes_g;
    CHECK(i_g < bytes_g / 16, "selected row");
    """ + row + """
    base = t30.address_g;
    length = t30.size_g;
"""
        code = code.replace("K_STACK(k_sp + 0)->top = t42;", "").replace("t42 = vectors_g.base;", "")
    else:
        body = one(r"^static K_NOINLINE k_i64 knix_io_write_vectors_g7\([^\n]+\) \{(.*?)^\}", source)
        decl = one(r"^    (k_i64 count_g;.*?k_u64 t38;)", body)
        guard = one(r"^    (count_g = \(k_i64\)\(iovcnt_raw_g\);.*?t14 = count_g;)", body)
        storage = one(r"^    (a16384_u8 \*raw_g = .*?memset\(.*?;)", guard)
        guard = guard.replace(storage, "a16_u8 *raw_g = &raw;")
        validation = one(r"^    for \(k_i64 i_g = 0; i_g < t14; i_g\+\+\) \{(.*?)^    \}\n    total_g = 0;", body)
        row = one(r"^    t24 = count_g;\n    for \(k_i64 i_g_2 = 0; i_g_2 < t24; i_g_2\+\+\) \{(.*?len_g = t38;)", body)
        code = without_stack(decl + "\n" + guard + """
    CHECK(i_g < t14, "selected row");
""" + validation + """
    k_i64 i_g_2 = i_g;
""" + row + """
    base = base_g;
    length = len_g;
""")
    return "\n".join(helpers) + """
static k_i64 decode(k_u64 address_g, k_u64 count_g_input, k_i64 i_g, k_i64 prior) {
#ifdef WIN_MODEL
    k_u64 count_g = count_g_input;
#else
    k_u64 iovcnt_raw_g = count_g_input, iov_addr_g = address_g;
#endif
    """ + "\n".join(line.rstrip() for line in code.splitlines()) + """
    decoded = 1;
    return 0;
}
"""
