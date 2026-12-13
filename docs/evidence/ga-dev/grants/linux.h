typedef uint32_t k_u32;
typedef struct knix_limit_calls_SchedulingGrant_g16 {
    uint32_t nice_g;
    uint32_t realtime_g;
    uint8_t deadline_g;
    uint32_t mem_limit_mb_g;
    uint32_t max_fds_g;
    uint32_t max_procs_g;
    uint32_t timeout_ms_g;
    uint32_t output_limit_mb_g;
} Grant;
typedef struct { uint8_t *data; int64_t len; } sl_u8;
static uint32_t k_ld32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t k_ld64(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static int k_memeq_long(const uint8_t *p, const uint8_t *q, size_t n) {
    if (n > 256) return memcmp(p, q, n) == 0;
    for (size_t i = 0; i + 16 < n; i += 16)
        if ((k_ld64(p + i) ^ k_ld64(q + i)) | (k_ld64(p + i + 8) ^ k_ld64(q + i + 8)))
            return 0;
    return ((k_ld64(p + n - 16) ^ k_ld64(q + n - 16)) |
            (k_ld64(p + n - 8) ^ k_ld64(q + n - 8))) == 0;
}
static int k_memeq(const void *a, const void *b, size_t n) {
    const uint8_t *p = (const uint8_t *)a, *q = (const uint8_t *)b;
    if (n >= 8 && n <= 16)
        return ((k_ld64(p) ^ k_ld64(q)) | (k_ld64(p + n - 8) ^ k_ld64(q + n - 8))) == 0;
    if (n >= 4 && n < 8)
        return ((k_ld32(p) ^ k_ld32(q)) | (k_ld32(p + n - 4) ^ k_ld32(q + n - 4))) == 0;
    if (n < 4)
        return n == 0 || ((p[0] ^ q[0]) | (p[n >> 1] ^ q[n >> 1]) | (p[n - 1] ^ q[n - 1])) == 0;
    return k_memeq_long(p, q, n);
}
static const uint8_t k_str26[13] = "--rlimit-nice";
static const uint8_t k_str27[15] = "--rlimit-rtprio";
static const uint8_t k_str28[11] = "--mem-limit";
static const uint8_t k_str29[9] = "--max-fds";
static const uint8_t k_str30[11] = "--max-procs";
static const uint8_t k_str31[9] = "--timeout";
static const uint8_t k_str32[14] = "--output-limit";
static int dispatch(Grant *grant_g, sl_u8 option_g, sl_u8 text_g_2) {
sl_u8 t163;
sl_u8 t164;
k_u32 t166;
sl_u8 t167;
sl_u8 t168;
k_u32 t170;
sl_u8 t171;
sl_u8 t172;
k_u32 t174;
sl_u8 t175;
sl_u8 t176;
k_u32 t178;
sl_u8 t179;
sl_u8 t180;
k_u32 t182;
sl_u8 t183;
sl_u8 t184;
k_u32 t186;
sl_u8 t187;
sl_u8 t188;
k_u32 t190;
k_u32 value_g;
k_u32 value_g_2;
k_u32 value_g_3;
k_u32 value_g_4;
k_u32 value_g_5;
k_u32 value_g_6;
k_u32 value_g_7;
t163 = option_g;
t164.data = ((uint8_t *)k_str26); t164.len = 13;
uint8_t t165 = t163.len == t164.len;
if (t165) {
t165 = k_memeq(t163.data, t164.data, (size_t)((t163.len) * 1));
}
if (t165) {
uint8_t ok_g;
t166 = knix_limit_calls_parse_bounded_u32_g16(text_g_2.data, text_g_2.len, 0, 40, &ok_g);
value_g = t166;
if ((uint8_t)(!ok_g)) {
goto L160;
goto L162;
}
(*grant_g).nice_g = value_g;
goto L162;
}
t167 = option_g;
t168.data = ((uint8_t *)k_str27); t168.len = 15;
uint8_t t169 = t167.len == t168.len;
if (t169) {
t169 = k_memeq(t167.data, t168.data, (size_t)((t167.len) * 1));
}
if (t169) {
uint8_t ok_g_2;
t170 = knix_limit_calls_parse_bounded_u32_g16(text_g_2.data, text_g_2.len, 0, 99, &ok_g_2);
value_g_2 = t170;
if ((uint8_t)(!ok_g_2)) {
goto L160;
goto L162;
}
(*grant_g).realtime_g = value_g_2;
goto L162;
}
t171 = option_g;
t172.data = ((uint8_t *)k_str28); t172.len = 11;
uint8_t t173 = t171.len == t172.len;
if (t173) {
t173 = k_memeq(t171.data, t172.data, (size_t)((t171.len) * 1));
}
if (t173) {
uint8_t ok_g_3;
t174 = knix_limit_calls_parse_bounded_u32_g16(text_g_2.data, text_g_2.len, 1, 256, &ok_g_3);
value_g_3 = t174;
if ((uint8_t)(!ok_g_3)) {
goto L160;
goto L162;
}
(*grant_g).mem_limit_mb_g = value_g_3;
goto L162;
}
t175 = option_g;
t176.data = ((uint8_t *)k_str29); t176.len = 9;
uint8_t t177 = t175.len == t176.len;
if (t177) {
t177 = k_memeq(t175.data, t176.data, (size_t)((t175.len) * 1));
}
if (t177) {
uint8_t ok_g_4;
t178 = knix_limit_calls_parse_bounded_u32_g16(text_g_2.data, text_g_2.len, 8, 256, &ok_g_4);
value_g_4 = t178;
if ((uint8_t)(!ok_g_4)) {
goto L160;
goto L162;
}
(*grant_g).max_fds_g = value_g_4;
goto L162;
}
t179 = option_g;
t180.data = ((uint8_t *)k_str30); t180.len = 11;
uint8_t t181 = t179.len == t180.len;
if (t181) {
t181 = k_memeq(t179.data, t180.data, (size_t)((t179.len) * 1));
}
if (t181) {
uint8_t ok_g_5;
t182 = knix_limit_calls_parse_bounded_u32_g16(text_g_2.data, text_g_2.len, 1, 16, &ok_g_5);
value_g_5 = t182;
if ((uint8_t)(!ok_g_5)) {
goto L160;
goto L162;
}
(*grant_g).max_procs_g = value_g_5;
goto L162;
}
t183 = option_g;
t184.data = ((uint8_t *)k_str31); t184.len = 9;
uint8_t t185 = t183.len == t184.len;
if (t185) {
t185 = k_memeq(t183.data, t184.data, (size_t)((t183.len) * 1));
}
if (t185) {
uint8_t ok_g_6;
t186 = knix_limit_calls_parse_bounded_u32_g16(text_g_2.data, text_g_2.len, 100, 259290000, &ok_g_6);
value_g_6 = t186;
if ((uint8_t)(!ok_g_6)) {
goto L160;
goto L162;
}
(*grant_g).timeout_ms_g = value_g_6;
goto L162;
}
t187 = option_g;
t188.data = ((uint8_t *)k_str32); t188.len = 14;
uint8_t t189 = t187.len == t188.len;
if (t189) {
t189 = k_memeq(t187.data, t188.data, (size_t)((t187.len) * 1));
}
if (t189) {
uint8_t ok_g_7;
t190 = knix_limit_calls_parse_bounded_u32_g16(text_g_2.data, text_g_2.len, 1, 64, &ok_g_7);
value_g_7 = t190;
if ((uint8_t)(!ok_g_7)) {
goto L160;
goto L162;
}
(*grant_g).output_limit_mb_g = value_g_7;
goto L162;
}
goto L160;
goto L162;
L162: return 1;
L160: return 0;
}
