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
static const uint8_t k_str24[13] = "--rlimit-nice";
static const uint8_t k_str25[15] = "--rlimit-rtprio";
static const uint8_t k_str26[11] = "--mem-limit";
static const uint8_t k_str27[9] = "--max-fds";
static const uint8_t k_str28[11] = "--max-procs";
static const uint8_t k_str29[9] = "--timeout";
static const uint8_t k_str30[14] = "--output-limit";
static int dispatch(Grant *grant_g, sl_u8 option_g, sl_u8 text_g_3) {
sl_u8 t166;
sl_u8 t167;
k_u32 t169;
sl_u8 t170;
sl_u8 t171;
k_u32 t173;
sl_u8 t174;
sl_u8 t175;
k_u32 t177;
sl_u8 t178;
sl_u8 t179;
k_u32 t181;
sl_u8 t182;
sl_u8 t183;
k_u32 t185;
sl_u8 t186;
sl_u8 t187;
k_u32 t189;
sl_u8 t190;
sl_u8 t191;
k_u32 t193;
k_u32 value_g_3;
k_u32 value_g_4;
k_u32 value_g_5;
k_u32 value_g_6;
k_u32 value_g_7;
k_u32 value_g_8;
k_u32 value_g_9;
t166 = option_g;
t167.data = ((uint8_t *)k_str24); t167.len = 13;
uint8_t t168 = t166.len == t167.len;
if (t168) {
t168 = k_memeq(t166.data, t167.data, (size_t)((t166.len) * 1));
}
if (t168) {
uint8_t ok_g;
t169 = knix_limit_calls_parse_bounded_u32_g16(text_g_3.data, text_g_3.len, 0, 40, &ok_g);
value_g_3 = t169;
if ((uint8_t)(!ok_g)) {
goto L163;
goto L165;
}
(*grant_g).nice_g = value_g_3;
goto L165;
}
t170 = option_g;
t171.data = ((uint8_t *)k_str25); t171.len = 15;
uint8_t t172 = t170.len == t171.len;
if (t172) {
t172 = k_memeq(t170.data, t171.data, (size_t)((t170.len) * 1));
}
if (t172) {
uint8_t ok_g_2;
t173 = knix_limit_calls_parse_bounded_u32_g16(text_g_3.data, text_g_3.len, 0, 99, &ok_g_2);
value_g_4 = t173;
if ((uint8_t)(!ok_g_2)) {
goto L163;
goto L165;
}
(*grant_g).realtime_g = value_g_4;
goto L165;
}
t174 = option_g;
t175.data = ((uint8_t *)k_str26); t175.len = 11;
uint8_t t176 = t174.len == t175.len;
if (t176) {
t176 = k_memeq(t174.data, t175.data, (size_t)((t174.len) * 1));
}
if (t176) {
uint8_t ok_g_3;
t177 = knix_limit_calls_parse_bounded_u32_g16(text_g_3.data, text_g_3.len, 1, 256, &ok_g_3);
value_g_5 = t177;
if ((uint8_t)(!ok_g_3)) {
goto L163;
goto L165;
}
(*grant_g).mem_limit_mb_g = value_g_5;
goto L165;
}
t178 = option_g;
t179.data = ((uint8_t *)k_str27); t179.len = 9;
uint8_t t180 = t178.len == t179.len;
if (t180) {
t180 = k_memeq(t178.data, t179.data, (size_t)((t178.len) * 1));
}
if (t180) {
uint8_t ok_g_4;
t181 = knix_limit_calls_parse_bounded_u32_g16(text_g_3.data, text_g_3.len, 8, 256, &ok_g_4);
value_g_6 = t181;
if ((uint8_t)(!ok_g_4)) {
goto L163;
goto L165;
}
(*grant_g).max_fds_g = value_g_6;
goto L165;
}
t182 = option_g;
t183.data = ((uint8_t *)k_str28); t183.len = 11;
uint8_t t184 = t182.len == t183.len;
if (t184) {
t184 = k_memeq(t182.data, t183.data, (size_t)((t182.len) * 1));
}
if (t184) {
uint8_t ok_g_5;
t185 = knix_limit_calls_parse_bounded_u32_g16(text_g_3.data, text_g_3.len, 1, 16, &ok_g_5);
value_g_7 = t185;
if ((uint8_t)(!ok_g_5)) {
goto L163;
goto L165;
}
(*grant_g).max_procs_g = value_g_7;
goto L165;
}
t186 = option_g;
t187.data = ((uint8_t *)k_str29); t187.len = 9;
uint8_t t188 = t186.len == t187.len;
if (t188) {
t188 = k_memeq(t186.data, t187.data, (size_t)((t186.len) * 1));
}
if (t188) {
uint8_t ok_g_6;
t189 = knix_limit_calls_parse_bounded_u32_g16(text_g_3.data, text_g_3.len, 100, 259290000, &ok_g_6);
value_g_8 = t189;
if ((uint8_t)(!ok_g_6)) {
goto L163;
goto L165;
}
(*grant_g).timeout_ms_g = value_g_8;
goto L165;
}
t190 = option_g;
t191.data = ((uint8_t *)k_str30); t191.len = 14;
uint8_t t192 = t190.len == t191.len;
if (t192) {
t192 = k_memeq(t190.data, t191.data, (size_t)((t190.len) * 1));
}
if (t192) {
uint8_t ok_g_7;
t193 = knix_limit_calls_parse_bounded_u32_g16(text_g_3.data, text_g_3.len, 1, 64, &ok_g_7);
value_g_9 = t193;
if ((uint8_t)(!ok_g_7)) {
goto L163;
goto L165;
}
(*grant_g).output_limit_mb_g = value_g_9;
goto L165;
}
goto L163;
goto L165;
L165: return 1;
L163: return 0;
}
