/*
 * RSA-2048 Fixed-Path & Verification Engine — Natiivi C-ydin (GCC/Clang -> x86_64 & ARM64)
 * Vakioaikainen 64-bittinen sanaketjulaskenta, 64B L1-välimuistikohdistus,
 * nanosekuntitason RDTSCP/CLOCK_MONOTONIC-mittaus ja säikeistetty soak-ajo.
 *
 * Kääntö:
 *   gcc -O3 -march=native -Wall -Wextra -pthread rsa2048_fast.c -o rsa2048_fast
 */

#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <x86intrin.h>
#endif

#define CACHE_LINE_BYTES 64
#define WORDS_1024 16
#define WORDS_2048 32

typedef uint64_t words1024_t[WORDS_1024];
typedef uint64_t words2048_t[WORDS_2048];

/* Kiinteät verifioidut RSA-2048-testivektorit (Tyhjiölaukaisin: m1 < m2) */
static const char *VEC_N_HEX =
    "c31f5a99f24de762bd23a4f3bd5e7953fb1415b2bc1206082ea1c8d03364338f"
    "e2f0d2d22247b009eb774c58a4740972b945c300bd107488b3e44ce0929ddb7e"
    "904ae1e04fb6fcce751c8fdc6864ea80c459347db05474734c02379be6754696"
    "0f3a0d19a0dd65f3243b350381f71b32359e6ca585ec72dac8a984847ebce0cd"
    "9645131e10191cee13228b7eea8ece0794f406a26d0e574c26a5d1562c0bcdd2"
    "197cb7701a317c0e734055e1f1314093710085c8a03a8681283ecd652208ff99"
    "ec76e7cbf6e02448f7555e08fe667825c875aa8561899ab6d9ca11001a66d6ab"
    "ac6506d8c3cbc68d6544e9d6f7882c0f190417c2fbd241af1dbeab5cbc0c8ee1";

static const char *VEC_E_HEX =
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000010001";

static const char *VEC_P_HEX =
    "e696bc2fdddc87b767e019d44a5b3539b5e88c83fa69cded224a58620d12696e"
    "288de28e31682b4971becefe11a17966916ae7e834d0bf938c6079db09508b8e"
    "ccc5d41770145ef19990c47426c3bcc8ef1e6097c996b8935b740a395536669e"
    "681ab795417fa6629d3b1381e7b841b9c10eefca66e987bda5571c3f7f050d1f";

static const char *VEC_Q_HEX =
    "d8a00f1be08ecbf7a1538348a7aec3cece9abf68af82fe358eddc8b6bfe60684"
    "3a21f595d0862a375a9ac43eef6d62678f48c5ea7f98e52a71b388cb81ce1bec"
    "a250397827db1fe9707c6a23891939f15e4e5b26732c7b9e183681569b29a2f9"
    "e09145fa323da78a51c7e5a5bf70513b15927a573db09995de49f437d65ee3ff";

static const char *VEC_DP_HEX =
    "99ef910c07799ca4a4d4e7896066493f10a08185eddb4a5cff6250648cc378dc"
    "d0780001db1be6a1ee2c6a7514820ed0994d9c29d9706e246b3750c21812cc47"
    "f58e2fcbc1c7e7a634557fc0e6cc0f30b8e937a4bd30406227506d2edf232518"
    "a4f9090bbc21228b7cd99e693faf33397597aa1f1ddad30298e971733631c213";

static const char *VEC_DQ_HEX =
    "0e2c6ad0a820afb7c41672c08e382117a6ecf9192062b1bf4f59b38841860b67"
    "1b669d6aeff9d74947e45872c5b7a278a4275ecbb90d87f0feff8033d08a6bc9"
    "4fd56fed2cae69a81c74077dcbba9acff01bb05b13ae156882ad0e495c5d9d0c"
    "3c6544eed9daaedb9dfe364861fe37526656ef2a461f07ed865dd05cd6e9de81";

static const char *VEC_QINV_HEX =
    "36830783c73b98c7acb411e957a1d55ca60415d0dd44ad25efd31aaf0a7b72e5"
    "9627e1ab1c2bdcea35ff590ae714d98ef68395da5a00d29c81389c44ac4d75db"
    "57dee9979274e0dc289a3a20969a2e2db1c51f2ea6913cdeb662bea4cb8665d3"
    "ed14550105c02aff69e8bcc60cce0290fe9c816cae41996202c4e491a8269610";

static const char *VEC_C_HEX =
    "20e912951924187930e2d84b4cce3455cbff8dabc2144a03c1a5c9dfb2730fac"
    "07cdfb951b74b2ccf51a43666380deb9528d67654b505735af6ee2b33d9e1449"
    "26189de3994b5c6815a9343a842db134ae905fe1134976246c22b5d445ce10a5"
    "945604a5554548487052859655d691b81d32e49eb9fafd64d0741d89f7d64d08"
    "15044691e6ad91b037b392fc13e4f6991f708057b68a59408bd4d37e9de1eed1"
    "48e286564e1c39e8a88ffd26d897d6f52a793846dfc2548c15b0c8eae99a442a"
    "2106f7c16aece9855091cac8a7218185b9912bd9241435759ed62578c1aca6ed"
    "41bb7e90ff56db16b0cc624727aeba50040fc3a261e4be0a3217a63e785578c7";

static const char *VEC_M_HEX =
    "2ddb02ba94e86f32a401c13be686336cd0c9a64d878bebe5723be9c5b8467ddb"
    "8b63e3283eca7531cc997f52ea6cddf82ed8dceac96b37089491019e7b9a3bf4"
    "e43da7f2cfa3a93aeb521d738e97cb752f0565317ca8bfb809428ec7a77a9535"
    "aeaaa8aea7be3d4113a00baf86c76f5d2c248faeaf168d2355888f6deb38819a"
    "462dd989b7f82b22df8122cd61f8ea0f87dacb7a26ce61215d04de356c220fdc"
    "d7890bd3b6dc96b8e147ed30f557ba69907042fd67aaa32db5548f05b072f7b9"
    "f9fce3d08ac70925694846c09e90e07eb5fbc58fb418abcd2f6e547e7fc02185"
    "2c2ba16b2c099a6a9c7dc227d91384525326f32ddc343e2f132dbfaa24973aa3";

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t read_cycles(void) {
#if defined(__x86_64__) || defined(_M_X64)
    unsigned int aux = 0;
    return __rdtscp(&aux);
#elif defined(__aarch64__)
    uint64_t v = 0;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
#else
    return now_ns();
#endif
}

static uint8_t hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') return (uint8_t)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (uint8_t)(ch - 'a' + 10);
    if (ch >= 'A' && ch <= 'F') return (uint8_t)(ch - 'A' + 10);
    return 0;
}

static void hex_to_words(const char *hex, uint64_t *out, size_t nwords) {
    size_t nbytes = nwords * 8;
    for (size_t w = 0; w < nwords; w++) {
        size_t be_idx = (nwords - 1 - w) * 8;
        uint64_t val = 0;
        for (size_t b = 0; b < 8; b++) {
            size_t pos = (be_idx + b) * 2;
            uint8_t byte = (uint8_t)((hex_nibble(hex[pos]) << 4) | hex_nibble(hex[pos + 1]));
            val = (val << 8) | byte;
        }
        (void)nbytes;
        out[w] = val;
    }
}

static inline uint64_t ct_eq_words(const uint64_t *a, const uint64_t *b, size_t n) {
    uint64_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= (a[i] ^ b[i]);
    return (((acc | (0ULL - acc)) >> 63) ^ 1ULL);
}

static inline void ct_select_words(uint64_t *out, const uint64_t *a, const uint64_t *b,
                                   uint64_t pick_b, size_t n) {
    uint64_t mb = 0ULL - pick_b;
    uint64_t ma = ~mb;
    for (size_t i = 0; i < n; i++) {
        out[i] = (a[i] & ma) | (b[i] & mb);
    }
}

/* Vakioaikainen 1024-bittinen erotus ja +p-täyttö ilman ehtohaaroja */
static inline uint64_t sub_mod_p_ct(uint64_t out[16], const uint64_t m1[16],
                                    const uint64_t m2[16], const uint64_t p[16]) {
    uint64_t diff[16];
    uint64_t borrow = 0;
    for (int i = 0; i < 16; i++) {
        uint64_t d1, d2;
        uint64_t b1 = __builtin_sub_overflow(m1[i], m2[i], &d1);
        uint64_t b2 = __builtin_sub_overflow(d1, borrow, &d2);
        diff[i] = d2;
        borrow = b1 | b2;
    }
    uint64_t mask = 0ULL - borrow;
    uint64_t carry = 0;
    for (int i = 0; i < 16; i++) {
        uint64_t s1, s2;
        uint64_t c1 = __builtin_add_overflow(diff[i], p[i] & mask, &s1);
        uint64_t c2 = __builtin_add_overflow(s1, carry, &s2);
        out[i] = s2;
        carry = c1 | c2;
    }
    return borrow;
}

static inline uint64_t mont_n0_inv(uint64_t n0) {
    uint64_t inv = 1;
    for (int i = 0; i < 6; i++) inv = inv * (2ULL - n0 * inv);
    return 0ULL - inv;
}

/* 1024-bittinen CIOS Montgomery-kertolasku (__uint128_t) */
static void mont_mul_1024(uint64_t out[16], const uint64_t a[16],
                          const uint64_t b[16], const uint64_t m[16], uint64_t n0_inv) {
    uint64_t t[18] = {0};
    for (int i = 0; i < 16; i++) {
        uint64_t carry = 0;
        unsigned __int128 ai = a[i];
        for (int j = 0; j < 16; j++) {
            unsigned __int128 prod = ai * b[j] + t[j] + carry;
            t[j] = (uint64_t)prod;
            carry = (uint64_t)(prod >> 64);
        }
        unsigned __int128 sum = (unsigned __int128)t[16] + carry;
        t[16] = (uint64_t)sum;
        t[17] = (uint64_t)(sum >> 64);

        uint64_t u = t[0] * n0_inv;
        unsigned __int128 c0 = (unsigned __int128)u * m[0] + t[0];
        carry = (uint64_t)(c0 >> 64);
        for (int j = 1; j < 16; j++) {
            unsigned __int128 prod = (unsigned __int128)u * m[j] + t[j] + carry;
            t[j - 1] = (uint64_t)prod;
            carry = (uint64_t)(prod >> 64);
        }
        sum = (unsigned __int128)t[16] + carry;
        t[15] = (uint64_t)sum;
        t[16] = t[17] + (uint64_t)(sum >> 64);
        t[17] = 0;
    }

    uint64_t d[16];
    uint64_t borrow = 0;
    for (int i = 0; i < 16; i++) {
        uint64_t d1, d2;
        uint64_t b1 = __builtin_sub_overflow(t[i], m[i], &d1);
        uint64_t b2 = __builtin_sub_overflow(d1, borrow, &d2);
        d[i] = d2;
        borrow = b1 | b2;
    }
    uint64_t t16_zero = ((t[16] | (0ULL - t[16])) >> 63) ^ 1ULL;
    uint64_t keep_t = 0ULL - (t16_zero & borrow);
    for (int i = 0; i < 16; i++) {
        out[i] = (t[i] & keep_t) | (d[i] & ~keep_t);
    }
}

/* Yleiskäyttöinen vakioaikainen mod_reduce (2*N tai N bittiä -> N sanaa) */
static void mod_reduce_words(uint64_t *out, const uint64_t *val, size_t val_words,
                             const uint64_t *m, size_t m_words) {
    uint64_t rem[32] = {0};
    uint64_t cand[32] = {0};
    for (int bit = (int)(val_words * 64) - 1; bit >= 0; bit--) {
        uint64_t carry = (val[bit >> 6] >> (bit & 63)) & 1ULL;
        for (size_t i = 0; i < m_words; i++) {
            uint64_t next_c = rem[i] >> 63;
            rem[i] = (rem[i] << 1) | carry;
            carry = next_c;
        }
        uint64_t borrow = 0;
        for (size_t i = 0; i < m_words; i++) {
            uint64_t d1, d2;
            uint64_t b1 = __builtin_sub_overflow(rem[i], m[i], &d1);
            uint64_t b2 = __builtin_sub_overflow(d1, borrow, &d2);
            cand[i] = d2;
            borrow = b1 | b2;
        }
        uint64_t take_cand = carry | (borrow ^ 1ULL);
        ct_select_words(rem, rem, cand, take_cand, m_words);
    }
    memcpy(out, rem, m_words * sizeof(uint64_t));
}

/* R^2 mod m (1024-bittiselle modulille m: R = 2^1024, joten R^2 = 2^2048) */
static void compute_r_consts_1024(uint64_t r_mod_m[16], uint64_t r2_mod_m[16], const uint64_t m[16]) {
    uint64_t rem[16] = {0};
    uint64_t cand[16] = {0};
    for (int bit = 0; bit <= 2048; bit++) {
        uint64_t carry = (bit == 0) ? 1ULL : 0ULL;
        /* lasketaan 2^bit mod m askel kerrallaan */
        if (bit == 0) {
            rem[0] = 1;
        } else {
            carry = 0;
            for (int i = 0; i < 16; i++) {
                uint64_t nc = rem[i] >> 63;
                rem[i] = (rem[i] << 1) | carry;
                carry = nc;
            }
            uint64_t borrow = 0;
            for (int i = 0; i < 16; i++) {
                uint64_t d1, d2;
                uint64_t b1 = __builtin_sub_overflow(rem[i], m[i], &d1);
                uint64_t b2 = __builtin_sub_overflow(d1, borrow, &d2);
                cand[i] = d2;
                borrow = b1 | b2;
            }
            ct_select_words(rem, rem, cand, carry | (borrow ^ 1ULL), 16);
        }
        if (bit == 1024) memcpy(r_mod_m, rem, sizeof(words1024_t));
    }
    memcpy(r2_mod_m, rem, sizeof(words1024_t));
}

/* Vakioaikainen Montgomery Ladder 1024-bittisessä kehässä */
static void mont_pow_ladder_1024(uint64_t out[16], const uint64_t base[16],
                                 const uint64_t exp[16], const uint64_t m[16],
                                 const uint64_t r_mod_m[16], const uint64_t r2_mod_m[16],
                                 uint64_t n0_inv) {
    uint64_t r0[16], r1[16], base_m[16], prod[16], sq[16], one[16] = {0};
    one[0] = 1;
    memcpy(r0, r_mod_m, sizeof(words1024_t));
    mont_mul_1024(base_m, base, r2_mod_m, m, n0_inv);
    memcpy(r1, base_m, sizeof(words1024_t));

    for (int bit = 1023; bit >= 0; bit--) {
        uint64_t k = (exp[bit >> 6] >> (bit & 63)) & 1ULL;
        mont_mul_1024(prod, r0, r1, m, n0_inv);
        uint64_t sq_src[16];
        ct_select_words(sq_src, r0, r1, k, 16);
        mont_mul_1024(sq, sq_src, sq_src, m, n0_inv);
        ct_select_words(r0, sq, prod, k, 16);
        ct_select_words(r1, prod, sq, k, 16);
    }
    mont_mul_1024(out, r0, one, m, n0_inv);
}

/* 64-tavuun kohdistettu työntekijäkonteksti (estää L1d false sharingin) */
typedef struct __attribute__((aligned(CACHE_LINE_BYTES))) {
    words2048_t n, e, c, expected_m;
    words1024_t p, q, dp, dq, q_inv;
    words1024_t r_p, r2_p, r_q, r2_q;
    uint64_t n0_p, n0_q;
} rsa_ctx_t;

typedef struct __attribute__((aligned(CACHE_LINE_BYTES))) {
    const rsa_ctx_t *ctx;
    int thread_id;
    int mode; /* 0 = sub_mod_p_ct, 1 = mont_mul_1024, 2 = full_crt */
    uint64_t iterations;
    uint64_t elapsed_ns;
    uint64_t cycles;
    uint64_t sink;
    int verified;
    uint8_t _pad[CACHE_LINE_BYTES];
} worker_arg_t;

static void rsa2048_crt_decrypt(uint64_t m_out[32], const rsa_ctx_t *ctx) {
    words1024_t c_p, c_q, m1, m2, m2_p, diff, h;
    mod_reduce_words(c_p, ctx->c, 32, ctx->p, 16);
    mod_reduce_words(c_q, ctx->c, 32, ctx->q, 16);

    mont_pow_ladder_1024(m1, c_p, ctx->dp, ctx->p, ctx->r_p, ctx->r2_p, ctx->n0_p);
    mont_pow_ladder_1024(m2, c_q, ctx->dq, ctx->q, ctx->r_q, ctx->r2_q, ctx->n0_q);
    mod_reduce_words(m2_p, m2, 16, ctx->p, 16);

    (void)sub_mod_p_ct(diff, m1, m2_p, ctx->p);

    /* h = (q_inv * diff) mod p käyttäen Montgomery-esitystä */
    words1024_t qi_m, diff_m, h_m, one = {0};
    one[0] = 1;
    mont_mul_1024(qi_m, ctx->q_inv, ctx->r2_p, ctx->p, ctx->n0_p);
    mont_mul_1024(diff_m, diff, ctx->r2_p, ctx->p, ctx->n0_p);
    mont_mul_1024(h_m, qi_m, diff_m, ctx->p, ctx->n0_p);
    mont_mul_1024(h, h_m, one, ctx->p, ctx->n0_p);

    /* m = m2 + h * q (32 sanaa) */
    uint64_t hq[32] = {0};
    for (int i = 0; i < 16; i++) {
        uint64_t carry = 0;
        unsigned __int128 hi = h[i];
        for (int j = 0; j < 16; j++) {
            unsigned __int128 prod = hi * ctx->q[j] + hq[i + j] + carry;
            hq[i + j] = (uint64_t)prod;
            carry = (uint64_t)(prod >> 64);
        }
        hq[i + 16] += carry;
    }
    uint64_t carry = 0;
    for (int i = 0; i < 32; i++) {
        uint64_t qword = (i < 16) ? m2[i] : 0ULL;
        uint64_t s1, s2;
        uint64_t c1 = __builtin_add_overflow(hq[i], qword, &s1);
        uint64_t c2 = __builtin_add_overflow(s1, carry, &s2);
        m_out[i] = s2;
        carry = c1 | c2;
    }
}

static void *worker_run(void *ptr) {
    worker_arg_t *w = (worker_arg_t *)ptr;
    const rsa_ctx_t *ctx = w->ctx;

    words1024_t a, b, out16;
    words2048_t m_out;
    memcpy(a, ctx->dp, sizeof(words1024_t));
    memcpy(b, ctx->dq, sizeof(words1024_t));
    a[0] ^= (uint64_t)w->thread_id;

    /* L1/L2 lämmitys */
    if (w->mode == 0) {
        (void)sub_mod_p_ct(out16, a, b, ctx->p);
    } else if (w->mode == 1) {
        mont_mul_1024(out16, a, b, ctx->p, ctx->n0_p);
    } else {
        rsa2048_crt_decrypt(m_out, ctx);
        w->verified = (int)ct_eq_words(m_out, ctx->expected_m, 32);
    }

    uint64_t t0 = now_ns();
    uint64_t c0 = read_cycles();
    uint64_t acc = 0;

    if (w->mode == 0) {
        for (uint64_t it = 0; it < w->iterations; it++) {
            uint64_t br = sub_mod_p_ct(out16, a, b, ctx->p);
            a[0] ^= (out16[0] & 1ULL);
            acc += out16[0] ^ br;
        }
        w->verified = 1;
    } else if (w->mode == 1) {
        for (uint64_t it = 0; it < w->iterations; it++) {
            mont_mul_1024(out16, a, b, ctx->p, ctx->n0_p);
            a[0] ^= (out16[0] & 1ULL);
            acc += out16[0];
        }
        w->verified = 1;
    } else {
        for (uint64_t it = 0; it < w->iterations; it++) {
            rsa2048_crt_decrypt(m_out, ctx);
            acc += m_out[0];
        }
        w->verified = (int)ct_eq_words(m_out, ctx->expected_m, 32);
    }

    uint64_t c1 = read_cycles();
    uint64_t t1 = now_ns();
    w->elapsed_ns = (t1 > t0) ? (t1 - t0) : 1ULL;
    w->cycles = (c1 > c0) ? (c1 - c0) : 1ULL;
    w->sink = acc;
    return NULL;
}

static void init_ctx(rsa_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    hex_to_words(VEC_N_HEX, ctx->n, 32);
    hex_to_words(VEC_E_HEX, ctx->e, 32);
    hex_to_words(VEC_C_HEX, ctx->c, 32);
    hex_to_words(VEC_M_HEX, ctx->expected_m, 32);
    hex_to_words(VEC_P_HEX, ctx->p, 16);
    hex_to_words(VEC_Q_HEX, ctx->q, 16);
    hex_to_words(VEC_DP_HEX, ctx->dp, 16);
    hex_to_words(VEC_DQ_HEX, ctx->dq, 16);
    hex_to_words(VEC_QINV_HEX, ctx->q_inv, 16);

    compute_r_consts_1024(ctx->r_p, ctx->r2_p, ctx->p);
    compute_r_consts_1024(ctx->r_q, ctx->r2_q, ctx->q);
    ctx->n0_p = mont_n0_inv(ctx->p[0]);
    ctx->n0_q = mont_n0_inv(ctx->q[0]);
}

int main(int argc, char **argv) {
    const char *mode_str = (argc > 1) ? argv[1] : "sub_mod_p_ct";
    int mode = 0;
    uint64_t default_iters = 1000000ULL;
    if (strcmp(mode_str, "mont_mul_1024") == 0) {
        mode = 1;
        default_iters = 200000ULL;
    } else if (strcmp(mode_str, "full_crt") == 0) {
        mode = 2;
        default_iters = 10ULL;
    } else {
        mode_str = "sub_mod_p_ct";
    }

    uint64_t total_iters = (argc > 2) ? strtoull(argv[2], NULL, 10) : default_iters;
    if (total_iters == 0) total_iters = 1;

    long online_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    int threads = (argc > 3) ? atoi(argv[3]) : (int)(online_cpus > 0 ? online_cpus : 1);
    if (threads < 1) threads = 1;
    if (threads > 64) threads = 64;

    rsa_ctx_t ctx;
    init_ctx(&ctx);

    /* Varmennetaan aina ensin yksi täysi CRT-laskenta ennen ajoitusta */
    words2048_t check_m;
    rsa2048_crt_decrypt(check_m, &ctx);
    int self_test_ok = (int)ct_eq_words(check_m, ctx.expected_m, 32);

    worker_arg_t workers[64];
    pthread_t tids[64];
    uint64_t per_thread = total_iters / (uint64_t)threads;
    if (per_thread == 0) per_thread = 1;
    uint64_t actual_total_ops = per_thread * (uint64_t)threads;

    uint64_t wall_t0 = now_ns();
    for (int t = 0; t < threads; t++) {
        memset(&workers[t], 0, sizeof(worker_arg_t));
        workers[t].ctx = &ctx;
        workers[t].thread_id = t;
        workers[t].mode = mode;
        workers[t].iterations = per_thread;
        pthread_create(&tids[t], NULL, worker_run, &workers[t]);
    }
    uint64_t max_thread_ns = 0;
    uint64_t sum_cycles = 0;
    uint64_t sink_acc = 0;
    int all_ok = self_test_ok;
    for (int t = 0; t < threads; t++) {
        pthread_join(tids[t], NULL);
        if (workers[t].elapsed_ns > max_thread_ns) max_thread_ns = workers[t].elapsed_ns;
        sum_cycles += workers[t].cycles;
        sink_acc ^= workers[t].sink;
        all_ok &= workers[t].verified;
    }
    uint64_t wall_ns = now_ns() - wall_t0;
    if (wall_ns == 0) wall_ns = 1;

    double ns_per_op_wall = (double)wall_ns / (double)actual_total_ops;
    double ns_per_op_core = (double)max_thread_ns / (double)per_thread;
    double ops_per_sec = ((double)actual_total_ops * 1e9) / (double)wall_ns;
    double cycles_per_op = (double)sum_cycles / (double)actual_total_ops;
    double cores_for_1b_rps = (ops_per_sec > 0.0) ? (1e9 / (ops_per_sec / (double)threads)) : 0.0;

    printf(
        "{"
        "\"mode\":\"%s\","
        "\"threads\":%d,"
        "\"online_cpus\":%ld,"
        "\"total_ops\":%llu,"
        "\"wall_ns\":%llu,"
        "\"ns_per_op_wall\":%.3f,"
        "\"ns_per_op_core\":%.3f,"
        "\"cycles_per_op\":%.2f,"
        "\"ops_per_sec\":%.2f,"
        "\"cores_needed_for_1b_rps\":%.1f,"
        "\"self_test_ok\":%s,"
        "\"cache_line_bytes\":%d,"
        "\"ctx_bytes\":%zu,"
        "\"worker_bytes\":%zu,"
        "\"sink\":%llu"
        "}\n",
        mode_str,
        threads,
        online_cpus,
        (unsigned long long)actual_total_ops,
        (unsigned long long)wall_ns,
        ns_per_op_wall,
        ns_per_op_core,
        cycles_per_op,
        ops_per_sec,
        cores_for_1b_rps,
        all_ok ? "true" : "false",
        CACHE_LINE_BYTES,
        sizeof(rsa_ctx_t),
        sizeof(worker_arg_t),
        (unsigned long long)sink_acc
    );
    return all_ok ? 0 : 1;
}
