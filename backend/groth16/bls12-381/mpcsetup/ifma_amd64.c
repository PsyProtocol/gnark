// Copyright 2020-2026 Consensys Incorporated
// Licensed under the Apache License, Version 2.0. See the LICENSE file for
// details.

//go:build linux && amd64 && cgo && !purego

#include <immintrin.h>
#include <stdint.h>
#include <string.h>

// Only called for public G1 FFT twiddles and validated SRS points.
// No global -mavx512 flags: the Go dispatcher checks CPU and OS support.
typedef __m512i V;
typedef uint64_t U;
#define B _mm512_set1_epi64
#define S _mm512_slli_epi64
#define R _mm512_srli_epi64
#define K _mm512_and_si512
#define A _mm512_add_epi64
#define Z _mm512_setzero_si512()
#define T __attribute__((target("avx512f,avx512ifma")))
#define SUB _mm512_sub_epi64
#define MASK B(0xffffffffffffULL)
typedef struct {
  V d[8];
} F;
typedef struct {
  F x, y, z;
} P;
static const U prime[8] = {
    0xffffffffaaabULL, 0xb153ffffb9feULL, 0xf6241eabfffeULL, 0x6730d2a0f6b0ULL,
    0x4b84f38512bfULL, 0x434bacd76477ULL, 0xe69a4b1ba7b6ULL, 0x1a0111ea397fULL};
// Montgomery multiplication with 8 radix-48 limbs (R = 2^384), one
// independent Fp element per vector lane. IFMA splits products at bit 52,
// so the high half contributes at bit 4 of the following limb. Defer
// normalization except at the low limb cancelled in each round. Each
// round adds two low halves and two shifted high halves to a limb;
// eight rounds stay below 2^58. Canonical inputs give a result < 2p.
T static __attribute__((noinline)) void mul(F *r, const F *a, const F *b) {
  V t[8] = {0};
#pragma GCC unroll 8
  for (int i = 0; i < 8; i++) {
    V y = b->d[i], lo[9], hi[8];
    lo[8] = Z;
#pragma GCC unroll 8
    for (int j = 0; j < 8; j++) {
      lo[j] = _mm512_madd52lo_epu64(t[j], a->d[j], y);
      hi[j] = _mm512_madd52hi_epu64(Z, a->d[j], y);
    }
    // -p^-1 mod 2^48
    V m = K(MASK, _mm512_madd52lo_epu64(Z, lo[0], B(281462091612157ULL)));
#pragma GCC unroll 8
    for (int j = 0; j < 8; j++) {
      lo[j] = _mm512_madd52lo_epu64(lo[j], B(prime[j]), m);
      hi[j] = _mm512_madd52hi_epu64(hi[j], B(prime[j]), m);
    }
#pragma GCC unroll 8
    for (int j = 0; j < 8; j++)
      t[j] = A(lo[j + 1], S(hi[j], 4));
    t[0] = A(t[0], R(lo[0], 48));
  }
  V borrow = Z, d[8];
#pragma GCC unroll 8
  for (int j = 0; j < 8; j++) {
    if (j < 7)
      t[j + 1] = A(t[j + 1], R(t[j], 48));
    t[j] = K(t[j], MASK);
    d[j] = SUB(t[j], A(B(prime[j]), borrow));
    borrow = R(d[j], 63);
  }
  __mmask8 c = _mm512_cmpeq_epi64_mask(borrow, Z);
#pragma GCC unroll 8
  for (int j = 0; j < 8; j++)
    r->d[j] = _mm512_mask_mov_epi64(t[j], c, K(d[j], MASK));
}
// Add or subtract modulo p. The final signed carry is -1 or 0.
T static inline void op(F *r, const F *a, const F *b, int sub) {
  V t[8], c = Z;
#pragma GCC unroll 8
  for (int i = 0; i < 8; i++) {
    V v = sub ? SUB(a->d[i], b->d[i]) : SUB(A(a->d[i], b->d[i]), B(prime[i]));
    v = A(v, c);
    c = _mm512_srai_epi64(v, 48);
    t[i] = K(v, MASK);
  }
  V neg = c;
  c = Z;
#pragma GCC unroll 8
  for (int i = 0; i < 8; i++) {
    V v = A(A(t[i], K(neg, B(prime[i]))), c);
    c = R(v, 48);
    r->d[i] = K(v, MASK);
  }
}
#define plus(r, a, b) op(&(r), &(a), &(b), 0)
#define minus(r, a, b) op(&(r), &(a), &(b), 1)
#define M(r, a, b) mul(&(r), &(a), &(b))
#define Q(r, a) M(r, a, a)
// Jacobian doubling with Z' = YZ, m = 3X^2/2, s = XY^2.
// X' = m^2 - 2s, Y' = m(s-X') - Y^4.
T static void dbl(P *p) {
  F a, b, m, s;
  Q(a, p->x);
  Q(b, p->y);
  M(s, p->x, b);
  plus(m, a, a);
  plus(m, m, a);
  V odd = SUB(Z, K(m.d[0], B(1))), carry = Z;
#pragma GCC unroll 8
  for (int i = 0; i < 8; i++) {
    V v = A(m.d[i], K(odd, B(prime[i])));
    V t = A(v, carry);
    if (i)
      m.d[i - 1] = _mm512_or_si512(m.d[i - 1], S(K(t, B(1)), 47));
    m.d[i] = R(K(t, MASK), 1);
    carry = R(t, 48);
  }
  M(p->z, p->z, p->y);
  Q(p->x, m);
  minus(p->x, p->x, s);
  minus(p->x, p->x, s);
  minus(p->y, s, p->x);
  M(p->y, p->y, m);
  Q(b, b);
  minus(p->y, p->y, b);
}
T static int zero(const F *x) {
  V t = Z;
  for (int i = 0; i < 8; i++)
    t = _mm512_or_si512(t, x->d[i]);
  return _mm512_cmpeq_epi64_mask(t, Z);
}
// Incomplete addition. An exceptional lane aborts the entire batch
// before any output is written, so Go can recompute all eight points.
T static int add(P *p, const P *q, int neg) {
  F a, b, u, s, h, r, v, j, hh;
  Q(a, p->z);
  Q(b, q->z);
  M(u, p->x, b);
  M(s, p->y, q->z);
  M(s, s, b);
  M(h, q->x, a);
  minus(h, h, u);
  if (zero(&h))
    return 0;
  M(r, q->y, p->z);
  M(r, r, a);
  if (neg) {
    F z = {0};
    minus(r, z, r);
  }
  minus(r, r, s);
  Q(hh, h);
  M(j, hh, h);
  M(v, u, hh);
  M(p->z, p->z, q->z);
  M(p->z, p->z, h);
  Q(p->x, r);
  minus(p->x, p->x, j);
  minus(p->x, p->x, v);
  minus(p->x, p->x, v);
  M(j, j, s);
  minus(p->y, v, p->x);
  M(p->y, p->y, r);
  minus(p->y, p->y, j);
  return 1;
}
T int gnark_bls381_fft_mul8(unsigned char *data, const signed char *digits,
                            int top, const unsigned char *root) {
  // Each Go point consists of three contiguous 48-byte Montgomery
  // coordinates, little-endian on amd64. Copy into limb-major vectors.
  P table[2][8], twice, acc;
  F beta;
  U tmp[3][8][8];
  for (int k = 0; k < 8; k++)
    for (int f = 0; f < 3; f++)
      for (int i = 0; i < 8; i++) {
        U u = 0;
        memcpy(&u, data + k * 144 + f * 48 + i * 6, 6);
        tmp[f][i][k] = u;
      }
  memcpy(&table[0][0], tmp, sizeof(P));
  if (top < 0 || zero(&table[0][0].z))
    return 0;
  for (int i = 0; i < 8; i++) {
    U u = 0;
    memcpy(&u, root + i * 6, 6);
    beta.d[i] = B(u);
  }
  twice = table[0][0];
  dbl(&twice);
  for (int i = 1; i < 8; i++) {
    table[0][i] = table[0][i - 1];
    if (!add(&table[0][i], &twice, 0))
      return 0;
  }
  for (int i = 0; i < 8; i++) {
    table[1][i] = table[0][i];
    M(table[1][i].x, table[0][i].x, beta);
  }
  int started = 0;
  for (int i = top; i >= 0; i--) {
    if (started)
      dbl(&acc);
    for (int j = 0; j < 2; j++) {
      int v = digits[257 * j + i];
      if (!v)
        continue;
      P *q = &table[j][(v < 0 ? -v : v) / 2];
      if (!started) {
        acc = *q;
        if (v < 0) {
          F z = {0};
          minus(acc.y, z, acc.y);
        }
        started = 1;
      } else if (!add(&acc, q, v < 0))
        return 0;
    }
  }
  if (!started)
    return 0;
  memcpy(tmp, &acc, sizeof(P));
  for (int k = 0; k < 8; k++)
    for (int f = 0; f < 3; f++)
      for (int i = 0; i < 8; i++)
        memcpy(data + k * 144 + f * 48 + i * 6, &tmp[f][i][k], 6);
  return 1;
}

#ifdef GNARK_IFMA_TEST
// Exercise the static primitives independently of the FFT and GLV schedule.
T int gnark_bls381_test_ops(unsigned char *out, const unsigned char *in) {
  P p[3], result[3];
  U tmp[3][8][8];
  for (int k = 0; k < 3; k++) {
    memset(tmp, 0, sizeof(tmp));
    for (int lane = 0; lane < 8; lane++)
      for (int f = 0; f < 3; f++)
        for (int i = 0; i < 8; i++)
          memcpy(&tmp[f][i][lane], in + (8 * k + lane) * 144 + f * 48 + i * 6, 6);
    memcpy(&p[k], tmp, sizeof(P));
  }
  plus(result[0].x, p[2].x, p[2].y);
  minus(result[0].y, p[2].x, p[2].y);
  M(result[0].z, p[2].x, p[2].y);
  result[1] = result[2] = p[0];
  dbl(&result[1]);
  if (!add(&result[2], &p[1], 0))
    return 0;
  for (int k = 0; k < 3; k++) {
    memcpy(tmp, &result[k], sizeof(P));
    for (int lane = 0; lane < 8; lane++)
      for (int f = 0; f < 3; f++)
        for (int i = 0; i < 8; i++)
          memcpy(out + (8 * k + lane) * 144 + f * 48 + i * 6, &tmp[f][i][lane], 6);
  }
  return 1;
}
#endif
