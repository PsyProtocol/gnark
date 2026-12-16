// Copyright 2020-2026 Consensys Incorporated
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

package groth16

import (
	"runtime"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/internal/utils"
)

// Avoid building 32 tables for small circuits. Each group is sized independently
// since the B-query can be sparse even when the G1 batch is large.
const setupTableThreshold = 4096

func setupG1(base *curve.G1Affine, scalars []fr.Element) []curve.G1Affine {
	if len(scalars) < setupTableThreshold {
		return curve.BatchScalarMultiplicationG1(base, scalars)
	}
	return setupFixedBase[curve.G1Affine, curve.G1Jac](base, scalars, normalizeSetupG1)
}

func setupG2(base *curve.G2Affine, scalars []fr.Element) []curve.G2Affine {
	if len(scalars) < setupTableThreshold {
		return curve.BatchScalarMultiplicationG2(base, scalars)
	}
	return setupFixedBase[curve.G2Affine, curve.G2Jac](base, scalars, normalizeSetupG2)
}

type setupJacobian[A, J any] interface {
	*J
	FromAffine(*A) *J
	DoubleAssign() *J
	AddAssign(*J) *J
	AddMixed(*A) *J
}

// setupFixedBase computes independent [s]base points. Row j contains
// [d * 256^(fr.Bytes-1-j)]base for byte d, in the order returned by fr.Bytes().
// This moves doublings out of the per-scalar loop. Like gnark-crypto's batch
// multiplication, this uses scalar-dependent table lookups and is variable-time.
func setupFixedBase[A, J any, P setupJacobian[A, J]](base *A, scalars []fr.Element, normalize func([]A, []J)) []A {
	const radix = 256
	workers := runtime.GOMAXPROCS(0)
	table := make([][radix]A, fr.Bytes)
	utils.Parallelize(fr.Bytes, func(start, end int) {
		var power J
		P(&power).FromAffine(base)
		for range 8 * (fr.Bytes - end) {
			P(&power).DoubleAssign()
		}
		var row [radix]J
		for j := end - 1; j >= start; j-- {
			row[1] = power
			for d := 2; d < radix; d++ {
				row[d] = row[d-1]
				P(&row[d]).AddAssign(&power)
			}
			normalize(table[j][:], row[:])
			for range 8 {
				P(&power).DoubleAssign()
			}
		}
	}, workers)

	out := make([]A, len(scalars))
	utils.Parallelize(len(scalars), func(start, end int) {
		// One field inversion per block, with bounded per-worker scratch.
		var block [256]J
		for lo := start; lo < end; lo += len(block) {
			hi := min(lo+len(block), end)
			clear(block[:hi-lo])
			for i := lo; i < hi; i++ {
				// Z=0 is the point at infinity, also the result for scalar zero.
				acc := P(&block[i-lo])
				for j, d := range scalars[i].Bytes() {
					if d != 0 {
						acc.AddMixed(&table[j][d])
					}
				}
			}
			normalize(out[lo:hi], block[:hi-lo])
		}
	}, workers)
	return out
}

// normalizeSetupG1 uses dst.X for prefix products until the reverse pass.
func normalizeSetupG1(dst []curve.G1Affine, src []curve.G1Jac) {
	var acc, inv, z, z2 fp.Element
	acc.SetOne()
	for i := range src {
		if !src[i].Z.IsZero() {
			dst[i].X = acc
			acc.Mul(&acc, &src[i].Z)
		}
	}
	inv.Inverse(&acc)
	for i := len(src) - 1; i >= 0; i-- {
		if src[i].Z.IsZero() {
			dst[i].SetInfinity()
			continue
		}
		z.Mul(&inv, &dst[i].X)
		inv.Mul(&inv, &src[i].Z)
		z2.Square(&z)
		dst[i].X.Mul(&src[i].X, &z2)
		dst[i].Y.Mul(&src[i].Y, &z2).Mul(&dst[i].Y, &z)
	}
}

// normalizeSetupG2 uses dst.X for prefix products until the reverse pass.
func normalizeSetupG2(dst []curve.G2Affine, src []curve.G2Jac) {
	var acc, inv, z, z2 curve.E2
	acc.SetOne()
	for i := range src {
		if !src[i].Z.IsZero() {
			dst[i].X = acc
			acc.Mul(&acc, &src[i].Z)
		}
	}
	inv.Inverse(&acc)
	for i := len(src) - 1; i >= 0; i-- {
		if src[i].Z.IsZero() {
			dst[i].SetInfinity()
			continue
		}
		z.Mul(&inv, &dst[i].X)
		inv.Mul(&inv, &src[i].Z)
		z2.Square(&z)
		dst[i].X.Mul(&src[i].X, &z2)
		dst[i].Y.Mul(&src[i].Y, &z2).Mul(&dst[i].Y, &z)
	}
}
