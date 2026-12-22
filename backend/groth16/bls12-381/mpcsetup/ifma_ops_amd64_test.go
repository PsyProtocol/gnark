// Copyright 2020-2026 Consensys Incorporated
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

//go:build linux && amd64 && cgo && !purego && ifma_test

package mpcsetup

import (
	"math/big"
	"math/rand"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Run with go test -tags=ifma_test -run TestG1IFMAOps.
func TestG1IFMAOps(t *testing.T) {
	if !hasIFMA() {
		t.Skip("requires AVX-512F and IFMA")
	}
	rng := rand.New(rand.NewSource(381))
	// Raw Montgomery residues, including carries across each radix-48 limb.
	var maxResidue fp.Element
	maxResidue.SetUint64(1)
	maxResidue.Neg(&maxResidue)
	edges := []fp.Element{{}, {1}, maxResidue.Bits()}
	for bits := 48; bits < 384; bits += 48 {
		var x fp.Element
		x.SetBigInt(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(bits)), big.NewInt(1)))
		edges = append(edges, x.Bits())
	}
	for batch := 0; batch < 32; batch++ {
		var in, out [3][8]curve.G1Jac
		for i := range in[0] {
			for k := 0; k < 2; k++ {
				in[k][i].ScalarMultiplicationBase(new(big.Int).Rand(rng, fr.Modulus()))
			}
			a, b := &in[2][i].X, &in[2][i].Y
			j := batch*8 + i
			if j < len(edges)*len(edges) {
				*a, *b = edges[j/len(edges)], edges[j%len(edges)]
			} else {
				a.SetBigInt(new(big.Int).Rand(rng, fp.Modulus()))
				b.SetBigInt(new(big.Int).Rand(rng, fp.Modulus()))
			}
		}
		if !testIFMAOps(&out, &in) {
			t.Fatalf("unexpected addition fallback in batch %d", batch)
		}
		for i := range in[0] {
			a, b := &in[2][i].X, &in[2][i].Y
			var want curve.G1Jac
			want.X.Add(a, b)
			want.Y.Sub(a, b)
			want.Z.Mul(a, b)
			if out[0][i] != want {
				t.Fatalf("Fp (add, sub, mul) batch %d lane %d: got %x want %x", batch, i, out[0][i], want)
			}
			p, q := &in[0][i], &in[1][i]
			if !out[1][i].Equal(want.Double(p)) {
				t.Fatalf("double batch %d lane %d", batch, i)
			}
			if !out[2][i].Equal(want.Set(p).AddAssign(q)) {
				t.Fatalf("add batch %d lane %d", batch, i)
			}
		}
	}
}
