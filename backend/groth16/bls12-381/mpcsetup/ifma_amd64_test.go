// Copyright 2020-2026 Consensys Incorporated
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

//go:build linux && amd64 && cgo && !purego

package mpcsetup

import (
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"math/big"
	"testing"
)

func TestG1IFMAMultiplication(t *testing.T) {
	if !hasIFMA() {
		t.Skip()
	}
	pts := testPointsG1(8)
	var base [8]curve.G1Jac
	for j := range base {
		base[j].FromAffine(&pts[j])
		base[j].DoubleAssign()
	}
	var window g1TwiddleWindow
	for i, d := range newTwiddleSchedule(512).digits[0] {
		v := base
		window.encode(&d)
		if !window.mul(&v) {
			t.Fatal("fallback", i)
		}
		for j := range v {
			var e curve.G1Jac
			mulByDigitsG1(&e, &base[j], &d)
			if !v[j].Equal(&e) {
				t.Fatal(i, j)
			}
		}
	}
	v := base
	v[1] = curve.G1Jac{}
	d := splitScalar(big.NewInt(7))
	before := v
	window.encode(&d)
	if window.mul(&v) || v != before {
		t.Fatal("infinity fallback changed input")
	}
}

func TestG1TwiddleWindowReuse(t *testing.T) {
	var window g1TwiddleWindow
	for _, d := range []glvDigits{
		{k1: [4]uint64{1}, k2: [4]uint64{3}, neg2: true},
		{k1: [4]uint64{1 << 63}},
		{},
	} {
		window.encode(&d)
		var fresh g1TwiddleWindow
		fresh.encode(&d)
		if window != fresh {
			t.Fatal("stale digits after reusing twiddle window")
		}
	}
}

func TestG1IFMAStage(t *testing.T) {
	const n = 256
	points := testPointsG1(n)
	sched := newTwiddleSchedule(n)
	var a, b, c [n]curve.G1Jac
	for i := range points {
		a[i].FromAffine(&points[i])
		b[i].Double(&a[i])
		c[i].Set(&a[i]).AddAssign(&b[i])
	}
	a[3] = curve.G1Jac{}
	c[19] = c[3]
	wantA, wantB, wantC := a, b, c
	for _, v := range [][]curve.G1Jac{wantA[:], wantB[:], wantC[:]} {
		difFFTG1Jac(v, sched.digits)
	}
	difFFTG1Jac3(a[:], b[:], c[:], sched.digits)
	for i := range a {
		if !a[i].Equal(&wantA[i]) || !b[i].Equal(&wantB[i]) || !c[i].Equal(&wantC[i]) {
			t.Fatalf("FFT mismatch at %d", i)
		}
	}
}

func TestG1IFMAVectorStage(t *testing.T) {
	if !hasIFMA() {
		t.Skip("requires AVX-512F and IFMA")
	}
	const block, half, n = 16, 8, 128
	row := newTwiddleSchedule(block).digits[0]
	points := testPointsG1(3 * n)
	var inputs [3][n]curve.G1Jac
	for k := range inputs {
		for i := range inputs[k] {
			p := &inputs[k][i]
			p.FromAffine(&points[k*n+i])
			// Keep differences distinct across lanes so a swapped write is visible.
			if i%block >= half {
				p.DoubleAssign()
			}
		}
	}
	for _, tc := range []struct {
		name     string
		fallback bool
	}{
		{"regular", false},
		{"batch_fallback", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := inputs
			if tc.fallback {
				// Equal inputs give infinity in lane 5 at a nontrivial twiddle.
				const lo = 5*block + 3
				got[1][lo+half] = got[1][lo]
			}
			want := got
			for k := range want {
				for base := 0; base < n; base += block {
					for i := 0; i < half; i++ {
						lo, hi := &want[k][base+i], &want[k][base+i+half]
						butterflyG1Jac(lo, hi)
						if i != 0 {
							mulByDigitsG1(hi, hi, &row[i])
						}
					}
				}
			}
			if !vectorStage(got[0][:], got[1][:], got[2][:], block, row) {
				t.Fatal("vector stage declined an eligible batch")
			}
			for k := range got {
				for i := range got[k] {
					if !got[k][i].Equal(&want[k][i]) {
						t.Fatalf("scalar mismatch at transform %d, index %d", k, i)
					}
				}
			}
		})
	}
}
