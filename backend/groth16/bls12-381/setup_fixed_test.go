package groth16

import (
	"crypto/sha256"
	"encoding/binary"
	"runtime"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func setupTestScalars(n int) []fr.Element {
	s := make([]fr.Element, n)
	for i := range s {
		h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, uint64(i)))
		s[i].SetBytes(h[:])
	}
	if n >= 3 {
		s[0].SetZero()
		s[1].SetOne()
		s[2].Neg(&s[1])
	}
	return s
}

func TestSetupFixedBase(t *testing.T) {
	_, _, g1, g2 := curve.Generators()
	for _, n := range []int{0, 3, setupTableThreshold - 1, setupTableThreshold, setupTableThreshold + 513} {
		s := setupTestScalars(n)
		if n >= setupTableThreshold {
			// Exercise all-zero blocks and each position in the big-endian table.
			clear(s[256:768])
			for j := range fr.Bytes {
				var b [fr.Bytes]byte
				b[j] = 1
				s[768+j].SetBytes(b[:])
			}
		}
		want1 := curve.BatchScalarMultiplicationG1(&g1, s)
		want2 := curve.BatchScalarMultiplicationG2(&g2, s)
		got1, got2 := setupG1(&g1, s), setupG2(&g2, s)
		if len(got1) != n || len(got2) != n {
			t.Fatalf("wrong batch size for %d scalars", n)
		}
		for i := range s {
			if !got1[i].Equal(&want1[i]) || !got2[i].Equal(&want2[i]) {
				t.Fatalf("setup multiplication differs from gnark-crypto at %d/%d", i, n)
			}
		}
	}
}

func BenchmarkSetupFixedBase(b *testing.B) {
	_, _, g1, g2 := curve.Generators()
	s := setupTestScalars(1 << 16)
	for _, tc := range []struct {
		name string
		run  func()
	}{
		{"G1/upstream", func() { runtime.KeepAlive(curve.BatchScalarMultiplicationG1(&g1, s)) }},
		{"G1/fixed", func() { runtime.KeepAlive(setupG1(&g1, s)) }},
		{"G2/upstream", func() { runtime.KeepAlive(curve.BatchScalarMultiplicationG2(&g2, s)) }},
		{"G2/fixed", func() { runtime.KeepAlive(setupG2(&g2, s)) }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				tc.run()
			}
		})
	}
}
