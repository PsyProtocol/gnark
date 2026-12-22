// Copyright 2020-2026 Consensys Incorporated
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

//go:build linux && amd64 && cgo && !purego

package mpcsetup

/*
int gnark_bls381_fft_mul8(unsigned char*,const signed char*,int,const unsigned char*);
*/
import "C"
import (
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/internal/utils"
	"golang.org/x/sys/cpu"
	"runtime"
	"unsafe"
)

// Keep the byte layout expected by the C kernel explicit.
var _ [144]byte = [unsafe.Sizeof(curve.G1Jac{})]byte{}

// Each worker reuses one encoding across all three G1 transforms.
// Only public FFT twiddles use this variable-time multiplication.
type g1TwiddleWindow struct {
	digits [2][257]int8
	top    int
}

func (w *g1TwiddleWindow) encode(d *glvDigits) {
	// signedWindow writes only nonzero digits.
	clear(w.digits[:])
	w.top = max(signedWindow(d.k1, d.neg1, &w.digits[0]), signedWindow(d.k2, d.neg2, &w.digits[1]))
}

func (w *g1TwiddleWindow) mul(p *[8]curve.G1Jac) bool {
	return C.gnark_bls381_fft_mul8(
		(*C.uchar)(unsafe.Pointer(p)),
		(*C.schar)(unsafe.Pointer(&w.digits[0][0])),
		C.int(w.top),
		(*C.uchar)(unsafe.Pointer(&thirdRootOneG1)),
	) != 0
}

func hasIFMA() bool {
	return cpu.X86.HasAVX512F && cpu.X86.HasAVX512IFMA
}

// Group corresponding butterflies from eight independent blocks.
// They use the same twiddle, so all lanes follow the same addition schedule.
func vectorStage(a, b, c []curve.G1Jac, block int, row []glvDigits) bool {
	if !hasIFMA() || len(a)/block < 8 || len(a)%(8*block) != 0 {
		return false
	}
	m := block / 2
	utils.Parallelize(len(a)/16, func(start, end int) {
		var buf [8]curve.G1Jac
		var window g1TwiddleWindow
		for t := start; t < end; t++ {
			i := t % m
			lo := (t/m)*block*8 + i
			if i != 0 {
				window.encode(&row[i])
			}
			for _, points := range [][]curve.G1Jac{a, b, c} {
				for j := range 8 {
					l := lo + j*block
					butterflyG1Jac(&points[l], &points[l+m])
					buf[j] = points[l+m]
				}
				if i == 0 {
					continue
				}
				if !window.mul(&buf) {
					for j := range buf {
						mulByDigitsG1(&buf[j], &buf[j], &row[i])
					}
				}
				for j := range buf {
					points[lo+j*block+m] = buf[j]
				}
			}
		}
	}, runtime.GOMAXPROCS(0))
	return true
}
