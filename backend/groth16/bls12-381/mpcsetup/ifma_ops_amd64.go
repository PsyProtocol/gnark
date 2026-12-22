// Copyright 2020-2026 Consensys Incorporated
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

//go:build linux && amd64 && cgo && !purego && ifma_test

package mpcsetup

/*
#cgo CFLAGS: -DGNARK_IFMA_TEST
int gnark_bls381_test_ops(unsigned char*, const unsigned char*);
*/
import "C"

import (
	"unsafe"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

func testIFMAOps(out *[3][8]curve.G1Jac, in *[3][8]curve.G1Jac) bool {
	return C.gnark_bls381_test_ops((*C.uchar)(unsafe.Pointer(out)), (*C.uchar)(unsafe.Pointer(in))) != 0
}
