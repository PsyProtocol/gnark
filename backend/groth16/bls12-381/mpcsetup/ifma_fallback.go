// Copyright 2020-2026 Consensys Incorporated
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

//go:build !linux || !amd64 || !cgo || purego

package mpcsetup

import curve "github.com/consensys/gnark-crypto/ecc/bls12-381"

func vectorStage(_, _, _ []curve.G1Jac, _ int, _ []glvDigits) bool { return false }
