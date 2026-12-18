package groth16

import (
	"strings"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

func TestSolidityPrecompileChecks(t *testing.T) {
	var vk VerifyingKey
	vk.G1.K = make([]bls12381.G1Affine, 3)
	var src strings.Builder
	if err := vk.ExportSolidity(&src); err != nil {
		t.Fatal(err)
	}
	for _, check := range []string{
		"success := and(success, eq(returndatasize(), 0x80))",
		"success := and(success, eq(returndatasize(), 0x20))",
		"success := and(success, eq(mload(f), 1))",
	} {
		if !strings.Contains(src.String(), check) {
			t.Errorf("missing verifier check %q", check)
		}
	}
}
