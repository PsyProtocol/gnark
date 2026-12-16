package mpcsetup

import (
	"bytes"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/backend/groth16"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/stretchr/testify/require"
)

type evaluationCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *evaluationCircuit) Define(api frontend.API) error {
	v := c.X
	for range 7 {
		v = api.Mul(v, c.X)
	}
	api.AssertIsEqual(v, c.Y)
	return nil
}
func TestEvaluationRoundTrip(t *testing.T) {
	field := curve.ID.ScalarField()
	cc, err := frontend.Compile(field, r1cs.NewBuilder, &evaluationCircuit{})
	require.NoError(t, err)
	var p1 Phase1
	p1.Initialize(ecc.NextPowerOfTwo(uint64(cc.GetNbConstraints())))
	commons := p1.Seal([]byte("test phase 1"))
	var p2 Phase2
	e := p2.Initialize(cc.(*cs.R1CS), &commons)
	var buf bytes.Buffer
	n, err := e.WriteTo(&buf)
	require.NoError(t, err)
	require.Equal(t, int64(buf.Len()), n)
	var restored Phase2Evaluations
	_, err = restored.ReadFrom(bytes.NewReader(buf.Bytes()[:buf.Len()-1]))
	require.Error(t, err)
	m, err := restored.ReadFrom(&buf)
	require.NoError(t, err)
	require.Equal(t, n, m)
	require.Len(t, restored.G1.VKK, 2)
	require.Equal(t, e.G1.VKK, restored.G1.VKK)
	pk, vk := p2.Seal(&commons, &restored, []byte("test phase 2"))
	w, err := frontend.NewWitness(&evaluationCircuit{X: 3, Y: 6561}, field)
	require.NoError(t, err)
	proof, err := groth16.Prove(cc, pk, w)
	require.NoError(t, err)
	pub, err := w.Public()
	require.NoError(t, err)
	require.NoError(t, groth16.Verify(proof, vk, pub))
	var sol bytes.Buffer
	require.NoError(t, vk.ExportSolidity(&sol))
	require.Contains(t, sol.String(), "function verifyProof")
	e.PublicAndCommitmentCommitted = [][]int{{1}}
	_, err = e.WriteTo(&buf)
	require.Error(t, err)
}

func TestEvaluationRejectsMismatchedWireLengths(t *testing.T) {
	for _, tc := range []struct {
		name      string
		a, b1, b2 int
	}{
		{"G1.A", 1, 2, 2},
		{"G1.B", 2, 3, 2},
		{"G2.B", 2, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			enc := curve.NewEncoder(&buf)
			require.NoError(t, enc.Encode(make([]curve.G1Affine, tc.a)))
			require.NoError(t, enc.Encode(make([]curve.G1Affine, tc.b1)))
			require.NoError(t, enc.Encode(make([]curve.G1Affine, 1)))
			require.NoError(t, enc.Encode(make([]curve.G2Affine, tc.b2)))

			var original Phase2Evaluations
			original.PublicAndCommitmentCommitted = [][]int{{1}}
			got := original
			n, err := got.ReadFrom(&buf)
			require.ErrorContains(t, err, "wire vector lengths")
			require.Equal(t, enc.BytesWritten(), n)
			require.Zero(t, buf.Len())
			require.Equal(t, original, got)
		})
	}
}
