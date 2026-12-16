package mpcsetup

import (
	"errors"
	"io"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

// WriteTo persists the four vectors used by commitment-free Psy circuits.
// Reject extra commitment data rather than silently dropping it.
func (e *Phase2Evaluations) WriteTo(w io.Writer) (int64, error) {
	if len(e.G1.CKK) != 0 || len(e.PublicAndCommitmentCommitted) != 0 {
		return 0, errors.New("Phase 2 evaluation export requires a circuit without commitments")
	}
	enc := curve.NewEncoder(w)
	for _, v := range []any{e.G1.A, e.G1.B, e.G1.VKK, e.G2.B} {
		if err := enc.Encode(v); err != nil {
			return enc.BytesWritten(), err
		}
	}
	return enc.BytesWritten(), nil
}

// ReadFrom restores commitment-free evaluations, including public witness bases.
func (e *Phase2Evaluations) ReadFrom(r io.Reader) (int64, error) {
	var tmp Phase2Evaluations
	dec := curve.NewDecoder(r)
	for _, v := range []any{&tmp.G1.A, &tmp.G1.B, &tmp.G1.VKK, &tmp.G2.B} {
		if err := dec.Decode(v); err != nil {
			return dec.BytesRead(), err
		}
	}
	// VKK is indexed by public inputs, not wires.
	if len(tmp.G1.A) != len(tmp.G1.B) || len(tmp.G1.A) != len(tmp.G2.B) {
		return dec.BytesRead(), errors.New("inconsistent Phase 2 wire vector lengths")
	}
	*e = tmp
	return dec.BytesRead(), nil
}
