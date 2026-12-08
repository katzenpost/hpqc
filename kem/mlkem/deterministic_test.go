// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package mlkem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
)

// TestEncapsulateDeterministicallyVectors checks that the public
// deterministic encapsulation reproduces the Cryptlib hedged vectors from
// their m, so the seed is exactly the pre-hash message.
func TestEncapsulateDeterministicallyVectors(t *testing.T) {
	for _, c := range sizes {
		d, ok := kem.Scheme(c.s).(kem.DeterministicEncapsulator)
		require.True(t, ok)
		require.Equal(t, 32, d.EncapsulationSeedSize())
		for _, v := range load(t, "lean_mlkem"+c.size+"_hedged_vectors.json") {
			pk, sk := c.s.DeriveKeyPair(append(unhex(t, v.DHex), unhex(t, v.ZHex)...))
			ct, ss, err := d.EncapsulateDeterministically(pk, unhex(t, v.MHex))
			require.NoError(t, err, v.Name)
			require.Equal(t, unhex(t, v.CtHex), ct, v.Name)
			require.Equal(t, unhex(t, v.SSHex), ss, v.Name)

			ss2, err := c.s.Decapsulate(sk, ct)
			require.NoError(t, err, v.Name)
			require.Equal(t, ss, ss2, v.Name)
		}

		pk, _, err := c.s.GenerateKeyPair()
		require.NoError(t, err)
		_, _, err = d.EncapsulateDeterministically(pk, make([]byte, 31))
		require.ErrorIs(t, err, kem.ErrSeedSize)
		other := sch512
		if c.s == sch512 {
			other = sch1024
		}
		otherPk, _, err := other.GenerateKeyPair()
		require.NoError(t, err)
		_, _, err = d.EncapsulateDeterministically(otherPk, make([]byte, 32))
		require.ErrorIs(t, err, kem.ErrTypeMismatch)
	}
}
