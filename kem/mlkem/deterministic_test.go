// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package mlkem

import (
	"crypto/rand"
	"testing"
	"testing/cryptotest"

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

// The randomized path, fed the same entropy through crypto/rand, produces
// byte-identical output to the deterministic path: Encapsulate draws exactly
// the 32-byte m that EncapsulateDeterministically takes.
func TestEncapsulateRandomizedMatchesDeterministic(t *testing.T) {
	for _, s := range []kem.Scheme{Scheme512(), Scheme1024()} {
		t.Run(s.Name(), func(t *testing.T) {
			d := s.(kem.DeterministicEncapsulator)
			pk, sk, err := s.GenerateKeyPair()
			require.NoError(t, err)

			cryptotest.SetGlobalRandom(t, 1)
			seed := make([]byte, d.EncapsulationSeedSize())
			_, err = rand.Read(seed)
			require.NoError(t, err)

			cryptotest.SetGlobalRandom(t, 1)
			ct, ss, err := s.Encapsulate(pk)
			require.NoError(t, err)

			ctD, ssD, err := d.EncapsulateDeterministically(pk, seed)
			require.NoError(t, err)
			require.Equal(t, ct, ctD)
			require.Equal(t, ss, ssD)

			ssDec, err := s.Decapsulate(sk, ct)
			require.NoError(t, err)
			require.Equal(t, ss, ssDec)
		})
	}
}
