// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package hqc

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
)

func TestEncapsulateDeterministically(t *testing.T) {
	for _, s := range []kem.Scheme{Scheme128(), Scheme192(), Scheme256()} {
		t.Run(s.Name(), func(t *testing.T) {
			d, ok := s.(kem.DeterministicEncapsulator)
			require.True(t, ok)
			// m (16, 24, 32 bytes) || salt (16 bytes).
			require.Equal(t, map[string]int{"HQC-128": 32, "HQC-192": 40, "HQC-256": 48}[s.Name()], d.EncapsulationSeedSize())

			pk, sk, err := s.GenerateKeyPair()
			require.NoError(t, err)
			seed1 := make([]byte, d.EncapsulationSeedSize())
			seed2 := make([]byte, d.EncapsulationSeedSize())
			seed1[0], seed2[0] = 1, 2

			ct1, ss1, err := d.EncapsulateDeterministically(pk, seed1)
			require.NoError(t, err)
			require.Len(t, ct1, s.CiphertextSize())
			ct1b, ss1b, err := d.EncapsulateDeterministically(pk, seed1)
			require.NoError(t, err)
			require.Equal(t, ct1, ct1b)
			require.Equal(t, ss1, ss1b)
			ct2, ss2, err := d.EncapsulateDeterministically(pk, seed2)
			require.NoError(t, err)
			require.NotEqual(t, ct1, ct2)
			require.NotEqual(t, ss1, ss2)

			ssDec, err := s.Decapsulate(sk, ct1)
			require.NoError(t, err)
			require.Equal(t, ss1, ssDec)

			_, _, err = d.EncapsulateDeterministically(pk, seed1[1:])
			require.ErrorIs(t, err, kem.ErrSeedSize)
		})
	}
}
