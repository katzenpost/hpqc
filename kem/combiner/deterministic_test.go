// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package combiner_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/adapter"
	"github.com/katzenpost/hpqc/kem/combiner"
	"github.com/katzenpost/hpqc/kem/mlkem768"
	"github.com/katzenpost/hpqc/kem/xwing"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/rand"
)

func TestEncapsulateDeterministically(t *testing.T) {
	legs := []kem.Scheme{
		mlkem768.Scheme(),
		adapter.FromNIKE(x25519.Scheme(rand.Reader)),
	}
	s, err := combiner.New("MLKEM768-X25519", legs)
	require.NoError(t, err)

	// The seed is the legs' seeds concatenated in order.
	legSeedSizes := []int{
		legs[0].(kem.DeterministicEncapsulator).EncapsulationSeedSize(),
		legs[1].(kem.DeterministicEncapsulator).EncapsulationSeedSize(),
	}
	require.Equal(t, legSeedSizes[0]+legSeedSizes[1], s.EncapsulationSeedSize())
	require.Equal(t, 64, s.EncapsulationSeedSize())

	pk, sk, err := s.GenerateKeyPair()
	require.NoError(t, err)

	seed1 := make([]byte, s.EncapsulationSeedSize())
	seed2 := make([]byte, s.EncapsulationSeedSize())
	_, err = rand.Reader.Read(seed1)
	require.NoError(t, err)
	copy(seed2, seed1)
	seed2[len(seed2)-1] ^= 1 // perturb only the X25519 leg's seed

	ct1, ss1, err := s.EncapsulateDeterministically(pk, seed1)
	require.NoError(t, err)
	require.Len(t, ct1, s.CiphertextSize())
	require.Len(t, ss1, s.SharedKeySize())

	ct1b, ss1b, err := s.EncapsulateDeterministically(pk, seed1)
	require.NoError(t, err)
	require.Equal(t, ct1, ct1b)
	require.Equal(t, ss1, ss1b)

	ct2, ss2, err := s.EncapsulateDeterministically(pk, seed2)
	require.NoError(t, err)
	require.NotEqual(t, ct1, ct2)
	require.NotEqual(t, ss1, ss2)
	// Only the second leg changed, so the first leg's ciphertext is shared.
	require.Equal(t, ct1[:legs[0].CiphertextSize()], ct2[:legs[0].CiphertextSize()])

	ssDec, err := s.Decapsulate(sk, ct1)
	require.NoError(t, err)
	require.Equal(t, ss1, ssDec)

	// Same structure as Encapsulate: per-leg deterministic ciphertexts
	// concatenated, shared secrets through SplitPRF.
	pubBytes, err := pk.MarshalBinary()
	require.NoError(t, err)
	var cts, sss [][]byte
	offPk, offSeed := 0, 0
	for i, leg := range legs {
		legPk, err := leg.UnmarshalBinaryPublicKey(pubBytes[offPk : offPk+leg.PublicKeySize()])
		require.NoError(t, err)
		offPk += leg.PublicKeySize()
		legCt, legSS, err := leg.(kem.DeterministicEncapsulator).EncapsulateDeterministically(
			legPk, seed1[offSeed:offSeed+legSeedSizes[i]])
		require.NoError(t, err)
		offSeed += legSeedSizes[i]
		cts = append(cts, legCt)
		sss = append(sss, legSS)
	}
	require.Equal(t, ct1, bytes.Join(cts, nil))
	expected, err := combiner.SplitPRF(sss, cts)
	require.NoError(t, err)
	require.Equal(t, expected, ss1)

	// Errors, not panics.
	_, _, err = s.EncapsulateDeterministically(pk, seed1[:len(seed1)-1])
	require.ErrorIs(t, err, kem.ErrSeedSize)
	otherPk, _, err := newTestScheme(t).GenerateKeyPair()
	require.NoError(t, err)
	_, _, err = s.EncapsulateDeterministically(otherPk, seed1)
	require.ErrorIs(t, err, kem.ErrTypeMismatch)
}

func TestEncapsulateDeterministicallyUnsupportedLeg(t *testing.T) {
	// X-Wing has no deterministic encapsulation, so neither does a hybrid
	// containing it.
	s, err := combiner.New("XWING-X25519", []kem.Scheme{
		adapter.FromNIKE(x25519.Scheme(rand.Reader)),
		xwing.Scheme(),
	})
	require.NoError(t, err)
	require.Equal(t, 0, s.EncapsulationSeedSize())

	pk, _, err := s.GenerateKeyPair()
	require.NoError(t, err)
	_, _, err = s.EncapsulateDeterministically(pk, nil)
	require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)
	require.Contains(t, err.Error(), xwing.Scheme().Name())

	// The helper reports the same for a scheme that lacks the interface.
	_, err = kem.EncapsulationSeedSize(xwing.Scheme())
	require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)
	xpk, _, err := xwing.Scheme().GenerateKeyPair()
	require.NoError(t, err)
	_, _, err = kem.EncapsulateDeterministically(xwing.Scheme(), xpk, nil)
	require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)
}
