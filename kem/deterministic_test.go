// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package kem_test

import (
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

// A combiner implements DeterministicEncapsulator whether or not its legs
// do; with an X-Wing leg its EncapsulationSeedSize is the unsupported
// sentinel 0, and the public helpers must report that as
// ErrNoDeterministicEncapsulation, naming the scheme, rather than as a
// usable seed size of 0.
func TestHelpersOnUnsupportedCombiner(t *testing.T) {
	s, err := combiner.New("X25519-XWING", []kem.Scheme{
		adapter.FromNIKE(x25519.Scheme(rand.Reader)),
		xwing.Scheme(),
	})
	require.NoError(t, err)
	_, ok := kem.Scheme(s).(kem.DeterministicEncapsulator)
	require.True(t, ok)

	n, err := kem.EncapsulationSeedSize(s)
	require.Equal(t, 0, n)
	require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)
	require.Contains(t, err.Error(), s.Name())

	pk, _, err := s.GenerateKeyPair()
	require.NoError(t, err)
	ct, ss, err := kem.EncapsulateDeterministically(s, pk, nil)
	require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)
	require.Nil(t, ct)
	require.Nil(t, ss)
}

func TestHelpersOnSupportedSchemes(t *testing.T) {
	s, err := combiner.New("MLKEM768-X25519", []kem.Scheme{
		mlkem768.Scheme(),
		adapter.FromNIKE(x25519.Scheme(rand.Reader)),
	})
	require.NoError(t, err)
	for _, sch := range []kem.Scheme{mlkem768.Scheme(), s} {
		n, err := kem.EncapsulationSeedSize(sch)
		require.NoError(t, err)
		require.Equal(t, sch.(kem.DeterministicEncapsulator).EncapsulationSeedSize(), n)
		require.Positive(t, n)

		pk, sk, err := sch.GenerateKeyPair()
		require.NoError(t, err)
		ct, ss, err := kem.EncapsulateDeterministically(sch, pk, make([]byte, n))
		require.NoError(t, err)
		ss2, err := sch.Decapsulate(sk, ct)
		require.NoError(t, err)
		require.Equal(t, ss, ss2)
	}

	// A scheme without the interface at all.
	n, err := kem.EncapsulationSeedSize(xwing.Scheme())
	require.Equal(t, 0, n)
	require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)
}
