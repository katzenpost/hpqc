// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package hybrid

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/nike/x448"
	"github.com/katzenpost/hpqc/rand"
)

// lyingScheme is a NIKE leg whose DeriveSecret violates the contract by
// returning delta more (or fewer) bytes than its public key size.
type lyingScheme struct {
	nike.Scheme
	delta int
}

func (l lyingScheme) DeriveSecret(priv nike.PrivateKey, pub nike.PublicKey) []byte {
	ss := l.Scheme.DeriveSecret(priv, pub)
	if l.delta < 0 {
		return ss[:len(ss)+l.delta]
	}
	return append(ss, make([]byte, l.delta)...)
}

// A component that returns a shared secret of the wrong length makes
// DeriveSecret return nil rather than a wrongly sized hybrid secret.
func TestDeriveSecretRejectsWrongComponentSecretLength(t *testing.T) {
	for _, delta := range []int{-1, 1} {
		s, err := New("lying", x25519.Scheme(rand.Reader),
			lyingScheme{Scheme: x448.Scheme(rand.Reader), delta: delta})
		require.NoError(t, err)
		alicePub, alicePriv, err := s.GenerateKeyPair()
		require.NoError(t, err)
		bobPub, bobPriv, err := s.GenerateKeyPair()
		require.NoError(t, err)
		require.Nil(t, s.DeriveSecret(alicePriv, bobPub), "delta %d", delta)
		require.Nil(t, s.DeriveSecret(bobPriv, alicePub), "delta %d", delta)
	}

	// The honest scheme yields exactly PublicKeySize bytes.
	s := testScheme()
	alicePub, alicePriv, err := s.GenerateKeyPair()
	require.NoError(t, err)
	_, bobPriv, err := s.GenerateKeyPair()
	require.NoError(t, err)
	require.Len(t, s.DeriveSecret(bobPriv, alicePub), s.PublicKeySize())
	_ = alicePriv
}
