// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package hybrid

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh512"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/nike/x448"
	"github.com/katzenpost/hpqc/rand"
)

// A component key whose concrete type is not that of its leg is refused.
func TestKeysFromKeysRejectWrongLegType(t *testing.T) {
	s := testScheme() // X25519, X448
	xPub, xPriv, err := x25519.Scheme(rand.Reader).GenerateKeyPair()
	require.NoError(t, err)
	yPub, yPriv, err := x448.Scheme(rand.Reader).GenerateKeyPair()
	require.NoError(t, err)
	cPub, cPriv, err := ctidh512.Scheme().GenerateKeyPair()
	require.NoError(t, err)
	hPub, hPriv, err := s.GenerateKeyPair()
	require.NoError(t, err)

	require.NotNil(t, s.PublicKeyFromKeys(xPub, yPub))
	require.NotNil(t, s.PrivateKeyFromKeys(xPriv, yPriv))

	// Swapped legs.
	require.Nil(t, s.PublicKeyFromKeys(yPub, xPub))
	require.Nil(t, s.PrivateKeyFromKeys(yPriv, xPriv))
	// Same leg twice.
	require.Nil(t, s.PublicKeyFromKeys(xPub, xPub))
	require.Nil(t, s.PrivateKeyFromKeys(xPriv, xPriv))
	// Unrelated NIKE.
	require.Nil(t, s.PublicKeyFromKeys(xPub, cPub))
	require.Nil(t, s.PrivateKeyFromKeys(cPriv, yPriv))
	// A hybrid key as a component.
	require.Nil(t, s.PublicKeyFromKeys(hPub, yPub))
	require.Nil(t, s.PrivateKeyFromKeys(xPriv, hPriv))
	// Public key where a private key is due and vice versa cannot compile,
	// but nil components can be passed.
	require.Nil(t, s.PublicKeyFromKeys(nil, yPub))
	require.Nil(t, s.PrivateKeyFromKeys(xPriv, nil))
}

// Hybrid keys of the same arity whose components belong to other NIKEs
// (wrong leg order, or an unrelated hybrid) are refused by every operation
// that combines keys, without panicking.
func TestWrongLegKeysAreRefused(t *testing.T) {
	s := testScheme() // X25519, X448
	pub, priv, err := s.GenerateKeyPair()
	require.NoError(t, err)

	xPub, xPriv, err := x25519.Scheme(rand.Reader).GenerateKeyPair()
	require.NoError(t, err)
	yPub, yPriv, err := x448.Scheme(rand.Reader).GenerateKeyPair()
	require.NoError(t, err)

	other, err := New("CTIDH512-X25519", ctidh512.Scheme(), x25519.Scheme(rand.Reader))
	require.NoError(t, err)
	oPub, oPriv, err := other.GenerateKeyPair()
	require.NoError(t, err)

	// Built directly: PublicKeyFromKeys would refuse them.
	swappedPub := &publicKey{scheme: s, keys: []nike.PublicKey{yPub, xPub}}
	swappedPriv := &privateKey{scheme: s, keys: []nike.PrivateKey{yPriv, xPriv}}

	cases := []struct {
		name string
		pub  nike.PublicKey
		priv nike.PrivateKey
	}{
		{"swapped legs", swappedPub, swappedPriv},
		{"unrelated hybrid", oPub, oPriv},
		{"bare x25519", xPub, xPriv},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				require.Nil(t, s.DeriveSecret(priv, tc.pub))
				require.Nil(t, s.DeriveSecret(tc.priv, pub))
				require.Nil(t, s.Blind(pub, tc.priv))
				require.Nil(t, s.Blind(tc.pub, priv))
				require.Nil(t, s.DerivePublicKey(tc.priv))

				before := pub.Bytes()
				require.ErrorIs(t, pub.Blind(tc.priv), errBlindingFactor)
				require.Equal(t, before, pub.Bytes(), "a refused blinding factor must not touch the key")
			})
		})
	}
}
