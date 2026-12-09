// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package sntrup761

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/sntrup"
)

func TestSizes(t *testing.T) {
	s := Scheme()
	require.Equal(t, "sntrup761", s.Name())
	require.Equal(t, 1158, s.PublicKeySize())
	require.Equal(t, 1763, s.PrivateKeySize())
	require.Equal(t, 1039, s.CiphertextSize())
	require.Equal(t, 32, s.SharedKeySize())
	require.Equal(t, 32, s.SeedSize())
}

func TestRoundTrip(t *testing.T) {
	s := Scheme()
	pk, sk, err := s.GenerateKeyPair()
	require.NoError(t, err)
	ct, ss, err := s.Encapsulate(pk)
	require.NoError(t, err)
	ss2, err := s.Decapsulate(sk, ct)
	require.NoError(t, err)
	require.Equal(t, ss, ss2)
	require.True(t, sk.Public().Equal(pk))

	pkb, err := pk.MarshalBinary()
	require.NoError(t, err)
	pk2, err := s.UnmarshalBinaryPublicKey(pkb)
	require.NoError(t, err)
	require.True(t, pk2.Equal(pk))
	skb, err := sk.MarshalBinary()
	require.NoError(t, err)
	sk2, err := s.UnmarshalBinaryPrivateKey(skb)
	require.NoError(t, err)
	require.True(t, sk2.Equal(sk))
}

func TestDeterministic(t *testing.T) {
	s := Scheme()
	seed := make([]byte, s.SeedSize())
	pk1, sk1 := s.DeriveKeyPair(seed)
	pk2, sk2 := s.DeriveKeyPair(seed)
	require.True(t, pk1.Equal(pk2))
	require.True(t, sk1.Equal(sk2))
	seed[0] = 1
	pk3, _ := s.DeriveKeyPair(seed)
	require.False(t, pk1.Equal(pk3))

	es := make([]byte, EncapsulationSeedSize)
	d := s.(interface {
		EncapsulateDeterministically(kem.PublicKey, []byte) ([]byte, []byte, error)
	})
	ct1, ss1, err := d.EncapsulateDeterministically(pk1, es)
	require.NoError(t, err)
	ct2, ss2, err := d.EncapsulateDeterministically(pk1, es)
	require.NoError(t, err)
	require.Equal(t, ct1, ct2)
	require.Equal(t, ss1, ss2)
	_, _, err = d.EncapsulateDeterministically(pk1, es[1:])
	require.ErrorIs(t, err, kem.ErrSeedSize)
	require.Panics(t, func() { s.DeriveKeyPair(seed[1:]) })
}

// An invalid ciphertext of the right length is answered with an implicit
// rejection key: no error, not the sender's key, the same each time.
func TestImplicitRejection(t *testing.T) {
	s := Scheme()
	pk, sk, err := s.GenerateKeyPair()
	require.NoError(t, err)
	ct, ss, err := s.Encapsulate(pk)
	require.NoError(t, err)
	ct[7] ^= 1
	var r1, r2 []byte
	require.NotPanics(t, func() { r1, err = s.Decapsulate(sk, ct) })
	require.NoError(t, err)
	require.NotEqual(t, ss, r1)
	r2, err = s.Decapsulate(sk, ct)
	require.NoError(t, err)
	require.Equal(t, r1, r2)

	zero, err := s.Decapsulate(sk, make([]byte, CiphertextSize))
	require.NoError(t, err)
	require.Len(t, zero, SharedKeySize)
}

func TestRejectsBadInputs(t *testing.T) {
	s := Scheme()
	pk, sk, err := s.GenerateKeyPair()
	require.NoError(t, err)

	_, err = s.Decapsulate(sk, make([]byte, CiphertextSize-1))
	require.ErrorIs(t, err, kem.ErrCiphertextSize)
	_, err = s.UnmarshalBinaryPublicKey(make([]byte, PublicKeySize+1))
	require.ErrorIs(t, err, kem.ErrPubKeySize)
	_, err = s.UnmarshalBinaryPrivateKey(make([]byte, PrivateKeySize-1))
	require.ErrorIs(t, err, kem.ErrPrivKeySize)

	skb, err := sk.MarshalBinary()
	require.NoError(t, err)
	skb[400] ^= 1 // inside the stored public key
	_, err = s.UnmarshalBinaryPrivateKey(skb)
	require.ErrorIs(t, err, errInvalidPrivateKey)

	// Keys of another scheme are refused.
	opk, osk, err := sntrup.Scheme().GenerateKeyPair()
	require.NoError(t, err)
	_, _, err = s.Encapsulate(opk)
	require.ErrorIs(t, err, kem.ErrTypeMismatch)
	_, err = s.Decapsulate(osk, make([]byte, CiphertextSize))
	require.ErrorIs(t, err, kem.ErrTypeMismatch)
	require.False(t, pk.Equal(opk))
	require.False(t, new(PublicKey).Equal(new(PublicKey)))
	require.False(t, new(PrivateKey).Equal(new(PrivateKey)))
}
