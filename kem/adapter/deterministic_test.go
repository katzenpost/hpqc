// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package adapter

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/nike/x448"
	"github.com/katzenpost/hpqc/rand"
)

func TestEncapsulateDeterministically(t *testing.T) {
	for _, n := range []nike.Scheme{x25519.Scheme(rand.Reader), x448.Scheme(rand.Reader)} {
		t.Run(n.Name(), func(t *testing.T) {
			s := FromNIKE(n)
			d, ok := s.(kem.DeterministicEncapsulator)
			require.True(t, ok)
			require.Equal(t, SeedSize, d.EncapsulationSeedSize())

			pk, sk, err := s.GenerateKeyPair()
			require.NoError(t, err)

			seed1 := make([]byte, d.EncapsulationSeedSize())
			seed2 := make([]byte, d.EncapsulationSeedSize())
			seed1[0], seed2[0] = 1, 2

			ct1, ss1, err := d.EncapsulateDeterministically(pk, seed1)
			require.NoError(t, err)
			require.Len(t, ct1, s.CiphertextSize())
			require.Len(t, ss1, s.SharedKeySize())

			// Same seed, same output.
			ct1b, ss1b, err := d.EncapsulateDeterministically(pk, seed1)
			require.NoError(t, err)
			require.Equal(t, ct1, ct1b)
			require.Equal(t, ss1, ss1b)

			// Different seed, different output.
			ct2, ss2, err := d.EncapsulateDeterministically(pk, seed2)
			require.NoError(t, err)
			require.NotEqual(t, ct1, ct2)
			require.NotEqual(t, ss1, ss2)

			// Decapsulates like a randomized encapsulation.
			ssDec, err := s.Decapsulate(sk, ct1)
			require.NoError(t, err)
			require.Equal(t, ss1, ssDec)

			// Same structure as the randomized path: the ciphertext is the
			// ephemeral public key, the ephemeral key pair is
			// DeriveKeyPair(seed), and the shared key is
			// PRF(DH(eph, static), static || eph).
			ephPub, ephPriv := s.DeriveKeyPair(seed1)
			ephPubBytes, err := ephPub.MarshalBinary()
			require.NoError(t, err)
			require.Equal(t, ephPubBytes, ct1)
			rawSS := n.DeriveSecret(ephPriv.(*PrivateKey).privateKey, pk.(*PublicKey).publicKey)
			expected, err := s.(*Scheme).prf.Derive(rawSS, pk.(*PublicKey).publicKey.Bytes(),
				ephPub.(*PublicKey).publicKey.Bytes(), s.SharedKeySize())
			require.NoError(t, err)
			require.Equal(t, expected, ss1)

			// Wrong seed size and wrong key type are errors, not panics.
			_, _, err = d.EncapsulateDeterministically(pk, seed1[:len(seed1)-1])
			require.ErrorIs(t, err, kem.ErrSeedSize)
			other := FromNIKE(x25519.Scheme(rand.Reader))
			otherPk, _, err := other.GenerateKeyPair()
			require.NoError(t, err)
			_, _, err = d.EncapsulateDeterministically(otherPk, seed1)
			require.ErrorIs(t, err, kem.ErrTypeMismatch)
		})
	}
}

// TestEncapsulateUnchanged pins the randomized path to the shared adapter
// vectors' structure: an ephemeral key pair loaded from its private key must
// encapsulate to the same bytes the deterministic path produces for the seed
// that derives that key pair.
func TestDeterministicMatchesDerivedEphemeral(t *testing.T) {
	s := FromNIKE(x25519.Scheme(rand.Reader)).(*Scheme)
	pk, _, err := s.GenerateKeyPair()
	require.NoError(t, err)
	seed := make([]byte, SeedSize)
	seed[31] = 7

	ct, ss, err := s.EncapsulateDeterministically(pk, seed)
	require.NoError(t, err)

	ephPub, ephPriv := s.DeriveKeyPair(seed)
	ct2, ss2, err := s.encapsulateWith(pk.(*PublicKey),
		ephPub.(*PublicKey).publicKey, ephPriv.(*PrivateKey).privateKey)
	require.NoError(t, err)
	require.Equal(t, ct, ct2)
	require.Equal(t, ss, ss2)
}

// swapReader lets a test replace a NIKE's RNG after the scheme is built.
type swapReader struct{ r io.Reader }

func (s *swapReader) Read(p []byte) (int, error) { return s.r.Read(p) }

// The randomized path, fed through the NIKE's RNG the same stream the
// deterministic path derives from its seed (a BLAKE2b XOF keyed by
// BLAKE2b-256(seed)), produces byte-identical output.
func TestEncapsulateRandomizedMatchesDeterministic(t *testing.T) {
	for _, mk := range []func(io.Reader) nike.Scheme{
		func(r io.Reader) nike.Scheme { return x25519.Scheme(r) },
		func(r io.Reader) nike.Scheme { return x448.Scheme(r) },
	} {
		rng := &swapReader{r: rand.Reader}
		s := FromNIKE(mk(rng)).(*Scheme)
		t.Run(s.Name(), func(t *testing.T) {
			pk, sk, err := s.GenerateKeyPair()
			require.NoError(t, err)

			seed := make([]byte, s.EncapsulationSeedSize())
			_, err = rand.Reader.Read(seed)
			require.NoError(t, err)

			xof, err := blake2b.NewXOF(0, nil)
			require.NoError(t, err)
			h := blake2b.Sum256(seed)
			_, err = xof.Write(h[:])
			require.NoError(t, err)
			rng.r = xof
			ct, ss, err := s.Encapsulate(pk)
			require.NoError(t, err)
			rng.r = rand.Reader

			ctD, ssD, err := s.EncapsulateDeterministically(pk, seed)
			require.NoError(t, err)
			require.Equal(t, ct, ctD)
			require.Equal(t, ss, ssD)

			ssDec, err := s.Decapsulate(sk, ct)
			require.NoError(t, err)
			require.Equal(t, ss, ssDec)
		})
	}
}
