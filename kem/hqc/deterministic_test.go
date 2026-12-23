// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package hqc

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
	"testing/cryptotest"

	gohqc "github.com/katzenpost/go-hqc"
	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/mlkem768"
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

// upstreamEncapsulateWithEntropy is go-hqc's own entropy-driven
// encapsulation for the parameter set of s.
func upstreamEncapsulateWithEntropy(t *testing.T, s kem.Scheme, pk []byte, r io.Reader) (ct, ss []byte) {
	switch s.Name() {
	case "HQC-128":
		ek, err := gohqc.ParseEncapsulationKey128(pk)
		require.NoError(t, err)
		ss, ct = ek.EncapsulateWithEntropy(r)
	case "HQC-192":
		ek, err := gohqc.ParseEncapsulationKey192(pk)
		require.NoError(t, err)
		ss, ct = ek.EncapsulateWithEntropy(r)
	case "HQC-256":
		ek, err := gohqc.ParseEncapsulationKey256(pk)
		require.NoError(t, err)
		ss, ct = ek.EncapsulateWithEntropy(r)
	default:
		t.Fatalf("unknown scheme %s", s.Name())
	}
	return ct, ss
}

// The deterministic seed is m || salt, in the order and lengths go-hqc's
// EncapsulateWithEntropy reads them: upstream reads exactly
// EncapsulationSeedSize bytes, and the salt, which HQC appends to the
// ciphertext in the clear, is the seed's last 16 bytes.
func TestEncapsulateDeterministicallySeedLayout(t *testing.T) {
	for _, s := range []kem.Scheme{Scheme128(), Scheme192(), Scheme256()} {
		t.Run(s.Name(), func(t *testing.T) {
			d := s.(kem.DeterministicEncapsulator)
			pk, _, err := s.GenerateKeyPair()
			require.NoError(t, err)
			pkBytes, err := pk.MarshalBinary()
			require.NoError(t, err)

			seed := make([]byte, d.EncapsulationSeedSize())
			_, err = rand.Read(seed)
			require.NoError(t, err)
			ct, ss, err := d.EncapsulateDeterministically(pk, seed)
			require.NoError(t, err)

			const saltLen = 16
			require.Equal(t, seed[len(seed)-saltLen:], ct[len(ct)-saltLen:],
				"the salt must be the last 16 bytes of the seed")

			trailer := []byte("bytes upstream must not read")
			r := bytes.NewReader(append(append([]byte(nil), seed...), trailer...))
			upCt, upSS := upstreamEncapsulateWithEntropy(t, s, pkBytes, r)
			require.Equal(t, len(trailer), r.Len(), "upstream must read exactly EncapsulationSeedSize bytes")
			require.Equal(t, upCt, ct)
			require.Equal(t, upSS, ss)
		})
	}
}

// The randomized path, fed the same entropy through crypto/rand, produces
// byte-identical output to the deterministic path.
func TestEncapsulateRandomizedMatchesDeterministic(t *testing.T) {
	for _, s := range []kem.Scheme{Scheme128(), Scheme192(), Scheme256()} {
		t.Run(s.Name(), func(t *testing.T) {
			d := s.(kem.DeterministicEncapsulator)
			pk, _, err := s.GenerateKeyPair()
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
		})
	}
}

// Public keys that are not this scheme's are refused with ErrTypeMismatch,
// not a panic.
func TestEncapsulateDeterministicallyWrongKeyType(t *testing.T) {
	s128 := Scheme128().(kem.DeterministicEncapsulator)
	seed := make([]byte, s128.EncapsulationSeedSize())
	pk192, _, err := Scheme192().GenerateKeyPair()
	require.NoError(t, err)
	foreign, _, err := mlkem768.Scheme().GenerateKeyPair()
	require.NoError(t, err)

	for name, pk := range map[string]kem.PublicKey{
		"other HQC parameter set": pk192,
		"unrelated KEM":           foreign,
		"nil":                     nil,
		"typed nil":               (*PublicKey)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, err := s128.EncapsulateDeterministically(pk, seed)
				require.ErrorIs(t, err, kem.ErrTypeMismatch)
			})
		})
	}
}
