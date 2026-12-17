// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package circlkem_test

import (
	"crypto/rand"
	"testing"
	"testing/cryptotest"

	"github.com/katzenpost/circl/kem/frodo/frodo640shake"
	"github.com/katzenpost/circl/kem/kyber/kyber768"
	frodokem "github.com/katzenpost/go-frodokem"
	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/circlkem"
	"github.com/katzenpost/hpqc/kem/mlkem768"
)

// Kyber768 and FrodoKEM (circl's 640, go-frodokem's 976 and 1344) draw exactly
// EncapsulationSeedSize bytes from crypto/rand and run their deterministic
// encapsulation on them, so the randomized path fed the same entropy is
// byte-identical to the deterministic one. Classic McEliece is not tested
// this way: its randomized path draws a rejection-sampling pool from
// crypto/rand while its deterministic path expands the seed with the NIST
// DRBG, so the two differ by design.
func TestEncapsulateRandomizedMatchesDeterministic(t *testing.T) {
	for _, s := range []*circlkem.Scheme{
		circlkem.FromCircl(kyber768.Scheme()).(*circlkem.Scheme),
		circlkem.FromCircl(frodo640shake.Scheme()).(*circlkem.Scheme),
		circlkem.FromCircl(frodokem.Scheme976SHAKE()).(*circlkem.Scheme),
		circlkem.FromCircl(frodokem.Scheme1344SHAKE()).(*circlkem.Scheme),
	} {
		t.Run(s.Name(), func(t *testing.T) {
			pk, sk, err := s.GenerateKeyPair()
			require.NoError(t, err)

			cryptotest.SetGlobalRandom(t, 1)
			seed := make([]byte, s.EncapsulationSeedSize())
			_, err = rand.Read(seed)
			require.NoError(t, err)

			cryptotest.SetGlobalRandom(t, 1)
			ct, ss, err := s.Encapsulate(pk)
			require.NoError(t, err)

			ctD, ssD, err := s.EncapsulateDeterministically(pk, seed)
			require.NoError(t, err)
			require.Equal(t, ct, ctD)
			require.Equal(t, ss, ssD)

			ssDec, err := s.Decapsulate(sk, ctD)
			require.NoError(t, err)
			require.Equal(t, ssD, ssDec)
		})
	}
}

// Public keys that are not this scheme's are refused with ErrTypeMismatch,
// not a panic.
func TestEncapsulateDeterministicallyWrongKeyType(t *testing.T) {
	s := circlkem.FromCircl(kyber768.Scheme()).(*circlkem.Scheme)
	seed := make([]byte, s.EncapsulationSeedSize())
	otherCircl, _, err := circlkem.FromCircl(frodo640shake.Scheme()).GenerateKeyPair()
	require.NoError(t, err)
	foreign, _, err := mlkem768.Scheme().GenerateKeyPair()
	require.NoError(t, err)

	for name, pk := range map[string]kem.PublicKey{
		"other circl scheme": otherCircl,
		"unrelated KEM":      foreign,
		"nil":                nil,
		"typed nil":          (*circlkem.PublicKey)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, err := s.EncapsulateDeterministically(pk, seed)
				require.ErrorIs(t, err, kem.ErrTypeMismatch)
			})
		})
	}
}
