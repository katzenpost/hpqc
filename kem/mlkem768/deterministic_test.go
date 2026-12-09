// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package mlkem768

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
)

// TestEncapsulateDeterministicallyVectors checks that the public
// deterministic encapsulation reproduces the committed hedged vectors from
// their m, so the seed is exactly the pre-hash message.
func TestEncapsulateDeterministicallyVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "mlkem768_hedged.json"))
	require.NoError(t, err)
	var f struct {
		Vectors []struct {
			Name                string `json:"name"`
			DHex                string `json:"d_hex"`
			ZHex                string `json:"z_hex"`
			MHex                string `json:"m_hex"`
			EncapsulationKeyHex string `json:"encapsulation_key_hex"`
			CiphertextHex       string `json:"ciphertext_hex"`
			SharedSecretHex     string `json:"shared_secret_hex"`
		} `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(raw, &f))
	require.NotEmpty(t, f.Vectors)

	s := Scheme()
	d, ok := s.(kem.DeterministicEncapsulator)
	require.True(t, ok)
	require.Equal(t, 32, d.EncapsulationSeedSize())

	for _, v := range f.Vectors {
		pk, sk := s.DeriveKeyPair(append(unhex(t, v.DHex), unhex(t, v.ZHex)...))
		ct, ss, err := d.EncapsulateDeterministically(pk, unhex(t, v.MHex))
		require.NoError(t, err, v.Name)
		require.Equal(t, unhex(t, v.CiphertextHex), ct, v.Name)
		require.Equal(t, unhex(t, v.SharedSecretHex), ss, v.Name)

		ss2, err := s.Decapsulate(sk, ct)
		require.NoError(t, err, v.Name)
		require.Equal(t, ss, ss2, v.Name)
	}

	pk, _, err := s.GenerateKeyPair()
	require.NoError(t, err)
	_, _, err = d.EncapsulateDeterministically(pk, make([]byte, 31))
	require.ErrorIs(t, err, kem.ErrSeedSize)
}

// The randomized path, fed the same entropy through crypto/rand, produces
// byte-identical output to the deterministic path: Encapsulate draws exactly
// the 32-byte m that EncapsulateDeterministically takes.
func TestEncapsulateRandomizedMatchesDeterministic(t *testing.T) {
	for _, s := range []kem.Scheme{Scheme()} {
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
