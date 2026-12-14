// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package sntrup761

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSeededVectors checks hpqc's seeded key derivation, deterministic
// encapsulation and implicit rejection against testvectors/kem/sntrup761.json,
// which the Python and Rust ports read too.
func TestSeededVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/sntrup761.json")
	require.NoError(t, err)
	var f struct {
		Vectors []struct {
			SeedHex                 string `json:"seed_hex"`
			PublicKeyHex            string `json:"public_key_hex"`
			PrivateKeySHA256        string `json:"private_key_sha256_hex"`
			EncapsulationSeedHex    string `json:"encapsulation_seed_hex"`
			CiphertextHex           string `json:"ciphertext_hex"`
			SharedSecretHex         string `json:"shared_secret_hex"`
			RejectedCiphertextHex   string `json:"rejected_ciphertext_hex"`
			RejectedSharedSecretHex string `json:"rejected_shared_secret_hex"`
		} `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(b, &f))
	require.NotEmpty(t, f.Vectors)
	unhex := func(s string) []byte {
		x, err := hex.DecodeString(s)
		require.NoError(t, err)
		return x
	}
	s := Scheme().(*scheme)
	for _, v := range f.Vectors {
		pk, sk := s.DeriveKeyPair(unhex(v.SeedHex))
		pkb, _ := pk.MarshalBinary()
		skb, _ := sk.MarshalBinary()
		require.Equal(t, v.PublicKeyHex, hex.EncodeToString(pkb))
		sum := sha256.Sum256(skb)
		require.Equal(t, v.PrivateKeySHA256, hex.EncodeToString(sum[:]))

		ct, ss, err := s.EncapsulateDeterministically(pk, unhex(v.EncapsulationSeedHex))
		require.NoError(t, err)
		require.Equal(t, v.CiphertextHex, hex.EncodeToString(ct))
		require.Equal(t, v.SharedSecretHex, hex.EncodeToString(ss))

		rss, err := s.Decapsulate(sk, unhex(v.RejectedCiphertextHex))
		require.NoError(t, err)
		require.Equal(t, v.RejectedSharedSecretHex, hex.EncodeToString(rss))
	}
}
