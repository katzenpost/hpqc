// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package schemes

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Consumes the shared vectors in testvectors/nike/schemes.json, which the
// Python and Rust ports read too. They cover the plain NIKEs and the
// CTIDH1024-X25519 hybrid.
func TestSharedNIKEVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/nike/schemes.json")
	require.NoError(t, err)

	var f struct {
		Vectors []struct {
			Name               string `json:"name"`
			Scheme             string `json:"scheme"`
			AlicePrivateKeyHex string `json:"alice_private_key_hex"`
			AlicePublicKeyHex  string `json:"alice_public_key_hex"`
			BobPrivateKeyHex   string `json:"bob_private_key_hex"`
			BobPublicKeyHex    string `json:"bob_public_key_hex"`
			SharedSecretHex    string `json:"shared_secret_hex"`
			BlindingFactorHex  string `json:"blinding_factor_hex"`
			BlindedAlicePubHex string `json:"blinded_alice_public_key_hex"`
		} `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(raw, &f))
	require.NotEmpty(t, f.Vectors)

	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			s := ByName(v.Scheme)
			require.NotNil(t, s, "scheme %q not registered", v.Scheme)

			alice, err := s.UnmarshalBinaryPrivateKey(mustHex(t, v.AlicePrivateKeyHex))
			require.NoError(t, err)
			alicePub, err := s.UnmarshalBinaryPublicKey(mustHex(t, v.AlicePublicKeyHex))
			require.NoError(t, err)
			bob, err := s.UnmarshalBinaryPrivateKey(mustHex(t, v.BobPrivateKeyHex))
			require.NoError(t, err)
			bobPub, err := s.UnmarshalBinaryPublicKey(mustHex(t, v.BobPublicKeyHex))
			require.NoError(t, err)
			factor, err := s.UnmarshalBinaryPrivateKey(mustHex(t, v.BlindingFactorHex))
			require.NoError(t, err)

			require.Equal(t, v.AlicePublicKeyHex, hex.EncodeToString(alice.Public().Bytes()))
			require.Equal(t, v.BobPublicKeyHex, hex.EncodeToString(bob.Public().Bytes()))
			require.Equal(t, v.SharedSecretHex, hex.EncodeToString(s.DeriveSecret(alice, bobPub)))
			require.Equal(t, v.SharedSecretHex, hex.EncodeToString(s.DeriveSecret(bob, alicePub)))

			blinded := s.Blind(alicePub, factor)
			require.NotNil(t, blinded)
			require.Equal(t, v.BlindedAlicePubHex, hex.EncodeToString(blinded.Bytes()))
		})
	}
}
