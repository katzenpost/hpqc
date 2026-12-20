// SPDX-FileCopyrightText: (c) 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package schemes

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRustFalconVectors reads keys and signatures made by hpqc's Rust
// implementation (rust/tests/falcon_vectors.rs): its signatures verify here,
// and its private keys, which Rust derives from a seed, sign here.
func TestRustFalconVectors(t *testing.T) {
	type vector struct {
		Name          string `json:"name"`
		Scheme        string `json:"scheme"`
		SeedHex       string `json:"seed_hex"`
		PublicKeyHex  string `json:"public_key_hex"`
		PrivateKeyHex string `json:"private_key_hex"`
		MessageHex    string `json:"message_hex"`
		SignatureHex  string `json:"signature_hex"`
	}
	type file struct {
		FormatVersion int      `json:"format_version"`
		Primitive     string   `json:"primitive"`
		Vectors       []vector `json:"vectors"`
	}

	raw, err := os.ReadFile(filepath.Join("testdata", "falcon_rust.json"))
	require.NoError(t, err)
	var f file
	require.NoError(t, json.Unmarshal(raw, &f))
	require.Equal(t, 1, f.FormatVersion)
	require.Equal(t, "falcon_rust", f.Primitive)
	require.NotEmpty(t, f.Vectors)

	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		return b
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			scheme := ByName(v.Scheme)
			require.NotNil(t, scheme)
			msg, sig := decode(v.MessageHex), decode(v.SignatureHex)
			require.Len(t, decode(v.SeedHex), scheme.SeedSize())
			require.Len(t, sig, scheme.SignatureSize())

			pk, err := scheme.UnmarshalBinaryPublicKey(decode(v.PublicKeyHex))
			require.NoError(t, err)
			require.True(t, scheme.Verify(pk, msg, sig, nil))
			for _, i := range []int{0, len(sig) - 1} {
				bad := append([]byte{}, sig...)
				bad[i] ^= 0xff
				require.False(t, scheme.Verify(pk, msg, bad, nil))
			}

			sk, err := scheme.UnmarshalBinaryPrivateKey(decode(v.PrivateKeyHex))
			require.NoError(t, err)
			ours := scheme.Sign(sk, msg, nil)
			require.NotEqual(t, sig, ours, "signing is randomized")
			require.True(t, scheme.Verify(pk, msg, ours, nil))
		})
	}
}
