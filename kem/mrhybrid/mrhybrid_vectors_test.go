// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package mrhybrid

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/mlkem768"
	"github.com/katzenpost/hpqc/kem/schemes"
)

type vectorFile struct {
	Primitive string `json:"primitive"`
	// CryptlibCommit pins vectors made by Cryptlib to the commit that made
	// them. hpqc's own vectors have none.
	CryptlibCommit string `json:"cryptlib_commit"`
	Vectors        []struct {
		Name          string `json:"name"`
		PayloadHex    string `json:"payload_hex"`
		MessageKeyHex string `json:"message_key_hex"`
		Recipients    []struct {
			X25519PrivateKeyHex  string `json:"x25519_private_key_hex"`
			MLKEMDHex            string `json:"mlkem_d_hex"`
			MLKEMZHex            string `json:"mlkem_z_hex"`
			PublicKeyHex         string `json:"public_key_hex"`
			EncapsulationSeedHex string `json:"encapsulation_seed_hex"`
			KEMCiphertextHex     string `json:"kem_ciphertext_hex"`
			SharedSecretHex      string `json:"shared_secret_hex"`
			DEKHex               string `json:"dek_hex"`
			DerivedKeyHex        string `json:"derived_key_hex"`
		} `json:"recipients"`
		EnvelopeHex   string `json:"envelope_hex"`
		CiphertextHex string `json:"ciphertext_cbor_hex"`
		Replies       []struct {
			Recipient    int    `json:"recipient"`
			From         string `json:"from"`
			ADHex        string `json:"ad_hex"`
			SaltHex      string `json:"salt_hex"`
			PlaintextHex string `json:"plaintext_hex"`
			ReplyHex     string `json:"reply_hex"`
		} `json:"replies"`
		Rejections []struct {
			Name          string `json:"name"`
			Recipient     int    `json:"recipient"`
			CiphertextHex string `json:"ciphertext_cbor_hex"`
		} `json:"rejections"`
		ReplyRejections []struct {
			Name      string `json:"name"`
			Recipient int    `json:"recipient"`
			From      string `json:"from"`
			ADHex     string `json:"ad_hex"`
			ReplyHex  string `json:"reply_hex"`
		} `json:"reply_rejections"`
	} `json:"vectors"`
}

func unhex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func role(t *testing.T, from string) Role {
	switch from {
	case "sender":
		return Sender
	case "recipient":
		return Recipient
	}
	t.Fatalf("unknown role %q", from)
	return 0
}

// privateKey builds an MLKEM768-X25519 private key from an X25519 scalar
// and an ML-KEM-768 seed (d, z).
func privateKey(t *testing.T, k kem.Scheme, x, d, z []byte) kem.PrivateKey {
	_, mlkemSk := mlkem768.Scheme().DeriveKeyPair(append(append([]byte{}, d...), z...))
	mlkemBytes, err := mlkemSk.MarshalBinary()
	require.NoError(t, err)
	sk, err := k.UnmarshalBinaryPrivateKey(append(append([]byte{}, x...), mlkemBytes...))
	require.NoError(t, err)
	return sk
}

// checkVectors checks a vector file over MLKEM768-X25519. With reproduce,
// it also re-encapsulates from the recorded message key and seeds and
// re-seals every reply from its salt, and requires the same bytes; that
// holds for vectors made with hpqc's deterministic encapsulation.
func checkVectors(t *testing.T, path string, reproduce bool) vectorFile {
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var f vectorFile
	require.NoError(t, json.Unmarshal(raw, &f))
	require.Equal(t, "multirecipient_hybrid_v2_mlkem768_x25519", f.Primitive)
	require.NotEmpty(t, f.Vectors)

	k := schemes.ByName("MLKEM768-X25519")
	s := NewScheme(k)
	for _, v := range f.Vectors {
		n := len(v.Recipients)
		require.NotZero(t, n, v.Name)
		ct, err := CiphertextFromBytes(s, unhex(t, v.CiphertextHex))
		require.NoError(t, err, v.Name)
		require.Equal(t, unhex(t, v.EnvelopeHex), ct.Envelope, v.Name)
		require.Len(t, ct.KEMCiphertexts, n, v.Name)

		sks := make([]kem.PrivateKey, n)
		pks := make([]kem.PublicKey, n)
		entropy := unhex(t, v.MessageKeyHex)
		for i, r := range v.Recipients {
			sks[i] = privateKey(t, k, unhex(t, r.X25519PrivateKeyHex), unhex(t, r.MLKEMDHex), unhex(t, r.MLKEMZHex))
			pks[i] = sks[i].Public()
			require.Equal(t, unhex(t, r.PublicKeyHex), publicKeyBytes(t, pks[i]), "%s recipient %d", v.Name, i)
			require.Equal(t, unhex(t, r.KEMCiphertextHex), ct.KEMCiphertexts[i], "%s recipient %d", v.Name, i)
			require.Equal(t, unhex(t, r.DEKHex), ct.DEKCiphertexts[i], "%s recipient %d", v.Name, i)
			ss, err := k.Decapsulate(sks[i], ct.KEMCiphertexts[i])
			require.NoError(t, err)
			require.Equal(t, unhex(t, r.SharedSecretHex), ss, "%s recipient %d", v.Name, i)
			entropy = append(entropy, unhex(t, r.EncapsulationSeedHex)...)

			for name, open := range map[string]func() ([]byte, []byte, error){
				"Decapsulate":      func() ([]byte, []byte, error) { return s.Decapsulate(sks[i], ct.ForRecipient(i)) },
				"DecapsulateIndex": func() ([]byte, []byte, error) { return s.DecapsulateIndex(sks[i], ct, i) },
				"TrialDecapsulate": func() ([]byte, []byte, error) { return s.TrialDecapsulate(sks[i], ct, n) },
			} {
				derived, payload, err := open()
				require.NoError(t, err, "%s recipient %d %s", v.Name, i, name)
				require.Equal(t, unhex(t, r.DerivedKeyHex), derived, "%s recipient %d %s", v.Name, i, name)
				require.True(t, bytes.Equal(unhex(t, v.PayloadHex), payload), "%s recipient %d %s", v.Name, i, name)
			}
		}
		if reproduce {
			derived, ct2, err := s.EncapsulateWithEntropy(pks, unhex(t, v.PayloadHex), bytes.NewReader(entropy))
			require.NoError(t, err, v.Name)
			require.Equal(t, unhex(t, v.CiphertextHex), ct2.Marshal(), v.Name)
			for i, r := range v.Recipients {
				require.Equal(t, unhex(t, r.DerivedKeyHex), derived[i], "%s recipient %d", v.Name, i)
			}
		}

		require.NotEmpty(t, v.Replies, v.Name)
		for _, r := range v.Replies {
			key := unhex(t, v.Recipients[r.Recipient].DerivedKeyHex)
			got, err := s.OpenReply(key, role(t, r.From), unhex(t, r.ReplyHex), unhex(t, r.ADHex))
			require.NoError(t, err, v.Name)
			require.Equal(t, unhex(t, r.PlaintextHex), got, v.Name)
			if reproduce {
				reply, err := s.SealReplyWithEntropy(key, role(t, r.From), unhex(t, r.PlaintextHex), unhex(t, r.ADHex), bytes.NewReader(unhex(t, r.SaltHex)))
				require.NoError(t, err, v.Name)
				require.Equal(t, unhex(t, r.ReplyHex), reply, v.Name)
			}
		}

		require.NotEmpty(t, v.Rejections, v.Name)
		for _, r := range v.Rejections {
			c, err := CiphertextFromBytes(s, unhex(t, r.CiphertextHex))
			require.NoError(t, err, "%s: %s", v.Name, r.Name)
			_, _, err = s.Decapsulate(sks[r.Recipient], c)
			require.Equal(t, ErrDecryptFailed, err, "%s: %s", v.Name, r.Name)
		}
		require.NotEmpty(t, v.ReplyRejections, v.Name)
		for _, r := range v.ReplyRejections {
			key := unhex(t, v.Recipients[r.Recipient].DerivedKeyHex)
			_, err := s.OpenReply(key, role(t, r.From), unhex(t, r.ReplyHex), unhex(t, r.ADHex))
			require.Equal(t, ErrDecryptFailed, err, "%s: %s", v.Name, r.Name)
		}
	}
	return f
}

// TestVectors checks hpqc's own vectors (testvectors/cmd/generate), which
// are deterministic: every byte is reproduced from the recorded inputs.
func TestVectors(t *testing.T) {
	checkVectors(t, filepath.Join("testdata", "multirecipient_hybrid.json"), true)
}

// leanVectors is where Cryptlib's vectors go once Cryptlib implements
// this construction.
const leanVectors = "lean_multirecipient_hybrid_vectors.json"

// TestCryptlibVectors checks Cryptlib's vectors
// (Cryptlib/Primitives/MultiRecipientHybrid) against this implementation.
// It is pending until Cryptlib implements MultiRecipientHybrid-v2: the
// vectors Cryptlib made for the previous construction, at katzenpost/cryptlib
// a2abbed0495f06494a55e96d3d4b6bdcc8e1854b, cannot open under this one and
// were removed. A Cryptlib vector file must name the commit that made it.
func TestCryptlibVectors(t *testing.T) {
	path := filepath.Join("testdata", leanVectors)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		t.Skip("pending: Cryptlib's MultiRecipientHybrid does not implement MultiRecipientHybrid-v2 yet, " +
			"so there are no Cryptlib vectors to check; see kem/mrhybrid/README.md")
	}
	f := checkVectors(t, path, false)
	require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{40}$`), f.CryptlibCommit, "Cryptlib vectors must be pinned to a commit")
}
