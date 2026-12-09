// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package schemes

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"

	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/nike/hybrid"
)

// The golden file pins the wire bytes of every registered hybrid NIKE:
// keys generated from a fixed entropy stream, the shared secret between two
// such keys and the blinded public key. It was generated with the two-leg
// implementation before nike/hybrid was generalised to N legs, so a change
// to key layout, secret concatenation or degenerate-key handling fails here.
//
// Regenerate with: go test ./nike/schemes -run TestHybridNIKEGolden -update
var updateGolden = flag.Bool("update", false, "rewrite testdata/hybrid_golden.json from the current code")

const hybridGoldenPath = "testdata/hybrid_golden.json"

type hybridGoldenVector struct {
	Scheme                string `json:"scheme"`
	PublicKeySize         int    `json:"public_key_size"`
	PrivateKeySize        int    `json:"private_key_size"`
	AlicePrivateKeyHex    string `json:"alice_private_key_hex"`
	AlicePublicKeyHex     string `json:"alice_public_key_hex"`
	BobPrivateKeyHex      string `json:"bob_private_key_hex"`
	BobPublicKeyHex       string `json:"bob_public_key_hex"`
	SharedSecretHex       string `json:"shared_secret_hex"`
	BlindingFactorHex     string `json:"blinding_factor_hex"`
	BlindedAlicePublicHex string `json:"blinded_alice_public_key_hex"`
}

type hybridGoldenFile struct {
	Description string               `json:"description"`
	Vectors     []hybridGoldenVector `json:"vectors"`
}

// goldenReader is an infinite deterministic byte stream keyed by a label, so
// that GenerateKeyPairFromEntropy is reproducible across runs and ports.
func goldenReader(label string) blake2b.XOF {
	xof, err := blake2b.NewXOF(blake2b.OutputLengthUnknown, nil)
	if err != nil {
		panic(err)
	}
	xof.Write([]byte("hpqc-nike-hybrid-golden-"))
	xof.Write([]byte(label))
	return xof
}

func registeredHybrids() []nike.Scheme {
	var out []nike.Scheme
	for _, s := range All() {
		if _, ok := s.(*hybrid.Scheme); ok {
			out = append(out, s)
		}
	}
	return out
}

func computeHybridGolden(t *testing.T, s nike.Scheme) hybridGoldenVector {
	name := s.Name()
	alicePub, alicePriv, err := s.GenerateKeyPairFromEntropy(goldenReader(name + "/alice"))
	require.NoError(t, err)
	bobPub, bobPriv, err := s.GenerateKeyPairFromEntropy(goldenReader(name + "/bob"))
	require.NoError(t, err)
	_, factor, err := s.GenerateKeyPairFromEntropy(goldenReader(name + "/blind"))
	require.NoError(t, err)

	ss := s.DeriveSecret(alicePriv, bobPub)
	require.Equal(t, ss, s.DeriveSecret(bobPriv, alicePub), "%s: DeriveSecret is not symmetric", name)

	blinded := s.Blind(alicePub, factor)
	require.NotNil(t, blinded, "%s: Blind returned nil", name)

	return hybridGoldenVector{
		Scheme:                name,
		PublicKeySize:         s.PublicKeySize(),
		PrivateKeySize:        s.PrivateKeySize(),
		AlicePrivateKeyHex:    hex.EncodeToString(alicePriv.Bytes()),
		AlicePublicKeyHex:     hex.EncodeToString(alicePub.Bytes()),
		BobPrivateKeyHex:      hex.EncodeToString(bobPriv.Bytes()),
		BobPublicKeyHex:       hex.EncodeToString(bobPub.Bytes()),
		SharedSecretHex:       hex.EncodeToString(ss),
		BlindingFactorHex:     hex.EncodeToString(factor.Bytes()),
		BlindedAlicePublicHex: hex.EncodeToString(blinded.Bytes()),
	}
}

func TestHybridNIKEGolden(t *testing.T) {
	hybrids := registeredHybrids()
	require.NotEmpty(t, hybrids, "no hybrid NIKEs registered")

	if *updateGolden {
		f := hybridGoldenFile{
			Description: "Deterministic outputs of every registered hybrid NIKE. Keys come from " +
				"GenerateKeyPairFromEntropy over BLAKE2b-XOF(\"hpqc-nike-hybrid-golden-\" || scheme || \"/alice\" | \"/bob\" | \"/blind\"). " +
				"shared_secret is DeriveSecret(alice, bobPub); blinded_alice_public_key is Blind(alicePub, blinding_factor). " +
				"Any change to these bytes breaks compatibility with deployed keys and secrets.",
		}
		for _, s := range hybrids {
			f.Vectors = append(f.Vectors, computeHybridGolden(t, s))
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		require.NoError(t, enc.Encode(&f))
		require.NoError(t, os.MkdirAll(filepath.Dir(hybridGoldenPath), 0o755))
		require.NoError(t, os.WriteFile(hybridGoldenPath, buf.Bytes(), 0o644))
		t.Logf("wrote %d vectors to %s", len(f.Vectors), hybridGoldenPath)
		return
	}

	raw, err := os.ReadFile(hybridGoldenPath)
	require.NoError(t, err)
	var f hybridGoldenFile
	require.NoError(t, json.Unmarshal(raw, &f))

	byName := make(map[string]hybridGoldenVector, len(f.Vectors))
	for _, v := range f.Vectors {
		byName[v.Scheme] = v
	}
	for _, s := range hybrids {
		want, ok := byName[s.Name()]
		require.True(t, ok, "no golden vector for registered hybrid %q; run with -update", s.Name())
		got := computeHybridGolden(t, s)
		require.Equal(t, want, got, "%s: output bytes differ from golden file", s.Name())

		// The recorded keys must also load back through the scheme and
		// reproduce the same secret and blinded key.
		alicePriv, err := s.UnmarshalBinaryPrivateKey(mustHex(t, want.AlicePrivateKeyHex))
		require.NoError(t, err)
		bobPub, err := s.UnmarshalBinaryPublicKey(mustHex(t, want.BobPublicKeyHex))
		require.NoError(t, err)
		require.Equal(t, want.SharedSecretHex, hex.EncodeToString(s.DeriveSecret(alicePriv, bobPub)))
		require.Equal(t, want.AlicePublicKeyHex, hex.EncodeToString(alicePriv.Public().Bytes()))
		require.Equal(t, want.AlicePublicKeyHex, hex.EncodeToString(s.DerivePublicKey(alicePriv).Bytes()))
	}
	require.Len(t, f.Vectors, len(hybrids), "golden file has vectors for unregistered schemes")
}

func mustHex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}
