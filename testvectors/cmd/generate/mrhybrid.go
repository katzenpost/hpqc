//go:build !thinclient

// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/katzenpost/hpqc/kem"
	hpqcmlkem768 "github.com/katzenpost/hpqc/kem/mlkem768"
	"github.com/katzenpost/hpqc/kem/mrhybrid"
	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
)

// ===== Multi-recipient hybrid (kem/mrhybrid) =====
//
// Over hpqc's registered "MLKEM768-X25519" (X25519 under the blake2b-xof
// adapter PRF, combined with ML-KEM-768). Every random input comes from a
// fixed label: the recipients' keys, the message key, each recipient's
// deterministic encapsulation seed and each reply's salt. So the file is
// the same on every run, which TestMultiRecipientHybridVectorsReproducible
// checks.
//
// The generator also transcribes the construction from
// kem/mrhybrid/README.md over golang.org/x/crypto (mrhybridSpec), checks
// every byte kem/mrhybrid produces against it, and builds the rejection
// cases with it, since those need a dishonest sender or recipient.

type mrhybridRecipient struct {
	X25519PrivateKeyHex  string `json:"x25519_private_key_hex"`
	MLKEMDHex            string `json:"mlkem_d_hex"`
	MLKEMZHex            string `json:"mlkem_z_hex"`
	PublicKeyHex         string `json:"public_key_hex"`
	EncapsulationSeedHex string `json:"encapsulation_seed_hex"`
	KEMCiphertextHex     string `json:"kem_ciphertext_hex"`
	SharedSecretHex      string `json:"shared_secret_hex"`
	DEKHex               string `json:"dek_hex"`
	DerivedKeyHex        string `json:"derived_key_hex"`
}

type mrhybridReply struct {
	Recipient    int    `json:"recipient"`
	From         string `json:"from"`
	ADHex        string `json:"ad_hex"`
	SaltHex      string `json:"salt_hex"`
	PlaintextHex string `json:"plaintext_hex"`
	ReplyHex     string `json:"reply_hex"`
}

type mrhybridRejection struct {
	Name          string `json:"name"`
	Recipient     int    `json:"recipient"`
	CiphertextHex string `json:"ciphertext_cbor_hex"`
}

type mrhybridReplyRejection struct {
	Name      string `json:"name"`
	Recipient int    `json:"recipient"`
	From      string `json:"from"`
	ADHex     string `json:"ad_hex"`
	ReplyHex  string `json:"reply_hex"`
}

type mrhybridVector struct {
	Name            string                   `json:"name"`
	PayloadHex      string                   `json:"payload_hex"`
	MessageKeyHex   string                   `json:"message_key_hex"`
	Recipients      []mrhybridRecipient      `json:"recipients"`
	EnvelopeHex     string                   `json:"envelope_hex"`
	CiphertextHex   string                   `json:"ciphertext_cbor_hex"`
	Replies         []mrhybridReply          `json:"replies"`
	Rejections      []mrhybridRejection      `json:"rejections"`
	ReplyRejections []mrhybridReplyRejection `json:"reply_rejections"`
}

func genMultiRecipientHybrid() vectorFile {
	k := kemschemes.ByName("MLKEM768-X25519")
	s := mrhybrid.NewScheme(k)
	spec := newMRHybridSpec(k.Name())
	seedSize, err := kem.EncapsulationSeedSize(k)
	must(err)
	cases := []struct {
		name    string
		n       int
		payload []byte
	}{
		{"mrhybrid_case_1", 1, []byte{}},
		{"mrhybrid_case_2", 2, []byte("one payload, two recipients")},
		{"mrhybrid_case_3", 3, bytes.Repeat([]byte("three recipients "), 8)},
	}
	vs := make([]mrhybridVector, 0, len(cases))
	for ci, c := range cases {
		label := func(what string) string { return fmt.Sprintf("%s %s", c.name, what) }
		pks := make([]kem.PublicKey, c.n)
		sks := make([]kem.PrivateKey, c.n)
		rs := make([]mrhybridRecipient, c.n)
		msgKey := deterministicBytes("mrhybrid", label("message key"), mrhybrid.KeySize)
		entropy := bytes.Clone(msgKey)
		for i := range c.n {
			x := adapterScalar(fmt.Sprintf("mrhybrid x25519 %d %d", ci+1, i+1))
			d := label32(fmt.Sprintf("mrhybrid mlkem d %d %d", ci+1, i+1))
			z := label32(fmt.Sprintf("mrhybrid mlkem z %d %d", ci+1, i+1))
			sks[i] = mrhybridPrivateKey(k, x, d, z)
			pks[i] = sks[i].Public()
			seed := deterministicBytes("mrhybrid", label(fmt.Sprintf("encapsulation seed %d", i)), seedSize)
			entropy = append(entropy, seed...)
			rs[i] = mrhybridRecipient{
				X25519PrivateKeyHex:  hex.EncodeToString(x),
				MLKEMDHex:            hex.EncodeToString(d),
				MLKEMZHex:            hex.EncodeToString(z),
				PublicKeyHex:         hex.EncodeToString(mrhybridPublicKey(pks[i])),
				EncapsulationSeedHex: hex.EncodeToString(seed),
			}
		}
		derived, ct, err := s.EncapsulateWithEntropy(pks, c.payload, bytes.NewReader(entropy))
		must(err)

		envelope := spec.envelope(msgKey, c.payload)
		mrhybridCheck(c.name+" envelope", envelope, ct.Envelope)
		dekKeys := make([][]byte, c.n)
		for i := range c.n {
			ss, err := k.Decapsulate(sks[i], ct.KEMCiphertexts[i])
			must(err)
			var reply []byte
			dekKeys[i], reply = spec.recipient(ss, ct.KEMCiphertexts[i], mrhybridPublicKey(pks[i]))
			mrhybridCheck(c.name+" derived key", reply, derived[i])
			mrhybridCheck(c.name+" dek", spec.dek(dekKeys[i], envelope, msgKey), ct.DEKCiphertexts[i])
			for _, open := range []func() ([]byte, []byte, error){
				func() ([]byte, []byte, error) { return s.Decapsulate(sks[i], ct.ForRecipient(i)) },
				func() ([]byte, []byte, error) { return s.DecapsulateIndex(sks[i], ct, i) },
				func() ([]byte, []byte, error) { return s.TrialDecapsulate(sks[i], ct, c.n) },
			} {
				got, payload, err := open()
				must(err)
				mrhybridCheck(c.name+" decapsulated key", derived[i], got)
				mrhybridCheck(c.name+" payload", c.payload, payload)
			}
			rs[i].KEMCiphertextHex = hex.EncodeToString(ct.KEMCiphertexts[i])
			rs[i].SharedSecretHex = hex.EncodeToString(ss)
			rs[i].DEKHex = hex.EncodeToString(ct.DEKCiphertexts[i])
			rs[i].DerivedKeyHex = hex.EncodeToString(derived[i])
		}

		// Replies: recipient 0 and the sender in both directions, and the
		// last recipient to the sender.
		var replies []mrhybridReply
		replyTo := func(r int, from mrhybrid.Role, fromName, ad string) {
			salt := deterministicBytes("mrhybrid", label(fmt.Sprintf("reply %d salt", len(replies))), mrhybrid.ReplySaltSize)
			pt := []byte(fmt.Sprintf("%s reply %d from the %s", c.name, len(replies), fromName))
			reply, err := s.SealReplyWithEntropy(derived[r], from, pt, []byte(ad), bytes.NewReader(salt))
			must(err)
			mrhybridCheck(c.name+" reply", spec.reply(derived[r], fromName, salt, []byte(ad), pt), reply)
			got, err := s.OpenReply(derived[r], from, reply, []byte(ad))
			must(err)
			mrhybridCheck(c.name+" opened reply", pt, got)
			replies = append(replies, mrhybridReply{
				Recipient: r, From: fromName, ADHex: hex.EncodeToString([]byte(ad)),
				SaltHex: hex.EncodeToString(salt), PlaintextHex: hex.EncodeToString(pt),
				ReplyHex: hex.EncodeToString(reply),
			})
		}
		replyTo(0, mrhybrid.Recipient, "recipient", "seq=1")
		replyTo(0, mrhybrid.Sender, "sender", "")
		replyTo(c.n-1, mrhybrid.Recipient, "recipient", "seq=2")

		// Ciphertexts that must not open, each handed to one recipient
		// as a one-pair ciphertext.
		last := c.n - 1
		otherKey := deterministicBytes("mrhybrid", label("other message key"), mrhybrid.KeySize)
		otherBody := spec.envelope(otherKey, c.payload)[mrhybrid.CommitmentSize:]
		spliced := append(bytes.Clone(envelope[:mrhybrid.CommitmentSize]), otherBody...)
		unopenable := append(bytes.Clone(envelope[:mrhybrid.CommitmentSize]), make([]byte, mrhybrid.TagSize+len(c.payload))...)
		rejections := []mrhybridRejection{
			// Review finding 1: a recipient, who knows the message key,
			// seals a new envelope under it and hands it to another
			// recipient with that recipient's own KEM ciphertext and DEK.
			mrhybridReject("envelope rewritten under the message key", last, &mrhybrid.Ciphertext{
				KEMCiphertexts: [][]byte{ct.KEMCiphertexts[last]},
				DEKCiphertexts: [][]byte{ct.DEKCiphertexts[last]},
				Envelope:       spec.envelope(msgKey, []byte("a payload the sender did not send")),
			}),
			// Review finding 3: a sender wraps a message key the
			// envelope does not commit to, and an envelope body that
			// opens under it.
			mrhybridReject("dek wraps a message key the envelope does not commit to", 0, &mrhybrid.Ciphertext{
				KEMCiphertexts: [][]byte{ct.KEMCiphertexts[0]},
				DEKCiphertexts: [][]byte{spec.dek(dekKeys[0], spliced, otherKey)},
				Envelope:       spliced,
			}),
			// The DEK and commitment check out; the envelope body does
			// not open.
			mrhybridReject("envelope body does not open", 0, &mrhybrid.Ciphertext{
				KEMCiphertexts: [][]byte{ct.KEMCiphertexts[0]},
				DEKCiphertexts: [][]byte{spec.dek(dekKeys[0], unopenable, msgKey)},
				Envelope:       unopenable,
			}),
			mrhybridReject("commitment changed", 0, mrhybridChanged(ct.ForRecipient(0), func(c *mrhybrid.Ciphertext) { c.Envelope[0] ^= 1 })),
		}
		if c.n > 1 {
			rejections = append(rejections, mrhybridReject("another recipient's pair", 0, ct.ForRecipient(1)))
		}
		for _, r := range rejections {
			rc, err := mrhybrid.CiphertextFromBytes(s, mustHex(r.CiphertextHex))
			must(err)
			if _, _, err := s.Decapsulate(sks[r.Recipient], rc); err != mrhybrid.ErrDecryptFailed {
				panic(fmt.Sprintf("mrhybrid vector %s: rejection %q: %v", c.name, r.Name, err))
			}
		}

		// Replies that must not open. Review finding 2: a DEK is not a
		// reply, and a reply does not open in the other direction.
		fromRecipient := mustHex(replies[0].ReplyHex)
		replyRejections := []mrhybridReplyRejection{
			{Name: "dek opened as a reply from the sender", Recipient: 0, From: "sender", ReplyHex: rs[0].DEKHex},
			{Name: "dek opened as a reply from the recipient", Recipient: 0, From: "recipient", ReplyHex: rs[0].DEKHex},
			{Name: "reply reflected to its sealer", Recipient: 0, From: "sender", ADHex: replies[0].ADHex, ReplyHex: hex.EncodeToString(fromRecipient)},
			{Name: "reply opened with other associated data", Recipient: 0, From: "recipient", ADHex: hex.EncodeToString([]byte("seq=2")), ReplyHex: hex.EncodeToString(fromRecipient)},
		}
		for _, r := range replyRejections {
			from := mrhybrid.Sender
			if r.From == "recipient" {
				from = mrhybrid.Recipient
			}
			if _, err := s.OpenReply(derived[r.Recipient], from, mustHex(r.ReplyHex), mustHex(r.ADHex)); err != mrhybrid.ErrDecryptFailed {
				panic(fmt.Sprintf("mrhybrid vector %s: reply rejection %q: %v", c.name, r.Name, err))
			}
		}

		vs = append(vs, mrhybridVector{
			Name:            c.name,
			PayloadHex:      hex.EncodeToString(c.payload),
			MessageKeyHex:   hex.EncodeToString(msgKey),
			Recipients:      rs,
			EnvelopeHex:     hex.EncodeToString(ct.Envelope),
			CiphertextHex:   hex.EncodeToString(ct.Marshal()),
			Replies:         replies,
			Rejections:      rejections,
			ReplyRejections: replyRejections,
		})
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "multirecipient_hybrid_v2_mlkem768_x25519",
		Description: "Multi-recipient hybrid encryption, construction MultiRecipientHybrid-v2 " +
			"(kem/mrhybrid/README.md: HKDF-SHA-256, ChaCha20-Poly1305, a commitment to the " +
			"message key, and SHA-256(envelope) in every DEK's associated data) over hpqc's " +
			"MLKEM768-X25519 (X25519 KEM adapter with the blake2b-xof PRF, ML-KEM-768 from seed " +
			"(d, z)). Each recipient's private key is its X25519 scalar and ML-KEM-768 (d, z). " +
			"Encapsulation reads message_key then each recipient's encapsulation_seed, in order, " +
			"for the KEM's deterministic encapsulation, and yields ciphertext_cbor exactly. Each " +
			"recipient decapsulates its pair to derived_key and the payload. Each reply is sealed " +
			"under the recipient's derived_key by the party named in from, with salt and the " +
			"associated data ad, and opens back to plaintext. Every rejection is a one-pair " +
			"ciphertext that its recipient must fail to decapsulate, and every reply rejection " +
			"must fail to open under the recipient's derived_key as a reply from from.",
		Vectors: vs,
	}
}

func mrhybridReject(name string, recipient int, c *mrhybrid.Ciphertext) mrhybridRejection {
	return mrhybridRejection{Name: name, Recipient: recipient, CiphertextHex: hex.EncodeToString(c.Marshal())}
}

func mrhybridChanged(c *mrhybrid.Ciphertext, f func(c *mrhybrid.Ciphertext)) *mrhybrid.Ciphertext {
	out := &mrhybrid.Ciphertext{Envelope: bytes.Clone(c.Envelope)}
	for i := range c.KEMCiphertexts {
		out.KEMCiphertexts = append(out.KEMCiphertexts, bytes.Clone(c.KEMCiphertexts[i]))
		out.DEKCiphertexts = append(out.DEKCiphertexts, bytes.Clone(c.DEKCiphertexts[i]))
	}
	f(out)
	return out
}

func mrhybridCheck(what string, want, got []byte) {
	if !bytes.Equal(want, got) {
		panic(fmt.Sprintf("mrhybrid vector: %s: kem/mrhybrid disagrees with the README construction", what))
	}
}

func mrhybridPublicKey(pk kem.PublicKey) []byte {
	b, err := pk.MarshalBinary()
	must(err)
	return b
}

// mrhybridPrivateKey builds an MLKEM768-X25519 private key from an X25519
// scalar and an ML-KEM-768 seed (d, z).
func mrhybridPrivateKey(k kem.Scheme, x, d, z []byte) kem.PrivateKey {
	_, mlkemSk := hpqcmlkem768.Scheme().DeriveKeyPair(append(append([]byte{}, d...), z...))
	mlkemBytes, err := mlkemSk.MarshalBinary()
	must(err)
	sk, err := k.UnmarshalBinaryPrivateKey(append(append([]byte{}, x...), mlkemBytes...))
	must(err)
	return sk
}

// mrhybridSpec transcribes the construction in kem/mrhybrid/README.md over
// golang.org/x/crypto, independently of kem/mrhybrid's code.
type mrhybridSpec struct{ suiteID []byte }

func newMRHybridSpec(kemName string) mrhybridSpec {
	return mrhybridSpec{suiteID: specFields(nil, []byte("MultiRecipientHybrid-v2"), []byte(kemName))}
}

// specFields is fields(): each field as u32be(length) ‖ bytes.
func specFields(dst []byte, fields ...[]byte) []byte {
	for _, f := range fields {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(f)))
		dst = append(dst, f...)
	}
	return dst
}

func (m mrhybridSpec) labeled(label string, fields ...[]byte) []byte {
	return specFields(bytes.Clone(m.suiteID), append([][]byte{[]byte(label)}, fields...)...)
}

func (m mrhybridSpec) extract(label string, fields ...[]byte) []byte {
	return hkdf.Extract(sha256.New, m.labeled(label, fields...), nil)
}

func (m mrhybridSpec) expand(prk []byte, n int, label string, fields ...[]byte) []byte {
	info := append(binary.BigEndian.AppendUint16(nil, uint16(n)), m.labeled(label, fields...)...)
	out := make([]byte, n)
	_, err := io.ReadFull(hkdf.Expand(sha256.New, prk, info), out)
	must(err)
	return out
}

func (m mrhybridSpec) seal(key, ad, plaintext []byte) []byte {
	aead, err := chacha20poly1305.New(key)
	must(err)
	return aead.Seal(nil, make([]byte, chacha20poly1305.NonceSize), plaintext, ad)
}

func (m mrhybridSpec) envelope(msgKey, payload []byte) []byte {
	prk := m.extract("message", msgKey)
	envelopeKey := m.expand(prk, 32, "envelope key")
	commitment := m.expand(prk, 32, "key commitment")
	return append(commitment, m.seal(envelopeKey, m.labeled("envelope"), payload)...)
}

func (m mrhybridSpec) recipient(ss, kemCt, pk []byte) (dekKey, replySecret []byte) {
	prk := m.extract("recipient", ss, kemCt, pk)
	return m.expand(prk, 32, "dek key"), m.expand(prk, 32, "reply secret")
}

func (m mrhybridSpec) dek(dekKey, envelope, msgKey []byte) []byte {
	h := sha256.Sum256(envelope)
	return m.seal(dekKey, m.labeled("dek", h[:]), msgKey)
}

func (m mrhybridSpec) reply(replySecret []byte, from string, salt, ad, plaintext []byte) []byte {
	direction := map[string]string{"sender": "sender to recipient", "recipient": "recipient to sender"}[from]
	key := m.expand(replySecret, 32, direction, salt)
	return append(bytes.Clone(salt), m.seal(key, m.labeled(direction, ad), plaintext)...)
}
