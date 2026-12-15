// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package mrhybrid

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"

	"github.com/katzenpost/chacha20poly1305"

	"github.com/katzenpost/hpqc/util"
)

// protocolLabel names this construction and its wire format in every KDF
// input and every associated data string. See README.md for the full
// construction.
const protocolLabel = "MultiRecipientHybrid-v2"

// The labels of the key schedule. Each key and each associated data string
// has its own label, so no two of them can collide.
const (
	labelMessage           = "message"
	labelEnvelopeKey       = "envelope key"
	labelCommitment        = "key commitment"
	labelEnvelope          = "envelope"
	labelRecipient         = "recipient"
	labelDEKKey            = "dek key"
	labelReplySecret       = "reply secret"
	labelDEK               = "dek"
	labelSenderToRecipient = "sender to recipient"
	labelRecipientToSender = "recipient to sender"
)

// zeroNonce is the nonce of every AEAD call. Each AEAD key in the
// construction seals exactly one message, so a fixed nonce never repeats
// under a key.
var zeroNonce [chacha20poly1305.NonceSize]byte

// newAEAD is a variable so a test can check that every instance is wiped.
var newAEAD = chacha20poly1305.New

// appendFields appends each field as a 4-byte big-endian length and the
// field's bytes. Every KDF input and associated data string is built from
// it, so no two field lists encode to the same bytes.
func appendFields(dst []byte, fields ...[]byte) []byte {
	for _, f := range fields {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(f)))
		dst = append(dst, f...)
	}
	return dst
}

// suiteID is fields(protocolLabel, the KEM's name).
func (s *Scheme) suiteID() []byte {
	return appendFields(nil, []byte(protocolLabel), []byte(s.kem.Name()))
}

// labeled returns suiteID ‖ fields(label, fields...): an associated data
// string, and the labelled part of every KDF input.
func (s *Scheme) labeled(label string, fields ...[]byte) []byte {
	return appendFields(s.suiteID(), append([][]byte{[]byte(label)}, fields...)...)
}

// labeledExtract is HKDF-Extract-SHA-256 with an empty salt over
// suiteID ‖ fields(label, fields...), after RFC 9180's LabeledExtract.
func (s *Scheme) labeledExtract(label string, fields ...[]byte) []byte {
	ikm := s.labeled(label, fields...)
	defer util.ExplicitBzero(ikm)
	prk, err := hkdf.Extract(sha256.New, ikm, nil)
	if err != nil {
		// Unreachable: HKDF-Extract-SHA-256 fails on no input.
		panic("mrhybrid: HKDF-Extract: " + err.Error())
	}
	return prk
}

// labeledExpand is HKDF-Expand-SHA-256 of n bytes with the info string
// u16(n) ‖ suiteID ‖ fields(label, fields...), after RFC 9180's
// LabeledExpand.
func (s *Scheme) labeledExpand(prk []byte, n int, label string, fields ...[]byte) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, s.labeled(label, fields...)...)
	okm, err := hkdf.Expand(sha256.New, prk, string(info), n)
	if err != nil {
		// Unreachable: n is at most KeySize, far below HKDF's limit.
		panic("mrhybrid: HKDF-Expand: " + err.Error())
	}
	return okm
}

// messageKeys derives the envelope's AEAD key and the commitment to the
// message key from the message key.
func (s *Scheme) messageKeys(msgKey []byte) (envelopeKey, commitment []byte) {
	prk := s.labeledExtract(labelMessage, msgKey)
	defer util.ExplicitBzero(prk)
	return s.labeledExpand(prk, KeySize, labelEnvelopeKey),
		s.labeledExpand(prk, CommitmentSize, labelCommitment)
}

// recipientKeys derives a recipient's DEK key and reply secret from its
// KEM shared secret, KEM ciphertext and encoded public key.
func (s *Scheme) recipientKeys(ss, kemCiphertext, publicKey []byte) (dekKey, replySecret []byte) {
	prk := s.labeledExtract(labelRecipient, ss, kemCiphertext, publicKey)
	defer util.ExplicitBzero(prk)
	return s.labeledExpand(prk, KeySize, labelDEKKey),
		s.labeledExpand(prk, KeySize, labelReplySecret)
}

// replyKey derives the one-message AEAD key of a reply from the reply
// secret, the direction's label and the reply's salt.
func (s *Scheme) replyKey(replySecret []byte, direction string, salt []byte) []byte {
	return s.labeledExpand(replySecret, KeySize, direction, salt)
}

// envelopeAD is the associated data of the envelope.
func (s *Scheme) envelopeAD() []byte {
	return s.labeled(labelEnvelope)
}

// dekAD is the associated data of every DEK: it carries the envelope's
// SHA-256 digest, so a DEK opens only with the envelope it was made for.
func (s *Scheme) dekAD(envelope []byte) []byte {
	h := sha256.Sum256(envelope)
	return s.labeled(labelDEK, h[:])
}

// sealOnce seals plaintext under a key that seals nothing else, and wipes
// the AEAD's copy of the key.
func sealOnce(key, ad, plaintext []byte) []byte {
	aead, err := newAEAD(key)
	if err != nil {
		// Unreachable: every key passed here is KeySize bytes.
		panic("mrhybrid: " + err.Error())
	}
	defer aead.Reset()
	return aead.Seal(nil, zeroNonce[:], plaintext, ad)
}

// openOnce opens a ciphertext made by sealOnce, and wipes the AEAD's copy
// of the key. It returns 1 if the ciphertext opened and 0 if not.
func openOnce(key, ad, ciphertext []byte) ([]byte, int) {
	aead, err := newAEAD(key)
	if err != nil {
		// Unreachable: every key passed here is KeySize bytes.
		panic("mrhybrid: " + err.Error())
	}
	defer aead.Reset()
	plaintext, err := aead.Open(nil, zeroNonce[:], ciphertext, ad)
	if err != nil {
		return nil, 0
	}
	return plaintext, 1
}
