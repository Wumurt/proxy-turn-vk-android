// SPDX-License-Identifier: MIT
// obfs_test.go — tests for the RTP obfuscation wire format and the replay window.
//
// Two things make these tests worth more than a round-trip smoke check:
//
//  1. The wire format is pinned against a reference implementation built here
//     from the spec in obfs.go's header comment, using nothing but stdlib and
//     chacha20poly1305. A round-trip through our own wrap/unwrap pair would
//     stay green if both sides drifted together; server/obfs.go is a separate
//     Go module with its own copy of this format and would not follow.
//  2. The nonce is derived from RTP header fields, so a repeat is a repeat of
//     an AEAD nonce, not just a duplicate packet. TestWrapNoncesStayUnique...
//     walks the packet counter across the 16-bit sequence wrap, where a naive
//     derivation starts repeating.

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

var testKey = bytes.Repeat([]byte{0x2b}, wrapKeyLen)

// referenceWrap builds a packet straight from the format documented at the top
// of obfs.go, without calling any helper from it. Padding is the single length
// byte, which is what obfsWrapPacket emits when PaddingMax is 0.
func referenceWrap(t *testing.T, key []byte, ssrc uint32, pt uint8, seq uint16, ts uint32, payload []byte) []byte {
	t.Helper()

	header := make([]byte, 12)
	header[0] = 0x80 | 0x20 // V=2, P=1, X=0, CC=0
	header[1] = pt & 0x7F
	binary.BigEndian.PutUint16(header[2:4], seq)
	binary.BigEndian.PutUint32(header[4:8], ts)
	binary.BigEndian.PutUint32(header[8:12], ssrc)

	nonce := make([]byte, 12)
	binary.BigEndian.PutUint32(nonce[0:4], ssrc)
	binary.BigEndian.PutUint16(nonce[4:6], seq)
	binary.BigEndian.PutUint32(nonce[8:12], ts)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	out := append([]byte(nil), header...)
	out = aead.Seal(out, nonce, payload, header)
	return append(out, 0x01) // padTotal = 1: the length byte itself
}

// referenceWrapExtended builds the 24-byte-header variant (RFC 8285 one-byte
// header extension, X bit set) that obfsUnwrapPacket still has to accept.
func referenceWrapExtended(t *testing.T, key []byte, ssrc uint32, pt uint8, seq uint16, ts uint32, payload []byte) []byte {
	t.Helper()

	header := make([]byte, 24)
	header[0] = 0x80 | 0x20 | 0x10 // V=2, P=1, X=1
	header[1] = pt & 0x7F
	binary.BigEndian.PutUint16(header[2:4], seq)
	binary.BigEndian.PutUint32(header[4:8], ts)
	binary.BigEndian.PutUint32(header[8:12], ssrc)
	binary.BigEndian.PutUint16(header[12:14], 0xBEDE) // one-byte-header profile
	binary.BigEndian.PutUint16(header[14:16], 2)      // 2 words of extension data
	copy(header[16:24], []byte{0x31, 0xaa, 0xbb, 0xcc, 0x22, 0xdd, 0xee, 0x00})

	nonce := make([]byte, 12)
	binary.BigEndian.PutUint32(nonce[0:4], ssrc)
	binary.BigEndian.PutUint16(nonce[4:6], seq)
	binary.BigEndian.PutUint32(nonce[8:12], ts)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	out := append([]byte(nil), header...)
	out = aead.Seal(out, nonce, payload, header)
	return append(out, 0x01)
}

func mustUnwrap(t *testing.T, key, wire []byte) []byte {
	t.Helper()
	dst := make([]byte, len(wire))
	n, err := obfsUnwrapPacket(key, wire, dst)
	if err != nil {
		t.Fatalf("obfsUnwrapPacket: %v", err)
	}
	return dst[:n]
}

// ─── Nonce derivation ───

func TestObfsBuildNonceLayout(t *testing.T) {
	got := obfsBuildNonce(0x01020304, 0x0506, 0x0708090a)
	want := []byte{
		0x01, 0x02, 0x03, 0x04, // SSRC
		0x05, 0x06, // SeqNum
		0x00, 0x00, // reserved zeros
		0x07, 0x08, 0x09, 0x0a, // Timestamp
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("nonce layout changed:\n got %s\nwant %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

func TestObfsBuildNonceIsInjectiveOverItsFields(t *testing.T) {
	base := obfsBuildNonce(1, 2, 3)
	for _, other := range [][]byte{
		obfsBuildNonce(2, 2, 3),
		obfsBuildNonce(1, 3, 3),
		obfsBuildNonce(1, 2, 4),
	} {
		if bytes.Equal(base, other) {
			t.Fatalf("distinct RTP fields produced the same nonce %s", hex.EncodeToString(base))
		}
	}
}

// ─── Wire format ───

func TestWrapMatchesReferenceWireFormat(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 0xdeadbeef, PayloadType: 111, PaddingMax: 0}
	state := &ObfsState{initSeq: 0x1234, initTs: 0x11223344}
	payload := []byte("nine bytes of DTLS, more or less")

	got, err := obfsWrapPacket(testKey, payload, cfg, state)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	want := referenceWrap(t, testKey, cfg.SSRC, cfg.PayloadType, 0x1234, 0x11223344, payload)

	if !bytes.Equal(got, want) {
		t.Fatalf("wire format drifted from the documented layout:\n got %s\nwant %s",
			hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

// goldenPacket freezes the wire format across both Go modules. server/obfs.go
// carries its own copy of this format and cannot share code with this one, so
// the same literal is asserted in server/obfs_test.go: if either side drifts,
// its own test fails. The bytes were produced by a third implementation
// (Python cryptography), not by either module.
const goldenPacket = "a06f123411223344deadbeef3b8711a220ecdf2aea4939ddb0f0e052a2ee426b9f7e4de5a7b8548740fd4bc6044d4897b752bf812c18e3dd7121ce6701"

func TestWrapMatchesGoldenPacket(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 0xdeadbeef, PayloadType: 111, PaddingMax: 0}
	state := &ObfsState{initSeq: 0x1234, initTs: 0x11223344}

	got, err := obfsWrapPacket(testKey, []byte("nine bytes of DTLS, more or less"), cfg, state)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if hex.EncodeToString(got) != goldenPacket {
		t.Fatalf("wire format drifted from the cross-module golden packet:\n got %s\nwant %s",
			hex.EncodeToString(got), goldenPacket)
	}
}

// The counter drives seq and ts; packet N must land on the fields the format
// promises, or a peer tracking the same counter decrypts garbage.
func TestWrapAdvancesSequenceAndTimestampPerPacket(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 7, PayloadType: 111, PaddingMax: 0}
	state := &ObfsState{initSeq: 100, initTs: 5000}

	for c := uint64(0); c < 4; c++ {
		wire, err := obfsWrapPacket(testKey, []byte("payload"), cfg, state)
		if err != nil {
			t.Fatalf("packet %d: %v", c, err)
		}
		wantSeq := uint16(100 + c)
		wantTs := uint32(5000 + c*960)
		if seq := binary.BigEndian.Uint16(wire[2:4]); seq != wantSeq {
			t.Errorf("packet %d: seq = %d, want %d", c, seq, wantSeq)
		}
		if ts := binary.BigEndian.Uint32(wire[4:8]); ts != wantTs {
			t.Errorf("packet %d: ts = %d, want %d", c, ts, wantTs)
		}
	}
}

func TestWrapSetsRTPHeaderBits(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}
	wire, err := obfsWrapPacket(testKey, []byte("x"), cfg, &ObfsState{})
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if v := wire[0] >> 6; v != 2 {
		t.Errorf("RTP version = %d, want 2", v)
	}
	if wire[0]&0x20 == 0 {
		t.Error("P bit clear, but wrap always appends a padding length byte")
	}
	if wire[0]&0x10 != 0 {
		t.Error("X bit set: this client must write the plain 12-byte header")
	}
	if cc := wire[0] & 0x0F; cc != 0 {
		t.Errorf("CC = %d, want 0", cc)
	}
}

func TestWrapMasksPayloadTypeToSevenBits(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 0xFF, PaddingMax: 0}
	wire, err := obfsWrapPacket(testKey, []byte("x"), cfg, &ObfsState{})
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	// Bit 7 of byte 1 is the RTP marker bit; leaking payload type into it
	// would make our packets stand out from a real OPUS stream.
	if wire[1]&0x80 != 0 {
		t.Errorf("marker bit set by payload type: byte1 = %#02x", wire[1])
	}
	if pt := wire[1] & 0x7F; pt != 0x7F {
		t.Errorf("payload type = %d, want %d", pt, 0x7F)
	}
}

// The nonce must be exactly what a peer can read off the header. Decrypting
// with a nonce rebuilt from the wire — not from obfsBuildNonce — is what makes
// this independent of the implementation under test.
func TestWrapUsesRTPHeaderFieldsAsNonce(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 0x0badf00d, PayloadType: 96, PaddingMax: 0}
	wire, err := obfsWrapPacket(testKey, []byte("hello obfs"), cfg, &ObfsState{initSeq: 9, initTs: 77})
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}

	nonce := make([]byte, 12)
	copy(nonce[0:4], wire[8:12]) // SSRC
	copy(nonce[4:6], wire[2:4])  // SeqNum
	copy(nonce[8:12], wire[4:8]) // Timestamp
	aead, err := chacha20poly1305.New(testKey)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	padLen := int(wire[len(wire)-1])
	plain, err := aead.Open(nil, nonce, wire[12:len(wire)-padLen], wire[:12])
	if err != nil {
		t.Fatalf("decrypt with header-derived nonce failed: %v", err)
	}
	if string(plain) != "hello obfs" {
		t.Fatalf("plaintext = %q, want %q", plain, "hello obfs")
	}
}

func TestWrapAuthenticatesHeaderAsAssociatedData(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 42, PayloadType: 111, PaddingMax: 0}
	wire, err := obfsWrapPacket(testKey, []byte("associated data test"), cfg, &ObfsState{})
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	// Byte 1 is the payload type: part of the header, but not of the nonce,
	// so only the AEAD's associated data can catch a change to it.
	tampered := append([]byte(nil), wire...)
	tampered[1] = 96

	dst := make([]byte, len(tampered))
	if _, err := obfsUnwrapPacket(testKey, tampered, dst); err == nil {
		t.Fatal("unwrap accepted a packet whose header was modified in transit")
	}
}

func TestWrapPaddingStaysWithinConfiguredBound(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 3, PayloadType: 111, PaddingMax: 24}
	state := &ObfsState{}
	payload := []byte("padding bound check")

	sizes := make(map[int]bool)
	for i := 0; i < 300; i++ {
		wire, err := obfsWrapPacket(testKey, payload, cfg, state)
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		padTotal := int(wire[len(wire)-1])
		if padTotal < 1 || padTotal > cfg.PaddingMax {
			t.Fatalf("packet %d: padTotal = %d, want 1..%d", i, padTotal, cfg.PaddingMax)
		}
		wantLen := rtpHeaderLenLegacy + len(payload) + chacha20poly1305.Overhead + padTotal
		if len(wire) != wantLen {
			t.Fatalf("packet %d: len = %d, want %d", i, len(wire), wantLen)
		}
		if got := string(mustUnwrap(t, testKey, wire)); got != string(payload) {
			t.Fatalf("packet %d: payload = %q, want %q", i, got, payload)
		}
		sizes[len(wire)] = true
	}
	// Constant-size packets would defeat the point of padding at all.
	if len(sizes) < 2 {
		t.Fatalf("padding produced only %d distinct packet size(s)", len(sizes))
	}
}

func TestWrapWithoutPaddingStillEmitsLengthByte(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 3, PayloadType: 111, PaddingMax: 0}
	payload := []byte("no padding")
	wire, err := obfsWrapPacket(testKey, payload, cfg, &ObfsState{})
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if got := int(wire[len(wire)-1]); got != 1 {
		t.Errorf("padTotal = %d, want 1", got)
	}
	wantLen := rtpHeaderLenLegacy + len(payload) + chacha20poly1305.Overhead + 1
	if len(wire) != wantLen {
		t.Errorf("len = %d, want %d", len(wire), wantLen)
	}
}

func TestWrapRejectsEmptyPayload(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}
	if _, err := obfsWrapPacket(testKey, nil, cfg, &ObfsState{}); err == nil {
		t.Fatal("wrap accepted an empty payload")
	}
}

func TestWrapRejectsWrongKeyLength(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}
	if _, err := obfsWrapPacket(testKey[:16], []byte("x"), cfg, &ObfsState{}); err == nil {
		t.Fatal("wrap accepted a 16-byte key")
	}
}

// The counter is 48-bit but the sequence number is 16, so packet c and packet
// c+65536 carry the same seq. Only the c>>16 term in the timestamp keeps their
// nonces apart, and it is invisible until the counter is that large.
func TestTimestampSeparatesPacketsSharingASequenceNumber(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}

	first, err := obfsWrapPacket(testKey, []byte("x"), cfg, &ObfsState{initSeq: 0, initTs: 0, count: 0})
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	later, err := obfsWrapPacket(testKey, []byte("x"), cfg, &ObfsState{initSeq: 0, initTs: 0, count: 1 << 16})
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}

	if !bytes.Equal(first[2:4], later[2:4]) {
		t.Fatal("premise broken: these two packets should share a sequence number")
	}
	wantTs := uint32(1<<16)*960 + 1 // c*960 + c>>16
	if got := binary.BigEndian.Uint32(later[4:8]); got != wantTs {
		t.Fatalf("timestamp at counter 65536 = %d, want %d", got, wantTs)
	}
	if bytes.Equal(first[4:8], later[4:8]) {
		t.Fatal("packets sharing a sequence number also share a timestamp: the AEAD nonce repeats")
	}
}

// ─── Nonce uniqueness ───

// seq is 16 bits, so it repeats every 65536 packets; only the timestamp keeps
// the nonce unique past that point. A nonce repeat under one key is a total
// loss of confidentiality for the two packets involved, and nothing about it
// is visible at runtime.
func TestWrapNoncesStayUniqueAcrossSequenceWrap(t *testing.T) {
	if testing.Short() {
		t.Skip("walks 70k packets")
	}
	cfg := &ObfsConfig{SSRC: 0x11223344, PayloadType: 111, PaddingMax: 0}
	state := &ObfsState{initSeq: 65500, initTs: 4000}
	payload := []byte("uniqueness")

	const packets = 70000
	seen := make(map[[12]byte]uint64, packets)
	seqWrapped := false
	prevSeq := uint16(65500)

	for c := uint64(0); c < packets; c++ {
		wire, err := obfsWrapPacket(testKey, payload, cfg, state)
		if err != nil {
			t.Fatalf("packet %d: %v", c, err)
		}
		seq := binary.BigEndian.Uint16(wire[2:4])
		if seq < prevSeq {
			seqWrapped = true
		}
		prevSeq = seq

		var nonce [12]byte
		copy(nonce[0:4], wire[8:12])
		copy(nonce[4:6], wire[2:4])
		copy(nonce[8:12], wire[4:8])
		if first, dup := seen[nonce]; dup {
			t.Fatalf("nonce %s reused by packets %d and %d", hex.EncodeToString(nonce[:]), first, c)
		}
		seen[nonce] = c
	}
	if !seqWrapped {
		t.Fatal("sequence number never wrapped: the test no longer covers the interesting case")
	}
}

// ─── Round trip ───

func TestWrapUnwrapRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *ObfsConfig
		size int
	}{
		{"audio one byte", &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 24}, 1},
		{"audio typical", &ObfsConfig{SSRC: 2, PayloadType: 111, PaddingMax: 24}, 1200},
		{"video large padding", &ObfsConfig{SSRC: 3, PayloadType: 96, PaddingMax: 60}, 1400},
		{"no padding", &ObfsConfig{SSRC: 4, PayloadType: 111, PaddingMax: 0}, 512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := make([]byte, tc.size)
			for i := range payload {
				payload[i] = byte(i * 7)
			}
			state, err := NewObfsState()
			if err != nil {
				t.Fatalf("NewObfsState: %v", err)
			}
			for i := 0; i < 8; i++ {
				wire, err := obfsWrapPacket(testKey, payload, tc.cfg, state)
				if err != nil {
					t.Fatalf("packet %d: %v", i, err)
				}
				if got := mustUnwrap(t, testKey, wire); !bytes.Equal(got, payload) {
					t.Fatalf("packet %d: payload did not survive the round trip", i)
				}
			}
		})
	}
}

// The 24-byte variant has no other coverage: this client never writes it, so
// only a server still sending it would reveal a regression, in production.
func TestUnwrapAcceptsExtendedHeaderVariant(t *testing.T) {
	payload := []byte("sent by an older server")
	wire := referenceWrapExtended(t, testKey, 0xabcdef01, 111, 4242, 999000, payload)

	if got := mustUnwrap(t, testKey, wire); !bytes.Equal(got, payload) {
		t.Fatalf("payload = %q, want %q", got, payload)
	}
}

func TestUnwrapRejectsExtendedHeaderShorterThanDeclared(t *testing.T) {
	wire := referenceWrapExtended(t, testKey, 1, 111, 1, 1, []byte("truncated"))
	dst := make([]byte, len(wire))
	_, err := obfsUnwrapPacket(testKey, wire[:20], dst)
	if err == nil {
		t.Fatal("unwrap accepted a packet shorter than the header its X bit declares")
	}
	// Drop the length check and the padding arithmetic below rejects this too,
	// so the reason is the only thing that tells the two apart.
	if !strings.Contains(err.Error(), "declared extension") {
		t.Fatalf("rejected for the wrong reason: %v", err)
	}
}

func TestUnwrapRejectsWrongKey(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 24}
	wire, err := obfsWrapPacket(testKey, []byte("secret"), cfg, &ObfsState{})
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	otherKey := bytes.Repeat([]byte{0x2c}, wrapKeyLen)
	dst := make([]byte, len(wire))
	if _, err := obfsUnwrapPacket(otherKey, wire, dst); err == nil {
		t.Fatal("unwrap accepted a packet sealed under a different key")
	}
}

func TestUnwrapRejectsMalformedPackets(t *testing.T) {
	valid := referenceWrap(t, testKey, 5, 111, 1, 1, []byte("valid payload here"))

	withByte := func(i int, v byte) []byte {
		out := append([]byte(nil), valid...)
		out[i] = v
		return out
	}
	noPayloadLeft := withByte(0, 0x80)[:rtpHeaderLenLegacy+chacha20poly1305.Overhead] // P bit clear

	// Every one of these inputs also fails the AEAD, so asserting merely that
	// unwrap returned "some error" would stay green with the corresponding
	// check deleted. The wanted text names the check that must fire.
	for _, tc := range []struct {
		name    string
		wire    []byte
		wantErr string
	}{
		{"empty", nil, "packet too short"},
		{"header with nothing after it", valid[:rtpHeaderLenLegacy], "packet too short"},
		{"RTP version 1", withByte(0, 0x60), "not RTP v2"},
		{"RTP version 0", withByte(0, 0x20), "not RTP v2"},
		{"padding length zero", withByte(len(valid)-1, 0x00), "invalid padding length"},
		{"padding longer than the packet", withByte(len(valid)-1, 0xFF), "invalid padding length"},
		{"nothing left after the AEAD tag", noPayloadLeft, "no payload"},
		{"flipped ciphertext bit", withByte(14, valid[14]^0x01), "auth"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := make([]byte, 2048)
			n, err := obfsUnwrapPacket(testKey, tc.wire, dst)
			if err == nil {
				t.Fatalf("unwrap accepted a malformed packet (n = %d)", n)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("rejected for the wrong reason:\n got %v\nwant an error mentioning %q", err, tc.wantErr)
			}
		})
	}
}

func TestUnwrapRejectsWrongKeyLength(t *testing.T) {
	valid := referenceWrap(t, testKey, 5, 111, 1, 1, []byte("valid payload here"))
	dst := make([]byte, 2048)
	if _, err := obfsUnwrapPacket(testKey[:31], valid, dst); err == nil {
		t.Fatal("unwrap accepted a 31-byte key")
	}
}

func TestUnwrapRejectsUndersizedDestination(t *testing.T) {
	payload := []byte("this will not fit")
	wire := referenceWrap(t, testKey, 5, 111, 1, 1, payload)

	dst := make([]byte, len(payload)-1)
	if _, err := obfsUnwrapPacket(testKey, wire, dst); err == nil {
		t.Fatal("unwrap accepted a destination buffer smaller than the plaintext")
	}
}

func TestUnwrapWritesNoMoreThanReportedLength(t *testing.T) {
	payload := []byte("exact length check")
	wire := referenceWrap(t, testKey, 5, 111, 1, 1, payload)

	dst := make([]byte, 2048)
	n, err := obfsUnwrapPacket(testKey, wire, dst)
	if err != nil {
		t.Fatalf("obfsUnwrapPacket: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("n = %d, want %d", n, len(payload))
	}
	if !bytes.Equal(dst[:n], payload) {
		t.Fatalf("dst[:n] = %q, want %q", dst[:n], payload)
	}
}

// ─── Detection ───

func TestIsRTPPacket(t *testing.T) {
	pkt := func(b0, b1 byte, extra int) []byte {
		out := make([]byte, 13+extra)
		out[0] = b0
		out[1] = b1
		return out
	}
	for _, tc := range []struct {
		name string
		wire []byte
		want bool
	}{
		{"audio payload type 111", pkt(0xA0, 111, 0), true},
		{"video payload type 96", pkt(0xA0, 96, 0), true},
		{"marker bit set on audio", pkt(0xA0, 111|0x80, 0), true},
		{"foreign payload type", pkt(0xA0, 100, 0), false},
		{"RTP version 1", pkt(0x60, 111, 0), false},
		{"12 bytes, one short of the minimum", pkt(0xA0, 111, 0)[:12], false},
		{"empty", nil, false},
		{"STUN binding request", []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := obfsIsRTPPacket(tc.wire); got != tc.want {
				t.Fatalf("obfsIsRTPPacket = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWrappedPacketIsRecognizedAsRTP(t *testing.T) {
	for _, cfg := range []*ObfsConfig{
		{SSRC: 1, PayloadType: 111, PaddingMax: 24},
		{SSRC: 2, PayloadType: 96, PaddingMax: 60},
	} {
		wire, err := obfsWrapPacket(testKey, []byte("x"), cfg, &ObfsState{})
		if err != nil {
			t.Fatalf("obfsWrapPacket: %v", err)
		}
		if !obfsIsRTPPacket(wire) {
			t.Fatalf("wrap produced a packet its own detector rejects (PT %d)", cfg.PayloadType)
		}
	}
}

// ─── Configuration ───

func TestNewObfsConfigDefaults(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		wantPT  uint8
		wantPad int
	}{
		{"audio", 111, 24},
		{"video", 96, 60},
		{"VIDEO", 96, 60},
		{"  video  ", 96, 60},
		{"", 111, 24},
		{"nonsense", 111, 24},
	} {
		t.Run("mode "+strings.TrimSpace(tc.mode), func(t *testing.T) {
			cfg, err := NewObfsConfig(tc.mode)
			if err != nil {
				t.Fatalf("NewObfsConfig: %v", err)
			}
			if cfg.PayloadType != tc.wantPT {
				t.Errorf("PayloadType = %d, want %d", cfg.PayloadType, tc.wantPT)
			}
			if cfg.PaddingMax != tc.wantPad {
				t.Errorf("PaddingMax = %d, want %d", cfg.PaddingMax, tc.wantPad)
			}
		})
	}
}

func TestNewObfsConfigRandomizesSSRC(t *testing.T) {
	seen := make(map[uint32]bool)
	for i := 0; i < 32; i++ {
		cfg, err := NewObfsConfig("audio")
		if err != nil {
			t.Fatalf("NewObfsConfig: %v", err)
		}
		seen[cfg.SSRC] = true
	}
	if len(seen) < 32 {
		t.Fatalf("32 configs produced only %d distinct SSRCs", len(seen))
	}
}

func TestNewObfsStateRandomizesStartingPoint(t *testing.T) {
	seen := make(map[[2]uint64]bool)
	for i := 0; i < 32; i++ {
		state, err := NewObfsState()
		if err != nil {
			t.Fatalf("NewObfsState: %v", err)
		}
		if state.count != 0 {
			t.Fatalf("count = %d, want 0", state.count)
		}
		seen[[2]uint64{uint64(state.initSeq), uint64(state.initTs)}] = true
	}
	if len(seen) < 32 {
		t.Fatalf("32 states produced only %d distinct starting points", len(seen))
	}
}

// ─── Replay window ───

func replayWire(ssrc uint32, seq uint16, ts uint32) []byte {
	wire := make([]byte, 12)
	wire[0] = 0x80 | 0x20
	wire[1] = 111
	binary.BigEndian.PutUint16(wire[2:4], seq)
	binary.BigEndian.PutUint32(wire[4:8], ts)
	binary.BigEndian.PutUint32(wire[8:12], ssrc)
	return wire
}

func TestReplayWindowAcceptsEachPacketOnce(t *testing.T) {
	var w replayWindow
	pkt := replayWire(1, 10, 10_000_000)

	if !w.accept(pkt) {
		t.Fatal("first sighting rejected")
	}
	if w.accept(pkt) {
		t.Fatal("replayed packet accepted a second time")
	}
}

func TestReplayWindowAcceptsAStream(t *testing.T) {
	var w replayWindow
	for i := 0; i < 1000; i++ {
		pkt := replayWire(1, uint16(i), uint32(10_000_000+i*960))
		if !w.accept(pkt) {
			t.Fatalf("packet %d rejected", i)
		}
	}
}

func TestReplayWindowAcceptsReorderedPacketsWithinTheWindow(t *testing.T) {
	var w replayWindow
	if !w.accept(replayWire(1, 5, 10_000_000+5*960)) {
		t.Fatal("first packet rejected")
	}
	// A packet from slightly earlier, arriving late — normal on a UDP path.
	if !w.accept(replayWire(1, 3, 10_000_000+3*960)) {
		t.Fatal("reordered packet rejected inside the window")
	}
	if w.accept(replayWire(1, 3, 10_000_000+3*960)) {
		t.Fatal("reordered packet accepted twice")
	}
}

func TestReplayWindowRejectsForeignSSRC(t *testing.T) {
	var w replayWindow
	if !w.accept(replayWire(1, 1, 10_000_000)) {
		t.Fatal("first packet rejected")
	}
	if w.accept(replayWire(2, 2, 10_000_960)) {
		t.Fatal("packet from a different SSRC accepted into an established window")
	}
}

func TestReplayWindowRejectsTimestampOlderThanTheSpan(t *testing.T) {
	const start = uint32(10_000_000)
	var w replayWindow
	if !w.accept(replayWire(1, 1, start)) {
		t.Fatal("first packet rejected")
	}

	tooOld := start - uint32(replayWindowSpan) - 1
	if w.accept(replayWire(1, 2, tooOld)) {
		t.Fatalf("packet %d timestamp units old accepted (span is %d)", replayWindowSpan+1, replayWindowSpan)
	}

	oldestAllowed := start - uint32(replayWindowSpan)
	if !w.accept(replayWire(1, 3, oldestAllowed)) {
		t.Fatalf("packet exactly at the edge of the span rejected")
	}
}

func TestReplayWindowFollowsTimestampWraparound(t *testing.T) {
	var w replayWindow
	beforeWrap := uint32(0xFFFFFF00)
	if !w.accept(replayWire(1, 1, beforeWrap)) {
		t.Fatal("pre-wrap packet rejected")
	}
	// The 32-bit timestamp rolls over; the packet is new, not ancient.
	afterWrap := uint32(0x00000100)
	if !w.accept(replayWire(1, 2, afterWrap)) {
		t.Fatal("packet whose timestamp wrapped past 2^32 was treated as too old")
	}
	// A straggler from just before the rollover is still inside the window.
	if !w.accept(replayWire(1, 3, beforeWrap-960)) {
		t.Fatal("straggler from before the rollover rejected")
	}
	// It is older than what we have seen, so it must not drag the window
	// forward: mistaking it for a post-rollover packet would add 2^32 to
	// highestTime and age out every legitimate packet that follows.
	w.mu.Lock()
	highest := w.highestTime
	w.mu.Unlock()
	if want := uint64(1)<<32 | uint64(afterWrap); highest != want {
		t.Fatalf("highestTime = %#x after a pre-rollover straggler, want %#x", highest, want)
	}
	if w.accept(replayWire(1, 2, afterWrap)) {
		t.Fatal("post-wrap packet accepted twice")
	}
}

func TestReplayWindowEvictsEntriesOlderThanTheSpan(t *testing.T) {
	var w replayWindow
	const start = 10_000_000
	// Timestamps spread wider than the span, so the oldest entries fall out
	// of it by the time the map fills up.
	for i := 0; i < replayWindowMaxEntries; i++ {
		if !w.accept(replayWire(1, uint16(i), uint32(start+i*960))) {
			t.Fatalf("packet %d rejected while filling the window", i)
		}
	}
	next := replayWindowMaxEntries
	if !w.accept(replayWire(1, uint16(next), uint32(start+next*960))) {
		t.Fatal("window failed to evict aged-out entries and stopped accepting traffic")
	}
	if len(w.seen) >= replayWindowMaxEntries {
		t.Fatalf("map still holds %d entries after eviction", len(w.seen))
	}
}

// The other side of eviction: if everything in the map is still recent, there
// is nothing safe to drop, and refusing is the only answer that preserves the
// anti-replay guarantee.
func TestReplayWindowRefusesWhenFullOfRecentEntries(t *testing.T) {
	var w replayWindow
	const start = 1000 // below the span, so the cutoff cannot evict anything
	for i := 0; i < replayWindowMaxEntries; i++ {
		if !w.accept(replayWire(1, uint16(i), uint32(start+i))) {
			t.Fatalf("packet %d rejected while filling the window", i)
		}
	}
	if w.accept(replayWire(1, uint16(replayWindowMaxEntries), uint32(start+replayWindowMaxEntries))) {
		t.Fatal("window accepted a packet it had no room to remember")
	}
}

func TestReplayWindowRejectsPacketShorterThanTheHeader(t *testing.T) {
	var w replayWindow
	if w.accept(make([]byte, rtpHeaderLenLegacy-1)) {
		t.Fatal("accepted a packet too short to carry SSRC")
	}
}

func TestReplayWindowCountsAPacketOnceUnderConcurrency(t *testing.T) {
	var w replayWindow
	pkt := replayWire(1, 7, 10_000_000)

	const goroutines = 64
	var start sync.WaitGroup
	var done sync.WaitGroup
	var mu sync.Mutex
	accepted := 0

	start.Add(1)
	for i := 0; i < goroutines; i++ {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			if w.accept(pkt) {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	start.Done()
	done.Wait()

	if accepted != 1 {
		t.Fatalf("the same packet was accepted %d times, want exactly 1", accepted)
	}
}

// ─── Fuzz ───

// obfsUnwrapPacket parses attacker-controlled bytes straight off the wire, so
// what matters most is that no input reaches an index out of range.
func FuzzObfsUnwrapPacket(f *testing.F) {
	f.Add(referenceWrap(&testing.T{}, testKey, 5, 111, 1, 1, []byte("seed payload")))
	f.Add([]byte{})
	f.Add([]byte{0x80})
	f.Add(bytes.Repeat([]byte{0xA0}, 13))
	f.Add(append(bytes.Repeat([]byte{0xA0}, 40), 0xFF))

	dst := make([]byte, 2048)
	f.Fuzz(func(t *testing.T, wire []byte) {
		n, err := obfsUnwrapPacket(testKey, wire, dst)
		if err != nil {
			if n != 0 {
				t.Fatalf("n = %d on error, want 0", n)
			}
			return
		}
		if n < 0 || n > len(dst) {
			t.Fatalf("n = %d out of range for a %d-byte destination", n, len(dst))
		}
	})
}
