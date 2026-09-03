// SPDX-License-Identifier: MIT
// obfs_test.go — тесты формата RTP-обфускации и replay-окна серверной стороны.
//
// Этот файл существует потому, что server/obfs.go — вторая копия формата:
// go_client/ живёт в отдельном Go-модуле, общий код не шарится, и комментарий
// у rtpHeaderLen просит совпадения байт-в-байт, но проверить это было некому.
//
// Держат совпадение две вещи:
//
//  1. goldenPacket — тот же литерал, что в go_client/obfs_test.go. Байты
//     посчитаны третьей реализацией (Python cryptography), поэтому одинаковая
//     ошибка в обеих Go-копиях его не сдвинет.
//  2. referenceWrap — сборка пакета по описанию формата, из stdlib и
//     chacha20poly1305, без вызова чего-либо из obfs.go. Round-trip через
//     собственную пару wrap/unwrap остался бы зелёным, если бы обе стороны
//     уехали вместе.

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

var obfsTestKey = bytes.Repeat([]byte{0x2b}, wrapKeyLen)

// Тот же литерал, что в go_client/obfs_test.go. Расходится — значит копии
// формата разъехались, и клиент с сервером перестали понимать друг друга.
const goldenPacket = "a06f123411223344deadbeef3b8711a220ecdf2aea4939ddb0f0e052a2ee426b9f7e4de5a7b8548740fd4bc6044d4897b752bf812c18e3dd7121ce6701"

// referenceWrap собирает пакет по описанию формата, ничего не заимствуя из
// obfs.go. Padding — единственный байт длины, как и выдаёт obfsWrapPacket при
// PaddingMax == 0.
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
	return append(out, 0x01)
}

// referenceWrapExtended собирает 24-байтный вариант с RFC 8285 extension.
// Клиент его принимает, сервер — нет; см. TestUnwrapRejectsExtendedHeader.
func referenceWrapExtended(t *testing.T, key []byte, ssrc uint32, pt uint8, seq uint16, ts uint32, payload []byte) []byte {
	t.Helper()

	header := make([]byte, 24)
	header[0] = 0x80 | 0x20 | 0x10 // X=1
	header[1] = pt & 0x7F
	binary.BigEndian.PutUint16(header[2:4], seq)
	binary.BigEndian.PutUint32(header[4:8], ts)
	binary.BigEndian.PutUint32(header[8:12], ssrc)
	binary.BigEndian.PutUint16(header[12:14], 0xBEDE)
	binary.BigEndian.PutUint16(header[14:16], 2)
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

// ─── Контракт с клиентским модулем ───

func TestWrapMatchesGoldenPacket(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 0xdeadbeef, PayloadType: 111, PaddingMax: 0}
	state := &ObfsState{initSeq: 0x1234, initTs: 0x11223344}

	got, err := obfsWrapPacket(obfsTestKey, []byte("nine bytes of DTLS, more or less"), cfg, state, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if hex.EncodeToString(got) != goldenPacket {
		t.Fatalf("формат разъехался с клиентским модулем:\n получено %s\n ожидалось %s",
			hex.EncodeToString(got), goldenPacket)
	}
}

func TestWrapMatchesReferenceWireFormat(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 0xdeadbeef, PayloadType: 111, PaddingMax: 0}
	state := &ObfsState{initSeq: 0x1234, initTs: 0x11223344}
	payload := []byte("nine bytes of DTLS, more or less")

	got, err := obfsWrapPacket(obfsTestKey, payload, cfg, state, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	want := referenceWrap(t, obfsTestKey, cfg.SSRC, cfg.PayloadType, 0x1234, 0x11223344, payload)

	if !bytes.Equal(got, want) {
		t.Fatalf("формат разошёлся с описанием:\n получено %s\n ожидалось %s",
			hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

// ─── Переиспользование буфера (есть только у серверной копии) ───

func TestWrapReusesDestinationBuffer(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}
	dst := make([]byte, 0, 2048)

	out, err := obfsWrapPacket(obfsTestKey, []byte("reuse me"), cfg, &ObfsState{}, dst)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if &out[0] != &dst[:1][0] {
		t.Fatal("буфер достаточного размера не переиспользован")
	}
}

// Буфер приходит из sync.Pool и содержит байты прошлого пакета. Если wrap
// оставит в кадре хоть один незаписанный байт, наружу уедет чужой хвост.
func TestWrapOverwritesEveryByteOfADirtyBuffer(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 7, PayloadType: 111, PaddingMax: 0}
	payload := []byte("clean output from a dirty buffer")

	clean, err := obfsWrapPacket(obfsTestKey, payload, cfg, &ObfsState{initSeq: 5, initTs: 9}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}

	dirty := make([]byte, 2048)
	for i := range dirty {
		dirty[i] = 0xAB
	}
	reused, err := obfsWrapPacket(obfsTestKey, payload, cfg, &ObfsState{initSeq: 5, initTs: 9}, dirty[:0])
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if !bytes.Equal(clean, reused) {
		t.Fatalf("переиспользование буфера изменило кадр:\n грязный %s\n чистый  %s",
			hex.EncodeToString(reused), hex.EncodeToString(clean))
	}
}

func TestWrapAllocatesWhenDestinationTooSmall(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}
	payload := make([]byte, 512)

	out, err := obfsWrapPacket(obfsTestKey, payload, cfg, &ObfsState{}, make([]byte, 0, 8))
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if len(out) != rtpHeaderLen+len(payload)+chacha20poly1305.Overhead+1 {
		t.Fatalf("длина кадра %d неверна", len(out))
	}
	if got := mustUnwrap(t, obfsTestKey, out); !bytes.Equal(got, payload) {
		t.Fatal("кадр из доаллоцированного буфера не разворачивается")
	}
}

// ─── Вывод nonce ───

func TestObfsBuildNonceLayout(t *testing.T) {
	got := obfsBuildNonce(0x01020304, 0x0506, 0x0708090a)
	want := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x07, 0x08, 0x09, 0x0a}
	if !bytes.Equal(got, want) {
		t.Fatalf("раскладка nonce изменилась:\n получено %s\n ожидалось %s",
			hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

func TestWrapUsesRTPHeaderFieldsAsNonce(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 0x0badf00d, PayloadType: 96, PaddingMax: 0}
	wire, err := obfsWrapPacket(obfsTestKey, []byte("hello obfs"), cfg, &ObfsState{initSeq: 9, initTs: 77}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}

	nonce := make([]byte, 12)
	copy(nonce[0:4], wire[8:12])
	copy(nonce[4:6], wire[2:4])
	copy(nonce[8:12], wire[4:8])
	aead, err := chacha20poly1305.New(obfsTestKey)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	padLen := int(wire[len(wire)-1])
	plain, err := aead.Open(nil, nonce, wire[12:len(wire)-padLen], wire[:12])
	if err != nil {
		t.Fatalf("расшифровка nonce'ом из заголовка не удалась: %v", err)
	}
	if string(plain) != "hello obfs" {
		t.Fatalf("открытый текст %q", plain)
	}
}

// seq 16-битный и повторяется каждые 65536 пакетов; врозь nonce держит только
// слагаемое c>>16 в timestamp, и до таких счётчиков оно невидимо.
func TestTimestampSeparatesPacketsSharingASequenceNumber(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}

	first, err := obfsWrapPacket(obfsTestKey, []byte("x"), cfg, &ObfsState{count: 0}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	later, err := obfsWrapPacket(obfsTestKey, []byte("x"), cfg, &ObfsState{count: 1 << 16}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if !bytes.Equal(first[2:4], later[2:4]) {
		t.Fatal("предпосылка теста нарушена: seq должны совпасть")
	}
	wantTs := uint32(1<<16)*960 + 1
	if got := binary.BigEndian.Uint32(later[4:8]); got != wantTs {
		t.Fatalf("timestamp на счётчике 65536 = %d, ожидался %d", got, wantTs)
	}
}

func TestWrapNoncesStayUniqueAcrossSequenceWrap(t *testing.T) {
	if testing.Short() {
		t.Skip("70k пакетов")
	}
	cfg := &ObfsConfig{SSRC: 0x11223344, PayloadType: 111, PaddingMax: 0}
	state := &ObfsState{initSeq: 65500, initTs: 4000}

	const packets = 70000
	seen := make(map[[12]byte]uint64, packets)
	wrapped := false
	prevSeq := uint16(65500)

	for c := uint64(0); c < packets; c++ {
		wire, err := obfsWrapPacket(obfsTestKey, []byte("uniqueness"), cfg, state, nil)
		if err != nil {
			t.Fatalf("пакет %d: %v", c, err)
		}
		seq := binary.BigEndian.Uint16(wire[2:4])
		if seq < prevSeq {
			wrapped = true
		}
		prevSeq = seq

		var nonce [12]byte
		copy(nonce[0:4], wire[8:12])
		copy(nonce[4:6], wire[2:4])
		copy(nonce[8:12], wire[4:8])
		if first, dup := seen[nonce]; dup {
			t.Fatalf("nonce %s повторно использован пакетами %d и %d",
				hex.EncodeToString(nonce[:]), first, c)
		}
		seen[nonce] = c
	}
	if !wrapped {
		t.Fatal("seq не переполнился: тест перестал покрывать интересный случай")
	}
}

// ─── Заголовок ───

func TestWrapSetsRTPHeaderBits(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}
	wire, err := obfsWrapPacket(obfsTestKey, []byte("x"), cfg, &ObfsState{}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if v := wire[0] >> 6; v != 2 {
		t.Errorf("версия RTP = %d, ожидалась 2", v)
	}
	if wire[0]&0x20 == 0 {
		t.Error("бит P сброшен, хотя байт длины padding пишется всегда")
	}
	if wire[0]&0x10 != 0 {
		t.Error("бит X установлен: сервер обязан писать простой 12-байтный заголовок")
	}
	if cc := wire[0] & 0x0F; cc != 0 {
		t.Errorf("CC = %d, ожидался 0", cc)
	}
}

func TestWrapMasksPayloadTypeToSevenBits(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 0xFF, PaddingMax: 0}
	wire, err := obfsWrapPacket(obfsTestKey, []byte("x"), cfg, &ObfsState{}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	// Старший бит байта 1 — маркерный бит RTP; утечка в него payload type
	// выделила бы наши пакеты на фоне настоящего OPUS-потока.
	if wire[1]&0x80 != 0 {
		t.Errorf("маркерный бит установлен payload type: байт1 = %#02x", wire[1])
	}
}

func TestWrapAdvancesSequenceAndTimestampPerPacket(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 7, PayloadType: 111, PaddingMax: 0}
	state := &ObfsState{initSeq: 100, initTs: 5000}

	for c := uint64(0); c < 4; c++ {
		wire, err := obfsWrapPacket(obfsTestKey, []byte("payload"), cfg, state, nil)
		if err != nil {
			t.Fatalf("пакет %d: %v", c, err)
		}
		if seq := binary.BigEndian.Uint16(wire[2:4]); seq != uint16(100+c) {
			t.Errorf("пакет %d: seq = %d, ожидался %d", c, seq, 100+c)
		}
		if ts := binary.BigEndian.Uint32(wire[4:8]); ts != uint32(5000+c*960) {
			t.Errorf("пакет %d: ts = %d, ожидался %d", c, ts, 5000+c*960)
		}
	}
}

func TestWrapAuthenticatesHeaderAsAssociatedData(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 42, PayloadType: 111, PaddingMax: 0}
	wire, err := obfsWrapPacket(obfsTestKey, []byte("associated data test"), cfg, &ObfsState{}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	// Байт 1 входит в заголовок, но не в nonce: поймать его подмену может
	// только associated data.
	tampered := append([]byte(nil), wire...)
	tampered[1] = 96

	dst := make([]byte, len(tampered))
	if _, err := obfsUnwrapPacket(obfsTestKey, tampered, dst); err == nil {
		t.Fatal("принят пакет с изменённым в пути заголовком")
	}
}

// ─── Padding ───

func TestWrapPaddingStaysWithinConfiguredBound(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 3, PayloadType: 111, PaddingMax: 24}
	state := &ObfsState{}
	payload := []byte("padding bound check")

	sizes := make(map[int]bool)
	for i := 0; i < 300; i++ {
		wire, err := obfsWrapPacket(obfsTestKey, payload, cfg, state, nil)
		if err != nil {
			t.Fatalf("пакет %d: %v", i, err)
		}
		padTotal := int(wire[len(wire)-1])
		if padTotal < 1 || padTotal > cfg.PaddingMax {
			t.Fatalf("пакет %d: padTotal = %d, ожидался 1..%d", i, padTotal, cfg.PaddingMax)
		}
		wantLen := rtpHeaderLen + len(payload) + chacha20poly1305.Overhead + padTotal
		if len(wire) != wantLen {
			t.Fatalf("пакет %d: длина %d, ожидалась %d", i, len(wire), wantLen)
		}
		if got := string(mustUnwrap(t, obfsTestKey, wire)); got != string(payload) {
			t.Fatalf("пакет %d: payload не совпал", i)
		}
		sizes[len(wire)] = true
	}
	// Пакеты постоянного размера обессмыслили бы padding как таковой.
	if len(sizes) < 2 {
		t.Fatalf("padding дал всего %d различных размеров", len(sizes))
	}
}

func TestWrapWithoutPaddingStillEmitsLengthByte(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 3, PayloadType: 111, PaddingMax: 0}
	payload := []byte("no padding")
	wire, err := obfsWrapPacket(obfsTestKey, payload, cfg, &ObfsState{}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	if got := int(wire[len(wire)-1]); got != 1 {
		t.Errorf("padTotal = %d, ожидался 1", got)
	}
}

func TestWrapRejectsEmptyPayload(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}
	if _, err := obfsWrapPacket(obfsTestKey, nil, cfg, &ObfsState{}, nil); err == nil {
		t.Fatal("принят пустой payload")
	}
}

func TestWrapRejectsWrongKeyLength(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 0}
	if _, err := obfsWrapPacket(obfsTestKey[:16], []byte("x"), cfg, &ObfsState{}, nil); err == nil {
		t.Fatal("принят 16-байтный ключ")
	}
}

// ─── Round trip и разбор ───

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
				wire, err := obfsWrapPacket(obfsTestKey, payload, tc.cfg, state, nil)
				if err != nil {
					t.Fatalf("пакет %d: %v", i, err)
				}
				if got := mustUnwrap(t, obfsTestKey, wire); !bytes.Equal(got, payload) {
					t.Fatalf("пакет %d: payload не пережил round-trip", i)
				}
			}
		})
	}
}

// Асимметрия, которую стоит зафиксировать явно: клиент 24-байтный вариант
// принимает (go_client/obfs.go смотрит на бит X), сервер — нет, он всегда
// считает заголовок 12-байтным. Пакет отвергается на проверке подлинности.
func TestUnwrapRejectsExtendedHeader(t *testing.T) {
	wire := referenceWrapExtended(t, obfsTestKey, 0xabcdef01, 111, 4242, 999000, []byte("extended"))
	dst := make([]byte, len(wire))
	if _, err := obfsUnwrapPacket(obfsTestKey, wire, dst); err == nil {
		t.Fatal("сервер принял 24-байтный заголовок, которого не понимает")
	}
}

func TestUnwrapRejectsWrongKey(t *testing.T) {
	cfg := &ObfsConfig{SSRC: 1, PayloadType: 111, PaddingMax: 24}
	wire, err := obfsWrapPacket(obfsTestKey, []byte("secret"), cfg, &ObfsState{}, nil)
	if err != nil {
		t.Fatalf("obfsWrapPacket: %v", err)
	}
	other := bytes.Repeat([]byte{0x2c}, wrapKeyLen)
	dst := make([]byte, len(wire))
	if _, err := obfsUnwrapPacket(other, wire, dst); err == nil {
		t.Fatal("принят пакет, запечатанный другим ключом")
	}
}

func TestUnwrapRejectsMalformedPackets(t *testing.T) {
	valid := referenceWrap(t, obfsTestKey, 5, 111, 1, 1, []byte("valid payload here"))

	withByte := func(i int, v byte) []byte {
		out := append([]byte(nil), valid...)
		out[i] = v
		return out
	}
	noPayloadLeft := withByte(0, 0x80)[:rtpHeaderLen+chacha20poly1305.Overhead] // бит P сброшен

	// Каждый из этих входов не проходит и по AEAD, поэтому проверка «вернулась
	// хоть какая-то ошибка» осталась бы зелёной с удалённой веткой. Текст
	// называет ветку, которая обязана сработать.
	for _, tc := range []struct {
		name    string
		wire    []byte
		wantErr string
	}{
		{"пустой", nil, "packet too short"},
		{"один заголовок", valid[:rtpHeaderLen], "packet too short"},
		{"версия RTP 1", withByte(0, 0x60), "not RTP v2"},
		{"версия RTP 0", withByte(0, 0x20), "not RTP v2"},
		{"нулевая длина padding", withByte(len(valid)-1, 0x00), "invalid padding length"},
		{"padding длиннее пакета", withByte(len(valid)-1, 0xFF), "invalid padding length"},
		{"после тега ничего не осталось", noPayloadLeft, "no payload"},
		{"перевёрнутый бит шифротекста", withByte(14, valid[14]^0x01), "auth"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := make([]byte, 2048)
			n, err := obfsUnwrapPacket(obfsTestKey, tc.wire, dst)
			if err == nil {
				t.Fatalf("принят битый пакет (n = %d)", n)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("отказ не по той причине:\n получено %v\n ожидалось упоминание %q", err, tc.wantErr)
			}
		})
	}
}

func TestUnwrapRejectsWrongKeyLength(t *testing.T) {
	valid := referenceWrap(t, obfsTestKey, 5, 111, 1, 1, []byte("valid payload here"))
	dst := make([]byte, 2048)
	if _, err := obfsUnwrapPacket(obfsTestKey[:31], valid, dst); err == nil {
		t.Fatal("принят 31-байтный ключ")
	}
}

func TestUnwrapRejectsUndersizedDestination(t *testing.T) {
	payload := []byte("this will not fit")
	wire := referenceWrap(t, obfsTestKey, 5, 111, 1, 1, payload)
	dst := make([]byte, len(payload)-1)
	if _, err := obfsUnwrapPacket(obfsTestKey, wire, dst); err == nil {
		t.Fatal("принят буфер меньше открытого текста")
	}
}

func TestUnwrapWritesNoMoreThanReportedLength(t *testing.T) {
	payload := []byte("exact length check")
	wire := referenceWrap(t, obfsTestKey, 5, 111, 1, 1, payload)

	dst := make([]byte, 2048)
	n, err := obfsUnwrapPacket(obfsTestKey, wire, dst)
	if err != nil {
		t.Fatalf("obfsUnwrapPacket: %v", err)
	}
	if n != len(payload) || !bytes.Equal(dst[:n], payload) {
		t.Fatalf("n = %d, dst[:n] = %q", n, dst[:n])
	}
}

// ─── Детектор ───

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
		{"маркерный бит на audio", pkt(0xA0, 111|0x80, 0), true},
		{"чужой payload type", pkt(0xA0, 100, 0), false},
		{"версия RTP 1", pkt(0x60, 111, 0), false},
		{"12 байт, на один короче минимума", pkt(0xA0, 111, 0)[:12], false},
		{"пустой", nil, false},
		{"STUN binding request", []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := obfsIsRTPPacket(tc.wire); got != tc.want {
				t.Fatalf("obfsIsRTPPacket = %v, ожидалось %v", got, tc.want)
			}
		})
	}
}

func TestWrappedPacketIsRecognizedAsRTP(t *testing.T) {
	for _, cfg := range []*ObfsConfig{
		{SSRC: 1, PayloadType: 111, PaddingMax: 24},
		{SSRC: 2, PayloadType: 96, PaddingMax: 60},
	} {
		wire, err := obfsWrapPacket(obfsTestKey, []byte("x"), cfg, &ObfsState{}, nil)
		if err != nil {
			t.Fatalf("obfsWrapPacket: %v", err)
		}
		if !obfsIsRTPPacket(wire) {
			t.Fatalf("wrap выдал пакет, который отвергает собственный детектор (PT %d)", cfg.PayloadType)
		}
	}
}

// ─── Конфигурация ───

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
				t.Errorf("PayloadType = %d, ожидался %d", cfg.PayloadType, tc.wantPT)
			}
			if cfg.PaddingMax != tc.wantPad {
				t.Errorf("PaddingMax = %d, ожидался %d", cfg.PaddingMax, tc.wantPad)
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
		t.Fatalf("32 конфигурации дали всего %d различных SSRC", len(seen))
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
			t.Fatalf("count = %d, ожидался 0", state.count)
		}
		seen[[2]uint64{uint64(state.initSeq), uint64(state.initTs)}] = true
	}
	if len(seen) < 32 {
		t.Fatalf("32 состояния дали всего %d различных начальных точек", len(seen))
	}
}

// ─── Replay-окно ───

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
		t.Fatal("первое появление отвергнуто")
	}
	if w.accept(pkt) {
		t.Fatal("повторно проигранный пакет принят второй раз")
	}
}

func TestReplayWindowAcceptsAStream(t *testing.T) {
	var w replayWindow
	for i := 0; i < 1000; i++ {
		if !w.accept(replayWire(1, uint16(i), uint32(10_000_000+i*960))) {
			t.Fatalf("пакет %d отвергнут", i)
		}
	}
}

func TestReplayWindowAcceptsReorderedPacketsWithinTheWindow(t *testing.T) {
	var w replayWindow
	if !w.accept(replayWire(1, 5, 10_000_000+5*960)) {
		t.Fatal("первый пакет отвергнут")
	}
	if !w.accept(replayWire(1, 3, 10_000_000+3*960)) {
		t.Fatal("переупорядоченный пакет отвергнут внутри окна")
	}
	if w.accept(replayWire(1, 3, 10_000_000+3*960)) {
		t.Fatal("переупорядоченный пакет принят дважды")
	}
}

func TestReplayWindowRejectsForeignSSRC(t *testing.T) {
	var w replayWindow
	if !w.accept(replayWire(1, 1, 10_000_000)) {
		t.Fatal("первый пакет отвергнут")
	}
	if w.accept(replayWire(2, 2, 10_000_960)) {
		t.Fatal("пакет с чужим SSRC принят в установившееся окно")
	}
}

func TestReplayWindowRejectsTimestampOlderThanTheSpan(t *testing.T) {
	const start = uint32(10_000_000)
	var w replayWindow
	if !w.accept(replayWire(1, 1, start)) {
		t.Fatal("первый пакет отвергнут")
	}
	if w.accept(replayWire(1, 2, start-uint32(replayWindowSpan)-1)) {
		t.Fatal("принят пакет старше окна")
	}
	if !w.accept(replayWire(1, 3, start-uint32(replayWindowSpan))) {
		t.Fatal("пакет ровно на границе окна отвергнут")
	}
}

func TestReplayWindowFollowsTimestampWraparound(t *testing.T) {
	var w replayWindow
	beforeWrap := uint32(0xFFFFFF00)
	if !w.accept(replayWire(1, 1, beforeWrap)) {
		t.Fatal("пакет до переполнения отвергнут")
	}
	afterWrap := uint32(0x00000100)
	if !w.accept(replayWire(1, 2, afterWrap)) {
		t.Fatal("пакет после переполнения 32-битного timestamp сочтён слишком старым")
	}
	if !w.accept(replayWire(1, 3, beforeWrap-960)) {
		t.Fatal("отставший пакет из-до переполнения отвергнут")
	}
	// Он старше уже виденного и двигать окно вперёд не должен: принять его за
	// послепереполненный — значит прибавить к highestTime 2^32 и состарить всё,
	// что придёт следом.
	w.mu.Lock()
	highest := w.highestTime
	w.mu.Unlock()
	if want := uint64(1)<<32 | uint64(afterWrap); highest != want {
		t.Fatalf("highestTime = %#x после отставшего пакета, ожидалось %#x", highest, want)
	}
	if w.accept(replayWire(1, 2, afterWrap)) {
		t.Fatal("послепереполненный пакет принят дважды")
	}
}

func TestReplayWindowEvictsEntriesOlderThanTheSpan(t *testing.T) {
	var w replayWindow
	const start = 10_000_000
	for i := 0; i < replayWindowMaxEntries; i++ {
		if !w.accept(replayWire(1, uint16(i), uint32(start+i*960))) {
			t.Fatalf("пакет %d отвергнут при заполнении окна", i)
		}
	}
	next := replayWindowMaxEntries
	if !w.accept(replayWire(1, uint16(next), uint32(start+next*960))) {
		t.Fatal("окно не вытеснило устаревшие записи и перестало принимать трафик")
	}
	if len(w.seen) >= replayWindowMaxEntries {
		t.Fatalf("после вытеснения в карте всё ещё %d записей", len(w.seen))
	}
}

// Обратная сторона вытеснения: если всё в карте ещё свежее, выбрасывать нечего,
// и отказ — единственный ответ, сохраняющий защиту от повтора.
func TestReplayWindowRefusesWhenFullOfRecentEntries(t *testing.T) {
	var w replayWindow
	const start = 1000 // ниже span, поэтому cutoff никого не вытеснит
	for i := 0; i < replayWindowMaxEntries; i++ {
		if !w.accept(replayWire(1, uint16(i), uint32(start+i))) {
			t.Fatalf("пакет %d отвергнут при заполнении окна", i)
		}
	}
	if w.accept(replayWire(1, uint16(replayWindowMaxEntries), uint32(start+replayWindowMaxEntries))) {
		t.Fatal("окно приняло пакет, который ему негде запомнить")
	}
}

func TestReplayWindowRejectsPacketShorterThanTheHeader(t *testing.T) {
	var w replayWindow
	if w.accept(make([]byte, rtpHeaderLen-1)) {
		t.Fatal("принят пакет короче, чем нужно для SSRC")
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
		t.Fatalf("один и тот же пакет принят %d раз, ожидался ровно 1", accepted)
	}
}

// ─── Fuzz ───

// obfsUnwrapPacket разбирает байты, пришедшие из сети от кого угодно, поэтому
// главное — чтобы ни один вход не увёл индекс за границу среза.
func FuzzObfsUnwrapPacket(f *testing.F) {
	f.Add(referenceWrap(&testing.T{}, obfsTestKey, 5, 111, 1, 1, []byte("seed payload")))
	f.Add([]byte{})
	f.Add([]byte{0x80})
	f.Add(bytes.Repeat([]byte{0xA0}, 13))
	f.Add(append(bytes.Repeat([]byte{0xA0}, 40), 0xFF))

	dst := make([]byte, 2048)
	f.Fuzz(func(t *testing.T, wire []byte) {
		n, err := obfsUnwrapPacket(obfsTestKey, wire, dst)
		if err != nil {
			if n != 0 {
				t.Fatalf("n = %d при ошибке, ожидался 0", n)
			}
			return
		}
		if n < 0 || n > len(dst) {
			t.Fatalf("n = %d вне границ буфера в %d байт", n, len(dst))
		}
	})
}
