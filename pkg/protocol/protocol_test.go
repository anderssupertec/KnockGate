package protocol

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Fixed test-only credentials (never use in production).
var (
	testSecret = [32]byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	}
	testAttemptID = AttemptID{
		0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
		0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
	}
	testClientID uint32 = 0x075bcd15 // 123456789
)

// TestIndependentReferenceVectors validates the Go implementation against externally
// computed RFC-5869 HKDF / RFC-2104 HMAC reference outputs for fixed test inputs.
func TestIndependentReferenceVectors(t *testing.T) {
	const (
		wantPortKeyHex      = "63fd0c0b16fb986dbf54f56ca97d04104b45f5e16e32cbee7a3430e8e91c56a7"
		wantProofKeyHex     = "a88d92e3857cb506c6931ae8db8ad949f74e853c9ae94c7af6f2fccba5b50dd0"
		wantProofPortKeyHex = "0b38d8950303ade48dcc364883d95b5d967b7e4cbf55ded1a3a3ac0dd2ba4a9e"

		wantKnock0WireHex = "4b470101075bcd15a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00"
		wantProofTagHex   = "1ccb86b4ada72404a6c7b4cb1a63d1a448344ae868e964d426e5b804dee80625"
		wantProofWireHex  = "4b470102075bcd15a0a1a2a3a4a5a6a7a8a9aaabacadaeaf1ccb86b4ada72404a6c7b4cb1a63d1a448344ae868e964d426e5b804dee80625"
		wantProofPort     = uint16(54466)
	)
	wantKnockPorts := []uint16{
		54517, 2420, 18335, 28958, 24573, 4792, 46176, 8664,
		49596, 43635, 27802, 30621, 27038, 9195, 50964, 25971,
	}

	keys, err := DeriveAttemptKeys(testSecret[:], testAttemptID)
	if err != nil {
		t.Fatalf("DeriveAttemptKeys failed: %v", err)
	}
	if got := hex.EncodeToString(keys.PortKey[:]); got != wantPortKeyHex {
		t.Fatalf("PORT_KEY mismatch:\ngot:  %s\nwant: %s", got, wantPortKeyHex)
	}
	if got := hex.EncodeToString(keys.ProofKey[:]); got != wantProofKeyHex {
		t.Fatalf("PROOF_KEY mismatch:\ngot:  %s\nwant: %s", got, wantProofKeyHex)
	}
	if got := hex.EncodeToString(keys.ProofPortKey[:]); got != wantProofPortKeyHex {
		t.Fatalf("PROOF_PORT_KEY mismatch:\ngot:  %s\nwant: %s", got, wantProofPortKeyHex)
	}

	ports, err := DeriveAttemptPorts(testSecret[:], testClientID, testAttemptID, DefaultKnockLength)
	if err != nil {
		t.Fatalf("DeriveAttemptPorts failed: %v", err)
	}
	if !reflect.DeepEqual(ports.KnockPorts, wantKnockPorts) {
		t.Fatalf("KnockPorts mismatch:\ngot:  %v\nwant: %v", ports.KnockPorts, wantKnockPorts)
	}
	if ports.ProofPort != wantProofPort {
		t.Fatalf("ProofPort mismatch: got %d, want %d", ports.ProofPort, wantProofPort)
	}

	knock0, err := MarshalKnock(KnockPacket{
		Version:       ProtocolVersion,
		ClientID:      testClientID,
		AttemptID:     testAttemptID,
		SequenceIndex: 0,
	})
	if err != nil {
		t.Fatalf("MarshalKnock failed: %v", err)
	}
	if got := hex.EncodeToString(knock0[:]); got != wantKnock0WireHex {
		t.Fatalf("Knock0 wire mismatch:\ngot:  %s\nwant: %s", got, wantKnock0WireHex)
	}

	tag, err := ComputeProofTag(testSecret[:], testClientID, testAttemptID)
	if err != nil {
		t.Fatalf("ComputeProofTag failed: %v", err)
	}
	if got := hex.EncodeToString(tag[:]); got != wantProofTagHex {
		t.Fatalf("Proof HMAC tag mismatch:\ngot:  %s\nwant: %s", got, wantProofTagHex)
	}

	proofWire, err := MarshalProof(ProofPacket{
		Version:   ProtocolVersion,
		ClientID:  testClientID,
		AttemptID: testAttemptID,
		HMACTag:   tag,
	})
	if err != nil {
		t.Fatalf("MarshalProof failed: %v", err)
	}
	if got := hex.EncodeToString(proofWire[:]); got != wantProofWireHex {
		t.Fatalf("Proof wire mismatch:\ngot:  %s\nwant: %s", got, wantProofWireHex)
	}
}

func TestRejectionSamplingBoundary(t *testing.T) {
	// floor(2^32 / 65535) * 65535 = 65537 * 65535 = 4294967295 (0xFFFFFFFF).
	if rejectionLimit != 0xFFFFFFFF {
		t.Fatalf("unexpected rejectionLimit: got 0x%x, want 0xFFFFFFFF", rejectionLimit)
	}

	var digest [HMACSize]byte

	// Maximum accepted value: 0xFFFFFFFE (4294967294) -> (4294967294 % 65535) + 1 = 65535.
	binary.BigEndian.PutUint32(digest[0:4], 0xFFFFFFFE)
	port, ok := mapDigestToPort(digest)
	if !ok || port != 65535 {
		t.Fatalf("expected (65535, true) at 0xFFFFFFFE, got (%d, %v)", port, ok)
	}

	// Exact rejectionLimit: 0xFFFFFFFF (4294967295) -> must be rejected.
	binary.BigEndian.PutUint32(digest[0:4], 0xFFFFFFFF)
	if _, ok := mapDigestToPort(digest); ok {
		t.Fatal("expected rejection at exact rejectionLimit 0xFFFFFFFF")
	}

	// Zero value: 0x00000000 -> (0 % 65535) + 1 = 1.
	binary.BigEndian.PutUint32(digest[0:4], 0)
	port, ok = mapDigestToPort(digest)
	if !ok || port != 1 {
		t.Fatalf("expected (1, true) for digest 0, got (%d, %v)", port, ok)
	}
}

func TestDuplicatePortHandling(t *testing.T) {
	keys, err := DeriveAttemptKeys(testSecret[:], testAttemptID)
	if err != nil {
		t.Fatalf("DeriveAttemptKeys failed: %v", err)
	}

	var clientIDBE [4]byte
	binary.BigEndian.PutUint32(clientIDBE[:], testClientID)

	var msg [38]byte
	copy(msg[0:17], domainPort)
	copy(msg[17:21], clientIDBE[:])
	copy(msg[21:37], testAttemptID[:])
	msg[37] = 0

	firstPort, err := deriveUniquePort(keys.PortKey[:], msg[:], map[uint16]struct{}{})
	if err != nil {
		t.Fatalf("first deriveUniquePort failed: %v", err)
	}

	// Force collision by marking firstPort as already used.
	secondPort, err := deriveUniquePort(keys.PortKey[:], msg[:], map[uint16]struct{}{firstPort: {}})
	if err != nil {
		t.Fatalf("second deriveUniquePort failed: %v", err)
	}
	if secondPort == firstPort || secondPort == 0 {
		t.Fatalf("collision handling failed: got %d, collided with %d", secondPort, firstPort)
	}
}
func TestKnockAndProofWireFormatAndVerify(t *testing.T) {
	pkt := KnockPacket{
		Version:       ProtocolVersion,
		ClientID:      testClientID,
		AttemptID:     testAttemptID,
		SequenceIndex: 7,
	}

	wire, err := MarshalKnock(pkt)
	if err != nil {
		t.Fatalf("MarshalKnock failed: %v", err)
	}
	parsedKnock, err := ParseKnock(wire[:])
	if err != nil {
		t.Fatalf("ParseKnock failed: %v", err)
	}
	if parsedKnock != pkt {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", parsedKnock, pkt)
	}

	tag, err := ComputeProofTag(testSecret[:], testClientID, testAttemptID)
	if err != nil {
		t.Fatalf("ComputeProofTag failed: %v", err)
	}
	proofPkt := ProofPacket{
		Version:   ProtocolVersion,
		ClientID:  testClientID,
		AttemptID: testAttemptID,
		HMACTag:   tag,
	}
	proofWire, err := MarshalProof(proofPkt)
	if err != nil {
		t.Fatalf("MarshalProof failed: %v", err)
	}
	parsedProof, err := ParseProof(proofWire[:])
	if err != nil {
		t.Fatalf("ParseProof failed: %v", err)
	}
	if err := VerifyProofPacket(testSecret[:], parsedProof); err != nil {
		t.Fatalf("VerifyProofPacket failed: %v", err)
	}

	// Fail-closed version check directly in VerifyProofPacket (even if constructed manually without ParseProof).
	wrongVerProof := parsedProof
	wrongVerProof.Version = 0x02
	if err := VerifyProofPacket(testSecret[:], wrongVerProof); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion in VerifyProofPacket, got %v", err)
	}

	// Flip 1 bit in HMAC tag -> must fail verification.
	tampered := parsedProof
	tampered.HMACTag[31] ^= 0x01
	if err := VerifyProofPacket(testSecret[:], tampered); !errors.Is(err, ErrInvalidHMAC) {
		t.Fatalf("expected ErrInvalidHMAC on tampered tag, got %v", err)
	}

	// Wrong secret -> must fail verification.
	wrongSecret := testSecret
	wrongSecret[0] ^= 0xFF
	if err := VerifyProofPacket(wrongSecret[:], parsedProof); !errors.Is(err, ErrInvalidHMAC) {
		t.Fatalf("expected ErrInvalidHMAC on wrong secret, got %v", err)
	}
}

func TestInvalidPacketsRejected(t *testing.T) {
	validKnock, _ := MarshalKnock(KnockPacket{
		ClientID:      testClientID,
		AttemptID:     testAttemptID,
		SequenceIndex: 0,
	})

	if _, err := ParseKnock(validKnock[:24]); !errors.Is(err, ErrInvalidPacketLength) {
		t.Fatalf("expected ErrInvalidPacketLength, got %v", err)
	}
	if _, err := ParseKnock(append(validKnock[:], 0x00)); !errors.Is(err, ErrInvalidPacketLength) {
		t.Fatalf("expected ErrInvalidPacketLength, got %v", err)
	}

	badMagic := validKnock
	badMagic[0] = 'X'
	if _, err := ParseKnock(badMagic[:]); !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("expected ErrInvalidMagic, got %v", err)
	}

	badVer := validKnock
	badVer[2] = 0x02
	if _, err := ParseKnock(badVer[:]); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion, got %v", err)
	}

	badType := validKnock
	badType[3] = PacketTypeProof
	if _, err := ParseKnock(badType[:]); !errors.Is(err, ErrInvalidPacketType) {
		t.Fatalf("expected ErrInvalidPacketType, got %v", err)
	}

	zeroClient := validKnock
	binary.BigEndian.PutUint32(zeroClient[4:8], 0)
	if _, err := ParseKnock(zeroClient[:]); !errors.Is(err, ErrInvalidClientID) {
		t.Fatalf("expected ErrInvalidClientID, got %v", err)
	}

	zeroAttempt := validKnock
	for i := 8; i < 24; i++ {
		zeroAttempt[i] = 0
	}
	if _, err := ParseKnock(zeroAttempt[:]); !errors.Is(err, ErrInvalidAttemptID) {
		t.Fatalf("expected ErrInvalidAttemptID, got %v", err)
	}

	badSeq := validKnock
	badSeq[24] = MaxKnockLength
	if _, err := ParseKnock(badSeq[:]); !errors.Is(err, ErrInvalidSequenceIndex) {
		t.Fatalf("expected ErrInvalidSequenceIndex, got %v", err)
	}
}

func TestProvisioningHardening(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	caPEM := generateTestRootCAPEM(t, now.Add(-time.Hour), now.Add(24*time.Hour), true, x509.KeyUsageCertSign)

	validDoc := ProvisioningDocument{
		Format:    ProvisioningFormat,
		Version:   ProvisioningVersion,
		ClientID:  testClientID,
		KKnockB64: base64.StdEncoding.EncodeToString(testSecret[:]),
		CACertPEM: caPEM,
		Endpoints: []ProvisioningEndpoint{
			{Address: "VPN.Example.Net.", Port: 443, Transport: "udp"},
		},
	}

	raw, err := json.Marshal(validDoc)
	if err != nil {
		t.Fatalf("json marshal failed: %v", err)
	}

	parsed, err := ParseProvisioningAt(raw, now)
	if err != nil {
		t.Fatalf("ParseProvisioningAt failed: %v", err)
	}
	if parsed.ClientID != testClientID || parsed.KKnock != testSecret {
		t.Fatal("parsed provisioning secret or client_id mismatch")
	}
	if parsed.Endpoints[0].Address != "vpn.example.net" {
		t.Fatalf("expected normalized address vpn.example.net, got %q", parsed.Endpoints[0].Address)
	}

	// 1. Payload exceeding MaxProvisioningBytes.
	oversized := bytes.Repeat([]byte(" "), MaxProvisioningBytes+1)
	if _, err := ParseProvisioningAt(oversized, now); !errors.Is(err, ErrInvalidProvisioning) {
		t.Fatalf("expected ErrInvalidProvisioning on oversized payload, got %v", err)
	}

	// 2. Duplicate JSON keys must be rejected.
	dupJSON := `{"format":"knockgate-provisioning","version":1,"client_id":123,"client_id":456,"k_knock_b64":"` +
		validDoc.KKnockB64 + `","ca_cert_pem":` + mustJSONString(t, caPEM) +
		`,"endpoints":[{"address":"vpn.example.net","port":443,"transport":"udp"}]}`
	if _, err := ParseProvisioningAt([]byte(dupJSON), now); !errors.Is(err, ErrInvalidProvisioning) {
		t.Fatalf("expected ErrInvalidProvisioning on duplicate JSON keys, got %v", err)
	}

	// 3. Base64 with LF or CRLF must be rejected.
	for _, sep := range []string{"\n", "\r\n", " "} {
		badB64Doc := validDoc
		badB64Doc.KKnockB64 = validDoc.KKnockB64[:16] + sep + validDoc.KKnockB64[16:]
		rawBadB64, _ := json.Marshal(badB64Doc)
		if _, err := ParseProvisioningAt(rawBadB64, now); !errors.Is(err, ErrInvalidProvisioning) {
			t.Fatalf("expected ErrInvalidProvisioning on base64 with %q, got %v", sep, err)
		}
	}

	// 4. Leading or trailing garbage around PEM certificate must be rejected.
	leadingGarbageDoc := validDoc
	leadingGarbageDoc.CACertPEM = "UNTRUSTED PREFIX\n" + caPEM
	rawLeading, _ := json.Marshal(leadingGarbageDoc)
	if _, err := ParseProvisioningAt(rawLeading, now); !errors.Is(err, ErrInvalidProvisioning) {
		t.Fatalf("expected ErrInvalidProvisioning on leading PEM garbage, got %v", err)
	}

	trailingGarbageDoc := validDoc
	trailingGarbageDoc.CACertPEM = caPEM + "\nUNTRUSTED SUFFIX"
	rawTrailing, _ := json.Marshal(trailingGarbageDoc)
	if _, err := ParseProvisioningAt(rawTrailing, now); !errors.Is(err, ErrInvalidProvisioning) {
		t.Fatalf("expected ErrInvalidProvisioning on trailing PEM garbage, got %v", err)
	}

	// 5. Expired Root CA must be rejected.
	if _, err := ParseProvisioningAt(raw, now.Add(48*time.Hour)); !errors.Is(err, ErrInvalidProvisioning) {
		t.Fatalf("expected ErrInvalidProvisioning on expired CA, got %v", err)
	}

	// 6. CA certificate without KeyUsageCertSign must be rejected.
	noCertSignPEM := generateTestRootCAPEM(t, now.Add(-time.Hour), now.Add(24*time.Hour), true, x509.KeyUsageDigitalSignature)
	noCertSignDoc := validDoc
	noCertSignDoc.CACertPEM = noCertSignPEM
	rawNoSign, _ := json.Marshal(noCertSignDoc)
	if _, err := ParseProvisioningAt(rawNoSign, now); !errors.Is(err, ErrInvalidProvisioning) {
		t.Fatalf("expected ErrInvalidProvisioning on CA without KeyUsageCertSign, got %v", err)
	}

	// 7. Normalized duplicate endpoints (different case / IPv6 canonical forms) must be rejected.
	dupNormDoc := validDoc
	dupNormDoc.Endpoints = []ProvisioningEndpoint{
		{Address: "2001:0db8:0000:0000:0000:0000:0000:0001", Port: 443, Transport: "udp"},
		{Address: "[2001:db8::1]", Port: 443, Transport: "udp"},
	}
	rawDupNorm, _ := json.Marshal(dupNormDoc)
	if _, err := ParseProvisioningAt(rawDupNorm, now); !errors.Is(err, ErrInvalidProvisioning) {
		t.Fatalf("expected ErrInvalidProvisioning on canonically duplicate IPv6 endpoints, got %v", err)
	}

	// 8. Invalid address syntax (URL / host:port).
	for _, badAddr := range []string{"https://example.net", "vpn.example.net:443", "bad_host!", "2001:db8::1%eth0"} {
		badAddrDoc := validDoc
		badAddrDoc.Endpoints = []ProvisioningEndpoint{{Address: badAddr, Port: 443, Transport: "udp"}}
		rawBadAddr, _ := json.Marshal(badAddrDoc)
		if _, err := ParseProvisioningAt(rawBadAddr, now); !errors.Is(err, ErrInvalidProvisioning) {
			t.Fatalf("expected ErrInvalidProvisioning for bad address %q, got %v", badAddr, err)
		}
	}
}

func generateTestRootCAPEM(t *testing.T, notBefore, notAfter time.Time, isCA bool, usage x509.KeyUsage) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "KnockGate Test Root CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              usage,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(strings.Clone(s))
	if err != nil {
		t.Fatalf("json marshal string: %v", err)
	}
	return string(b)
}
