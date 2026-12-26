package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	portRange uint64 = 65535
	// rejectionLimit = floor(2^32 / 65535) * 65535 = 65537 * 65535 = 4294967295 (0xFFFFFFFF).
	rejectionLimit uint32 = uint32(((uint64(1) << 32) / portRange) * portRange)
)

// DerivedKeys holds the independent HKDF-SHA-256 keys for a single admission attempt.
type DerivedKeys struct {
	PortKey      [SecretSize]byte
	ProofKey     [SecretSize]byte
	ProofPortKey [SecretSize]byte
}

// AttemptPorts holds the complete set of unique UDP destination ports for an attempt.
type AttemptPorts struct {
	KnockPorts []uint16
	ProofPort  uint16
}

// GenerateAttemptID generates a cryptographically random non-zero 128-bit AttemptID.
func GenerateAttemptID() (AttemptID, error) {
	var id AttemptID
	for {
		if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
			return id, fmt.Errorf("protocol: generate attempt_id: %w", err)
		}
		if !id.IsZero() {
			return id, nil
		}
	}
}

// DeriveAttemptKeys derives PORT_KEY, PROOF_KEY, and PROOF_PORT_KEY using HKDF-SHA-256.
func DeriveAttemptKeys(kKnock []byte, attemptID AttemptID) (DerivedKeys, error) {
	var keys DerivedKeys

	if len(kKnock) != SecretSize {
		return keys, fmt.Errorf("%w: got %d", ErrInvalidSecretLength, len(kKnock))
	}
	if attemptID.IsZero() {
		return keys, ErrInvalidAttemptID
	}

	if err := expandKey(kKnock, attemptID[:], []byte(domainPorts), keys.PortKey[:]); err != nil {
		return keys, err
	}
	if err := expandKey(kKnock, attemptID[:], []byte(domainProof), keys.ProofKey[:]); err != nil {
		return keys, err
	}
	if err := expandKey(kKnock, attemptID[:], []byte(domainProofPort), keys.ProofPortKey[:]); err != nil {
		return keys, err
	}

	return keys, nil
}

func expandKey(ikm, salt, info, out []byte) error {
	r := hkdf.New(sha256.New, ikm, salt, info)
	if _, err := io.ReadFull(r, out); err != nil {
		return fmt.Errorf("protocol: hkdf expand (%s): %w", string(info), err)
	}
	return nil
}

// DeriveAttemptPorts deterministically computes all unique Knock UDP ports and the unique Proof UDP port.
func DeriveAttemptPorts(kKnock []byte, clientID uint32, attemptID AttemptID, knockLength int) (AttemptPorts, error) {
	var result AttemptPorts

	if clientID == 0 {
		return result, ErrInvalidClientID
	}
	if err := ValidateKnockLength(knockLength); err != nil {
		return result, err
	}

	keys, err := DeriveAttemptKeys(kKnock, attemptID)
	if err != nil {
		return result, err
	}

	used := make(map[uint16]struct{}, knockLength+1)
	knockPorts := make([]uint16, knockLength)

	var clientIDBE [ClientIDSize]byte
	binary.BigEndian.PutUint32(clientIDBE[:], clientID)

	// Base message for Knock ports: "knockgate-v1-port" (17) || ClientID_BE (4) || AttemptID (16) || i (1) = 38 bytes
	var knockMsg [38]byte
	copy(knockMsg[0:17], domainPort)
	copy(knockMsg[17:21], clientIDBE[:])
	copy(knockMsg[21:37], attemptID[:])

	for i := 0; i < knockLength; i++ {
		knockMsg[37] = uint8(i)
		port, err := deriveUniquePort(keys.PortKey[:], knockMsg[:], used)
		if err != nil {
			return result, fmt.Errorf("knock index %d: %w", i, err)
		}
		knockPorts[i] = port
		used[port] = struct{}{}
	}

	// Base message for Proof port: "knockgate-v1-proof-port" (23) || ClientID_BE (4) || AttemptID (16) = 43 bytes
	var proofPortMsg [43]byte
	copy(proofPortMsg[0:23], domainProofPort)
	copy(proofPortMsg[23:27], clientIDBE[:])
	copy(proofPortMsg[27:43], attemptID[:])

	proofPort, err := deriveUniquePort(keys.ProofPortKey[:], proofPortMsg[:], used)
	if err != nil {
		return result, fmt.Errorf("proof port: %w", err)
	}

	result.KnockPorts = knockPorts
	result.ProofPort = proofPort
	return result, nil
}

// deriveUniquePort implements unbiased rejection sampling with retry counter on rejection or collision.
func deriveUniquePort(key, baseMsg []byte, used map[uint16]struct{}) (uint16, error) {
	mac := hmac.New(sha256.New, key)
	var sum [HMACSize]byte

	// Attempt 0: baseMsg without retry counter.
	mac.Write(baseMsg)
	mac.Sum(sum[:0])

	if port, ok := mapDigestToPort(sum); ok {
		if _, dup := used[port]; !dup {
			return port, nil
		}
	}

	// Retries 1..255: append 1-byte counter.
	var counter [1]byte
	for c := 1; c <= 255; c++ {
		counter[0] = uint8(c)
		mac.Reset()
		mac.Write(baseMsg)
		mac.Write(counter[:])
		mac.Sum(sum[:0])

		if port, ok := mapDigestToPort(sum); ok {
			if _, dup := used[port]; !dup {
				return port, nil
			}
		}
	}

	return 0, ErrPortDerivationExhausted
}

func mapDigestToPort(digest [HMACSize]byte) (uint16, bool) {
	x := binary.BigEndian.Uint32(digest[0:4])
	if x >= rejectionLimit {
		return 0, false
	}
	port := uint16((uint64(x) % portRange) + 1)
	return port, true
}

// ComputeProofTag computes the 32-byte HMAC-SHA-256 tag for a Proof packet.
func ComputeProofTag(kKnock []byte, clientID uint32, attemptID AttemptID) ([HMACSize]byte, error) {
	var tag [HMACSize]byte

	if clientID == 0 {
		return tag, ErrInvalidClientID
	}
	keys, err := DeriveAttemptKeys(kKnock, attemptID)
	if err != nil {
		return tag, err
	}

	hdr := BuildProofAuthenticatedHeader(clientID, attemptID)
	mac := hmac.New(sha256.New, keys.ProofKey[:])
	mac.Write(hdr[:])
	mac.Sum(tag[:0])

	return tag, nil
}

// VerifyProofPacket verifies a parsed or constructed ProofPacket in constant time against K_knock.
func VerifyProofPacket(kKnock []byte, pkt ProofPacket) error {
	if pkt.Version != ProtocolVersion {
		return fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, pkt.Version)
	}
	expectedTag, err := ComputeProofTag(kKnock, pkt.ClientID, pkt.AttemptID)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(pkt.HMACTag[:], expectedTag[:]) != 1 {
		return ErrInvalidHMAC
	}
	return nil
}
