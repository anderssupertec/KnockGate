package identity

import (
	"crypto/rand"
	"encoding/binary"
)

const (
	ClientIDSize = 4
	KnockKeySize = 32
)

func GenerateClientID() (uint32, error) {
	var buffer [ClientIDSize]byte

	for {
		if _, err := rand.Read(buffer[:]); err != nil {
			return 0, err
		}

		clientID := binary.BigEndian.Uint32(buffer[:])
		if clientID != 0 {
			return clientID, nil
		}
	}
}

func GenerateKnockKey() ([KnockKeySize]byte, error) {
	var key [KnockKeySize]byte

	if _, err := rand.Read(key[:]); err != nil {
		return [KnockKeySize]byte{}, err
	}

	return key, nil
}
