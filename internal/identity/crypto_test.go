package identity

import (
	"testing"
)

func TestGenerateClientID(t *testing.T) {
	const iterations = 1000

	for i := 0; i < iterations; i++ {
		clientID, err := GenerateClientID()
		if err != nil {
			t.Fatalf("GenerateClientID() error = %v", err)
		}

		if clientID == 0 {
			t.Fatal("GenerateClientID() returned reserved zero value")
		}
	}
}

func TestGenerateKnockKey(t *testing.T) {
	key, err := GenerateKnockKey()
	if err != nil {
		t.Fatalf("GenerateKnockKey() error = %v", err)
	}

	if len(key) != KnockKeySize {
		t.Fatalf("key size = %d, want %d", len(key), KnockKeySize)
	}

	var zeroKey [KnockKeySize]byte

	if key == zeroKey {
		t.Fatal("GenerateKnockKey() returned an all-zero key")
	}
}

func TestGenerateKnockKeyProducesDifferentKeys(t *testing.T) {
	first, err := GenerateKnockKey()
	if err != nil {
		t.Fatalf("first GenerateKnockKey() error = %v", err)
	}

	second, err := GenerateKnockKey()
	if err != nil {
		t.Fatalf("second GenerateKnockKey() error = %v", err)
	}

	if first == second {
		t.Fatal("two independently generated keys are identical")
	}
}
