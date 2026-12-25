package resource

import (
	"net/netip"
	"testing"
	"time"
)

func TestParseDestination(t *testing.T) {
	tests := []struct {
		input, want string
		ok          bool
	}{
		{"192.0.2.7", "192.0.2.7/32", true},
		{"192.0.2.129/24", "192.0.2.0/24", true},
		{"2001:db8::1", "2001:db8::1/128", true},
		{"2001:db8::abcd/64", "2001:db8::/64", true},
		{"0.0.0.0/0", "", false},
		{"::/0", "", false},
		{"not-an-address", "", false},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got, err := ParseDestination(test.input)
			if !test.ok {
				if err == nil {
					t.Fatal("expected invalid destination")
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseDestination() error = %v", err)
			}
			if got.String() != test.want {
				t.Fatalf("destination = %s, want %s", got, test.want)
			}
		})
	}
}

func TestNewResourceID(t *testing.T) {
	first, err := NewResourceID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewResourceID()
	if err != nil {
		t.Fatal(err)
	}
	if first == second || !validResourceID(first) || !validResourceID(second) {
		t.Fatalf("invalid or duplicate IDs: %q %q", first, second)
	}
}

func TestResourceValidate(t *testing.T) {
	now := time.Now().UTC()
	item := Resource{ResourceID: "123e4567-e89b-42d3-a456-426614174000", Name: "SSH", Destination: netip.MustParsePrefix("192.0.2.1/32"), Protocol: ProtocolTCP, PortStart: 22, PortEnd: 22, Enabled: true, CreatedAt: now, UpdatedAt: now}
	if err := item.Validate(); err != nil {
		t.Fatalf("valid resource rejected: %v", err)
	}
	item.PortStart = 0
	if err := item.Validate(); err == nil {
		t.Fatal("zero port accepted")
	}
}
