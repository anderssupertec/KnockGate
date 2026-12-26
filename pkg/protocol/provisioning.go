package protocol

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// ProvisioningEndpoint defines a server endpoint in the provisioning document.
// For protocol v1:
//   - Address identifies the target host for both UDP admission and TCP mTLS.
//   - Port specifies exclusively the TCP destination port of the TLS 1.3 mTLS Control Channel.
//   - Transport ("udp") identifies the primary admission protocol transport.
type ProvisioningEndpoint struct {
	Address   string `json:"address"`
	Port      uint16 `json:"port"`
	Transport string `json:"transport"`
}

// ProvisioningDocument defines the JSON schema for KnockGate v1 device provisioning.
type ProvisioningDocument struct {
	Format    string                 `json:"format"`
	Version   int                    `json:"version"`
	ClientID  uint32                 `json:"client_id"`
	KKnockB64 string                 `json:"k_knock_b64"`
	CACertPEM string                 `json:"ca_cert_pem"`
	Endpoints []ProvisioningEndpoint `json:"endpoints"`
}

// ValidatedProvisioning holds parsed and validated cryptographic materials from a ProvisioningDocument.
type ValidatedProvisioning struct {
	ClientID   uint32
	KKnock     [SecretSize]byte
	RootCACert *x509.Certificate
	Endpoints  []ProvisioningEndpoint
}

// ParseProvisioning parses and strictly validates a KnockGate v1 JSON provisioning payload against time.Now().
func ParseProvisioning(raw []byte) (*ValidatedProvisioning, error) {
	return ParseProvisioningAt(raw, time.Now())
}

// ParseProvisioningAt parses and strictly validates a KnockGate v1 JSON provisioning payload at a specific reference time.
func ParseProvisioningAt(raw []byte, now time.Time) (*ValidatedProvisioning, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrInvalidProvisioning)
	}
	if len(raw) > MaxProvisioningBytes {
		return nil, fmt.Errorf("%w: payload exceeds max size of %d bytes", ErrInvalidProvisioning, MaxProvisioningBytes)
	}

	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidProvisioning, err)
	}

	var doc ProvisioningDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: json decode: %v", ErrInvalidProvisioning, err)
	}

	if doc.Format != ProvisioningFormat {
		return nil, fmt.Errorf("%w: unsupported format %q", ErrInvalidProvisioning, doc.Format)
	}
	if doc.Version != ProvisioningVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidProvisioning, doc.Version)
	}
	if doc.ClientID == 0 {
		return nil, fmt.Errorf("%w: %v", ErrInvalidProvisioning, ErrInvalidClientID)
	}

	// Strict Base64 decode of 32-byte K_knock.
	// Go's base64 decoder strips CR/LF before Strict() checks, so we explicitly forbid whitespace/newlines first.
	if doc.KKnockB64 == "" {
		return nil, fmt.Errorf("%w: missing k_knock_b64", ErrInvalidProvisioning)
	}
	if strings.ContainsAny(doc.KKnockB64, "\r\n \t") {
		return nil, fmt.Errorf("%w: k_knock_b64 must not contain whitespace or line breaks", ErrInvalidProvisioning)
	}
	secretBytes, err := base64.StdEncoding.Strict().DecodeString(doc.KKnockB64)
	if err != nil {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: invalid k_knock_b64: %v", ErrInvalidProvisioning, err)
	}
	if gotLen := len(secretBytes); gotLen != SecretSize {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: %v (got %d)", ErrInvalidProvisioning, ErrInvalidSecretLength, gotLen)
	}

	// Decode and strictly validate Root CA PEM certificate (no arbitrary prefix or trailing data).
	trimmedPEM := strings.TrimLeftFunc(doc.CACertPEM, unicode.IsSpace)
	if !strings.HasPrefix(trimmedPEM, "-----BEGIN CERTIFICATE-----") {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: ca_cert_pem must begin with CERTIFICATE PEM header", ErrInvalidProvisioning)
	}
	block, rest := pem.Decode([]byte(trimmedPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: invalid ca_cert_pem", ErrInvalidProvisioning)
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: parse ca_cert_pem: %v", ErrInvalidProvisioning, err)
	}
	if !caCert.BasicConstraintsValid || !caCert.IsCA {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: ca_cert_pem is not a valid CA certificate", ErrInvalidProvisioning)
	}
	if caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: ca_cert_pem missing KeyUsageCertSign", ErrInvalidProvisioning)
	}
	// Reject certificate before NotBefore or at/after NotAfter (strict validity interval [NotBefore, NotAfter)).
	if now.Before(caCert.NotBefore) || !now.Before(caCert.NotAfter) {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: ca_cert_pem is expired or not yet valid", ErrInvalidProvisioning)
	}
	// Validate and normalize endpoints.
	if len(doc.Endpoints) == 0 {
		zeroBytes(secretBytes)
		return nil, fmt.Errorf("%w: endpoints must not be empty", ErrInvalidProvisioning)
	}
	seenEndpoints := make(map[string]struct{}, len(doc.Endpoints))
	cleanEndpoints := make([]ProvisioningEndpoint, 0, len(doc.Endpoints))

	for i, ep := range doc.Endpoints {
		normAddr, err := validateAndNormalizeAddress(ep.Address)
		if err != nil {
			zeroBytes(secretBytes)
			return nil, fmt.Errorf("%w: endpoint[%d] %v", ErrInvalidProvisioning, i, err)
		}
		if ep.Port == 0 {
			zeroBytes(secretBytes)
			return nil, fmt.Errorf("%w: endpoint[%d] port must be non-zero", ErrInvalidProvisioning, i)
		}
		if ep.Transport != TransportUDP {
			zeroBytes(secretBytes)
			return nil, fmt.Errorf("%w: endpoint[%d] unsupported transport %q", ErrInvalidProvisioning, i, ep.Transport)
		}

		dedupKey := fmt.Sprintf("%s|%d|%s", normAddr, ep.Port, ep.Transport)
		if _, exists := seenEndpoints[dedupKey]; exists {
			zeroBytes(secretBytes)
			return nil, fmt.Errorf("%w: duplicate endpoint %s:%d", ErrInvalidProvisioning, normAddr, ep.Port)
		}
		seenEndpoints[dedupKey] = struct{}{}

		cleanEndpoints = append(cleanEndpoints, ProvisioningEndpoint{
			Address:   normAddr,
			Port:      ep.Port,
			Transport: ep.Transport,
		})
	}

	res := &ValidatedProvisioning{
		ClientID:   doc.ClientID,
		RootCACert: caCert,
		Endpoints:  cleanEndpoints,
	}
	copy(res.KKnock[:], secretBytes)
	zeroBytes(secretBytes)

	return res, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// validateAndNormalizeAddress validates an IP literal or DNS hostname and returns its canonical form.
func validateAndNormalizeAddress(rawAddr string) (string, error) {
	if rawAddr == "" || strings.TrimSpace(rawAddr) != rawAddr {
		return "", errors.New("address must not be empty or contain leading/trailing whitespace")
	}
	if strings.ContainsAny(rawAddr, "/\\?#@ \t\r\n") {
		return "", errors.New("address contains invalid URL or whitespace characters")
	}

	// Unwrap bracketed IPv6 if present, e.g., "[2001:db8::1]".
	candidate := rawAddr
	if strings.HasPrefix(candidate, "[") && strings.HasSuffix(candidate, "]") {
		candidate = candidate[1 : len(candidate)-1]
	}

	if ip, err := netip.ParseAddr(candidate); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("IPv6 zone identifiers are not permitted")
		}
		return ip.Unmap().String(), nil
	}

	// Reject host:port syntax or stray colons.
	if strings.Contains(rawAddr, ":") {
		return "", errors.New("invalid IPv6 address or unexpected port separator")
	}

	// Validate DNS hostname per RFC 1123 (max 253 chars, labels 1..63 chars).
	host := strings.TrimSuffix(rawAddr, ".")
	if len(host) == 0 || len(host) > 253 {
		return "", errors.New("hostname length out of bounds")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid DNS label length")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' {
				return "", errors.New("invalid character in DNS hostname")
			}
			if (i == 0 || i == len(label)-1) && c == '-' {
				return "", errors.New("DNS label cannot start or end with hyphen")
			}
		}
	}

	return strings.ToLower(host), nil
}

// rejectDuplicateJSONKeys walks the JSON token stream to reject duplicate keys in any object
// and ensure there is no trailing non-whitespace data after the root JSON object.
func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid json: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("top-level JSON value must be an object")
	}
	if err := checkObjectKeys(dec); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return fmt.Errorf("invalid trailing JSON data: %w", err)
		}
		return fmt.Errorf("unexpected trailing JSON token: %v", extra)
	}
	return nil
}

func checkObjectKeys(dec *json.Decoder) error {
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("expected string object key")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate JSON key %q", key)
		}
		seen[key] = struct{}{}

		if err := checkNextValue(dec); err != nil {
			return err
		}
	}
	// Consume closing '}'.
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return errors.New("expected closing object delimiter")
	}
	return nil
}

func checkNextValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // primitive value
	}
	switch delim {
	case '{':
		return checkObjectKeys(dec)
	case '[':
		for dec.More() {
			if err := checkNextValue(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return errors.New("expected closing array delimiter")
		}
		return nil
	default:
		return fmt.Errorf("unexpected delimiter %v", delim)
	}
}
