# KnockGate Wire Protocol v1

**Status:** Proposed Specification
**Protocol Version:** 1
**Transport:** UDP for Knock and Proof; TLS 1.3 for authenticated control channel
**Byte Order:** Big Endian (Network Byte Order)
**Cryptographic Hash:** SHA-256
**MAC:** HMAC-SHA-256
**Key Derivation:** HKDF-SHA-256

---

## 1. Scope and Security Model

This document defines the binary wire format and cryptographic construction for the KnockGate v1 admission protocol.

The admission sequence consists of:

1. Knock: a sequence of UDP packets sent to dynamically derived destination ports.
2. Proof: a single authenticated UDP packet sent to a dynamically derived Proof port.
3. mTLS: a TLS 1.3 mutual-authentication handshake.

The protocol does not provide application traffic tunneling or proxying.

### 1.1 Security Properties

The protocol MUST provide:

- Device possession proof through `K_knock`.
- Attempt-specific port derivation.
- Replay resistance through fresh `AttemptID` values.
- Binding of Proof to the device and current attempt.
- Strict packet length and field validation.
- Bounded processing and memory consumption.
- No unauthenticated response to invalid Knock or Proof packets.

`ClientID` is a public device identifier. It MUST NOT be treated as a secret or authentication factor.

`K_knock` is a 256-bit device-specific secret.

The client private key used for mTLS is independent of `K_knock` and MUST never be transmitted to the server.

---

## 2. Common Encoding Rules

All multibyte integer fields MUST use Big Endian (Network Byte Order).

All packet offsets are zero-based.

No implicit padding, alignment, or variable-length fields are permitted.

Receivers MUST reject packets with:

- Invalid Magic.
- Unsupported Version.
- Invalid field values.
- Incorrect packet length.
- Invalid HMAC.
- Unexpected packet type or sequence index.

Receivers MUST NOT attempt to recover malformed packets by guessing their intended format.

### 2.1 Common Constants

| Parameter | Value |
|---|---|
| Magic | `KG` |
| Magic bytes | `0x4B 0x47` |
| Protocol Version | `0x01` |
| ClientID size | 4 bytes |
| AttemptID size | 16 bytes |
| HMAC size | 32 bytes |
| Integer byte order | Big Endian |

---

## 3. Knock Packet Format

Each Knock attempt consists of 12–20 UDP packets.

Every packet contains the same `ClientID` and `AttemptID`, with a different `SequenceIndex`.

### 3.1 Binary Layout

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 2 | Magic | ASCII `KG` |
| 2 | 1 | Version | `0x01` |
| 3 | 1 | PacketType | `0x01` (KNOCK) |
| 4 | 4 | ClientID | Unsigned 32-bit integer |
| 8 | 16 | AttemptID | Cryptographically random 128-bit value |
| 24 | 1 | SequenceIndex | Zero-based packet index |

**Total packet size: 25 bytes.**

The Knock packet does not contain an individual HMAC tag.

Authentication is achieved by selecting destination ports derived from the device secret and the current AttemptID.

### 3.2 Sequence Rules

The Knock sequence length is configured using knock_length.

For protocol v1:

Default value: 16.

Supported values: 12 through 20, inclusive.

The client and server MUST use the same configured value.

The server MUST accept exactly knock_length packets with consecutive SequenceIndex values starting at zero.

Proof MUST NOT be accepted before all expected Knock packets have been received and validated.

An incomplete sequence MUST expire when the configured attempt timeout is reached.

The server MUST NOT infer sequence length from packet arrival timing or accept Proof after an arbitrary number of packets.

SequenceIndex MUST increase by exactly one. Duplicate indices and out-of-order packets MUST invalidate the attempt.

All packets MUST originate from the same observed source IP address.

The maximum attempt lifetime is 4 seconds. The recommended client interval is 100–150 milliseconds.

---

## 4. Knock Port Derivation

The client and server independently derive the same sequence of UDP destination ports.

### 4.1 Input Values

- `K_knock`: 32-byte device secret.
- `AttemptID`: 16-byte cryptographically random value.
- `ClientID`: 4-byte unsigned integer.

`AttemptID` MUST be freshly generated for every attempt.

### 4.2 HKDF Extract

```text
PRK = HKDF-Extract(
    salt = AttemptID,
    IKM  = K_knock
)
```

HKDF MUST use SHA-256.

### 4.3 HKDF Expand

```text
PORT_KEY = HKDF-Expand(
    PRK,
    info = ASCII("knockgate-v1-ports"),
    L = 32
)
```

### 4.4 Port Selection

For each sequence index `i`, starting at zero:

```text
MESSAGE =
    ASCII("knockgate-v1-port") ||
    ClientID_BE ||
    AttemptID ||
    UINT8(i)
```

Where:

- `ClientID_BE` is exactly 4 bytes.
- `AttemptID` is exactly 16 bytes.
- `UINT8(i)` is exactly 1 byte.

Calculate:

```text
DIGEST = HMAC-SHA-256(PORT_KEY, MESSAGE)
```

Interpret the first four bytes as an unsigned Big Endian integer:

```text
X = UINT32_BE(DIGEST[0:4])
```

Map `X` to the UDP port range 1–65535 using unbiased rejection sampling.

Define:

```text
RANGE = 65535
LIMIT = floor(2^32 / RANGE) * RANGE
```

If `X >= LIMIT`, calculate another HMAC block using an additional one-byte counter appended to `MESSAGE`, beginning with counter value `1`.

Otherwise:

```text
PORT = (X mod 65535) + 1
```

If the resulting port duplicates a previously selected port in the same sequence, repeat the derivation with the next counter value.

The implementation MUST guarantee unique ports within one attempt.

The derived ports MUST NOT be zero.

The client and server MUST use identical encoding and rejection rules.

---

## 5. Proof Packet Format

After successfully receiving the complete Knock sequence, the server expects one Proof packet.

Proof authenticates possession of `K_knock` for the current attempt.

### 5.1 Binary Layout

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 2 | Magic | ASCII `KG` |
| 2 | 1 | Version | `0x01` |
| 3 | 1 | PacketType | `0x02` (PROOF) |
| 4 | 4 | ClientID | Unsigned 32-bit integer |
| 8 | 16 | AttemptID | Current attempt identifier |
| 24 | 32 | HMAC-Tag | HMAC-SHA-256 authentication tag |

**Total packet size: 56 bytes.**

### 5.2 Proof Key and Proof Port Derivation

Proof uses an independent authentication key and a separate dynamically derived UDP destination port.

Proof Authentication Key

PRK = HKDF-Extract(
    salt = AttemptID,
    IKM  = K_knock
)

PROOF_KEY = HKDF-Expand(
    PRK,
    info = ASCII("knockgate-v1-proof"),
    L = 32
)

Proof Port Key

PROOF_PORT_KEY = HKDF-Expand(
    PRK,
    info = ASCII("knockgate-v1-proof-port"),
    L = 32
)

Proof Port Derivation

The Proof port is derived independently from the Knock sequence ports.

PROOF_PORT_MESSAGE =
    ASCII("knockgate-v1-proof-port") ||
    ClientID_BE ||
    AttemptID

DIGEST = HMAC-SHA-256(
    PROOF_PORT_KEY,
    PROOF_PORT_MESSAGE
)

The first four bytes of DIGEST are interpreted as an unsigned Big Endian integer.

The same unbiased rejection sampling algorithm defined in Section 4.4 MUST be used to map the result to the UDP port range 1–65535.

If a rejection occurs, the implementation MUST append a one-byte retry counter to PROOF_PORT_MESSAGE and recalculate the HMAC. The initial retry counter is 1.

The derived Proof port MUST NOT equal any Knock port generated for the same attempt. If a collision occurs, the derivation MUST continue with the next retry counter until a unique port is obtained.

PROOF_PORT_KEY MUST NOT be used to authenticate the Proof packet. PROOF_KEY is exclusively used for Proof authentication.

---

## 6. Attempt State and Replay Protection

The server MUST maintain bounded temporary state for incomplete attempts.

Rules:

- One incomplete admission attempt per ClientID.
- A new validly initialized attempt invalidates the previous incomplete attempt.
- A failed new attempt MUST NOT terminate an existing authenticated session.
- Simultaneous successful admissions MUST use first-successful-completion semantics.
- Attempt state MUST expire after the configured admission timeout.
- Completed attempts MUST NOT be reusable.
- Unknown ClientID values MUST be dropped by the early filtering layer without expensive cryptographic processing.

The server MUST apply global and per-source resource limits to prevent unbounded attempt allocation.

---

## 7. TLS 1.3 mTLS Transition

After successful Proof verification, the server temporarily permits the source to reach the TLS control listener.

The control channel MUST use:

- TLS 1.3 only.
- Mutual TLS authentication.
- 0-RTT disabled.
- Bounded handshake concurrency.
- Bounded handshake timeout.
- Certificate chain validation.
- ClientAuth EKU validation.
- ClientID binding through the certificate URI SAN.

Expected URI SAN:

```text
urn:knockgate:device:<ClientID>
```

The server MUST verify that the authenticated certificate identifies the same ClientID as the Knock and Proof packets.

Successful Proof alone MUST NOT create an authenticated Device Session or grant access to protected resources.

Admission is complete only after successful mTLS and policy evaluation.

---

## 8. Provisioning Format

KnockGate v1 uses JSON for provisioning.

The provisioning document contains the device identifier, the device Knock secret, the Root CA certificate, and one or more server endpoints.

The document MUST be delivered through a trusted administrative provisioning channel.

### 8.1 JSON Schema Example

```json
{
  "format": "knockgate-provisioning",
  "version": 1,
  "client_id": 123456789,
  "k_knock_b64": "<BASE64_ENCODED_32_BYTE_SECRET>",
  "ca_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "endpoints": [
    {
      "address": "vpn.example.net",
      "port": 443,
      "transport": "udp"
    }
  ]
}
```
### Endpoint Semantics

The `port` field specifies exclusively the TCP destination port of the TLS 1.3 mTLS Control Channel.

For protocol v1:

- `address` identifies the server host used for both admission and the authenticated control channel.
- `port/TCP` identifies the TLS 1.3 mTLS Control Channel listener.
- `port/UDP` is not used as a Knock or Proof destination.
- `transport: "udp"` identifies the admission protocol transport.
- Every Knock packet, including the first packet (`SequenceIndex = 0`), MUST be sent to its dynamically derived UDP destination port.
- The Proof packet MUST be sent to its separately derived Proof UDP destination port.

After successful Proof verification, the server temporarily permits the client's source address to reach the configured TCP port for the mTLS handshake.

The client MUST use the same `address` and `port` values for the mTLS Control Channel. No separate mTLS endpoint is required in the v1 provisioning document.

### 8.2 Field Definitions

| Field | Type | Required | Description |
|---|---|---|---|
| format | string | Yes | Must equal `knockgate-provisioning` |
| version | integer | Yes | Must equal `1` |
| client_id | uint32 | Yes | Non-zero device identifier |
| k_knock_b64 | string | Yes | Base64 encoding of exactly 32 secret bytes |
| ca_cert_pem | string | Yes | Trusted Root CA certificate in PEM format |
| endpoints | array | Yes | One or more server endpoints |

Each endpoint contains:

| Field | Type | Required | Description |
|---|---|---|---|
| address | string | Yes | DNS name or IP address |
| port | uint16 | Yes | Non-zero UDP destination port |
| transport | string | Yes | Must equal `udp` |

Endpoint port identifies the configured Knock protocol entry point. The actual Knock and Proof destination ports are dynamically derived.

### 8.3 Provisioning Validation

The client MUST reject provisioning documents with:

- Unsupported format or version.
- Missing required fields.
- Zero or out-of-range ClientID.
- Invalid Base64.
- Decoded `K_knock` length other than 32 bytes.
- Invalid or malformed Root CA certificate.
- Empty endpoint list.
- Invalid endpoint port.
- Unsupported transport.
- Duplicate or malformed endpoint entries.

Unknown fields MAY be ignored for forward compatibility, but implementations MUST NOT silently reinterpret known fields.

### 8.4 Secret Handling

`K_knock` MUST be treated as a long-term device secret.

The provisioning file MUST:

- Be readable only by the intended device administrator or service account.
- Be transferred through a trusted channel.
- Never be committed to source control.
- Never be written to application logs.
- Be deleted securely from temporary locations after successful import, to the extent supported by the underlying storage medium.

The client MUST import the secret into protected local storage.

A QR representation MAY contain the same JSON document encoded as UTF-8.

QR provisioning MUST use a secure physical or administrative handoff. A QR code is not encryption and MUST NOT be treated as a secure storage mechanism.

The client MUST NOT display or export the secret again after successful provisioning, except through an explicitly authorized administrative recovery procedure.

---

## 9. Packet Processing Requirements

Implementations MUST:

- Validate packet length before reading fields.
- Validate Magic and Version before expensive processing.
- Use fixed-size buffers for packet parsing.
- Avoid allocations based on untrusted packet fields.
- Use constant-time HMAC comparison.
- Apply bounded rate limits.
- Avoid sending responses to invalid Knock and Proof packets.
- Avoid exposing authentication failure details to unauthenticated senders.

All unknown ClientID packets MUST be dropped by the XDP early filter when XDP is available and active.

XDP MUST NOT perform HKDF, HMAC, TLS, or certificate validation.

XDP acceptance means only that the packet may proceed to deeper validation.

---

## 10. Interoperability Requirements

All implementations MUST use:

- The exact field order and lengths defined in this document.
- Big Endian integer encoding.
- Exact ASCII domain separation strings.
- Exact HKDF parameters.
- Exact HMAC message construction.
- Identical port rejection and uniqueness rules.

Implementations MUST NOT:

- Add implicit terminators to domain separation strings.
- Include JSON serialization in cryptographic inputs.
- Include packet padding.
- Change integer byte order.
- Truncate HMAC tags.
- Reuse AttemptID values.
- Derive Proof keys using the port derivation context.

A protocol implementation is not v1-compatible if it deviates from any normative encoding or cryptographic construction in this document.

---

## 11. Test Vector Requirements

Before declaring the wire protocol implementation stable, the repository MUST include deterministic test vectors covering:

1. HKDF-Extract and HKDF-Expand for both domain separation contexts.
2. Knock port derivation for multiple sequence indices.
3. Port rejection sampling.
4. Duplicate port handling.
5. Knock packet serialization and parsing.
6. Proof packet serialization and parsing.
7. Proof HMAC generation and verification.
8. Invalid lengths and unsupported versions.
9. Invalid ClientID and AttemptID values.
10. Replay and expired-attempt rejection.
11. Cross-platform interoperability between Windows and Linux.

Test vectors MUST use fixed test-only secrets and MUST NOT contain production credentials.

---

## 12. Versioning and Compatibility

The wire protocol version is encoded in the one-byte Version field.

Version `0x01` identifies this specification.

Any incompatible change to packet layout, cryptographic derivation, or authentication semantics MUST use a new protocol version.

Implementations MUST reject unsupported versions.

Backward compatibility MUST NOT be implemented by guessing packet formats or attempting multiple cryptographic interpretations.

---

**End of Specification**
