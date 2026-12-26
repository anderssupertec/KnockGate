
# Admission and Access Control Architecture

## 1. Purpose

This document defines the responsibilities and security boundaries
of the KnockGate Admission Engine and its interaction with identity,
PKI, sessions, policies, and firewall enforcement.

## 2. Core Principle

KnockGate provides pre-authentication network access control.

It does not proxy application traffic and does not replace the
authentication mechanisms of protected services.

After successful device authentication and authorization, KnockGate
temporarily permits network access to explicitly authorized resources.

Protected applications remain responsible for their own authentication.

## 3. Authentication Sequence

The device admission sequence consists of:

1. Knock.
2. Proof.
3. TLS 1.3 mutual authentication.
4. Device identity and certificate validation.
5. Session creation or reconnection.

Each stage must complete successfully before admission is granted.

TLS 1.3 early data (0-RTT) is disabled.

The server must apply bounded limits to concurrent handshakes,
workers, and cryptographic operations.

## 4. Knock

The Knock stage uses a device-specific K_knock secret.

The approved protocol design uses:

- A fresh random 128-bit AttemptID.
- HKDF-SHA-256.
- HMAC-SHA-256 as the pseudorandom function.
- A sequence of 12–20 UDP packets.
- Unique dynamically derived destination ports.
- The full UDP port range from 1 through 65535.
- Unbiased rejection sampling for port selection.
- A fixed packet header containing ClientID, AttemptID, and SequenceIndex.

The sequence is derived independently for each attempt.

The protocol must define canonical input encoding and domain separation
before implementation.

No per-packet acknowledgement is required.

The overall attempt timeout is designed around 4 seconds, with
approximately 100–150 ms between packets.

These timing values must be validated through implementation tests.

## 5. Proof

After successful Knock validation, the device sends a single HMAC-SHA-256
Proof packet using a separate dynamically selected UDP port.

Proof must demonstrate possession of K_knock.

The Proof stage must be protected against replay.

No permanent external Proof listener is required.

## 6. Mutual TLS

After successful Proof, the server permits the source to reach the
TLS control listener through a temporary admission rule.

TLS 1.3 mutual authentication validates the device certificate.

The server verifies:

- Certificate chain.
- Client Authentication EKU.
- ClientID URI SAN binding.
- Certificate validity.
- Certificate revocation status.
- Current device status.

A successful TLS handshake alone is not sufficient if any identity,
policy, or revocation check fails.

## 7. Admission Concurrency

The Admission Engine must enforce:

- One incomplete authentication attempt per ClientID.
- A newer attempt invalidates an older incomplete attempt.
- A failed new attempt does not interrupt an existing active session.
- The first simultaneous successful authentication wins.
- Failed or malformed authentication attempts do not create sessions.

Untrusted network input must never be able to supply a trusted
authentication result as a boolean or equivalent caller-controlled flag.

## 8. Session Manager

The Session Manager owns logical device session lifecycle.

Approved behavior:

- One logical device session per ClientID.
- Multiple application connections may use the same logical session.
- Session heartbeat interval: 10 seconds.
- Three missed heartbeats indicate control connection loss.
- Disconnected session retention: up to 30 minutes.
- Reconnection requires the complete Knock, Proof, and mTLS sequence.
- Reconnection within the retention window may restore the same
  logical Session ID.
- Reboot ends all sessions.
- Sessions are not restored from persistent storage after reboot.

EXPIRED and REVOKED session records may be retained for a bounded
period of 5 minutes for lifecycle observability.

The existence of a retained terminal session record must not permit
reauthentication.

## 9. Resource Authorization

The Resource Registry stores protected resource definitions.

Supported destinations:

- IPv4 address.
- IPv6 address.
- IPv4 CIDR.
- IPv6 CIDR.

DNS names, wildcard destinations, and dynamic DNS are excluded from v1.

Universal prefixes are rejected:

- 0.0.0.0/0
- ::/0

Resource definitions include:

- ResourceID.
- Name.
- Description.
- Destination address or CIDR.
- Protocol.
- Port range.
- Enabled state.
- Creation and update timestamps.

ResourceID is a random UUID v4 and is independent of the resource name.

## 10. Access Policies

Version 1 uses individual device policies.

A policy is associated with one ClientID and one ResourceID.

Only one policy may exist for a given pair.

Supported effects:

- ALLOW.
- DENY.

No policy means DENY.

A policy evaluation must reject access when:

- The device does not exist.
- The device is not ACTIVE.
- The resource does not exist.
- The resource is disabled.
- The policy is missing.
- The policy effect is DENY.
- The evaluation encounters an error or malformed data.

Policy evaluation uses a consistent database snapshot.

The Policy Engine is declarative and does not apply firewall rules.

## 11. Firewall Grants

The Firewall Controller applies temporary network access grants.

A grant is associated with:

- Device session.
- Source IP.
- Destination IP or CIDR.
- Protocol.
- Destination port or port range.
- Optional interface scope.
- Expiration time.

Approved lifecycle defaults:

- Grant lease: 5 minutes.
- Renewal interval: 60 seconds.
- Reconciliation interval: 60 seconds.

Only active, confirmed sessions may renew grants.

Linux firewall enforcement is based on nftables.
Linux XDP/eBPF remains the mandatory primary early packet filter.

Windows enforcement uses Windows Filtering Platform (WFP).

Existing TCP conntrack flows may persist after a firewall rule is removed.
This limitation must be documented.

Duplicate firewall rules must track ownership.
A shared rule must only be removed after its final owner releases it.

## 12. Authorization and Revocation Races

Policy evaluation and firewall grant application are separate operations.

A point-in-time policy snapshot alone does not guarantee that a grant
remains authorized when it is applied.

The Admission Engine and Firewall Controller must coordinate
authorization changes, device revocation, resource disablement,
and grant creation.

The implementation must prevent stale authorization results from
creating or renewing grants after a relevant state change.

Device revocation and certificate revocation must also trigger
appropriate session and grant lifecycle handling.

## 13. Failure Modes

KnockGate defines the following operating modes:

- BOOTSTRAP.
- NORMAL.
- DEGRADED.
- OFF.

DEGRADED mode disables new admissions.

OFF is an intentional administrator-controlled state.

In OFF mode:

- New admissions are disabled.
- Dynamic grants are removed.
- Permanent administrator firewall rules are preserved.
- The application does not automatically re-enable itself.

Dynamic grants must expire naturally if Core becomes unavailable.

## 14. Management Boundary

The administrative interface uses an internal Management API over
local IPC.

KnockGate does not expose an external Web Admin Panel or public
management REST API.

Linux administration uses SSH and CLI.

Windows Server administration uses RDP, PowerShell Remoting,
and the supported local management interface.

The Management API is not part of the public admission protocol.

## 15. Component Responsibilities

| Component | Responsibility |
|---|---|
| Admission Engine | Authentication orchestration |
| Identity | Device identity and status |
| PKI | Certificate issuance and verification |
| Session Manager | Logical session lifecycle |
| Resource Registry | Protected resource definitions |
| Access Policy Engine | Authorization decisions |
| Firewall Controller | Network enforcement |
| Health and Monitoring | Core health and recovery |
| Management API | Local administrative operations |
