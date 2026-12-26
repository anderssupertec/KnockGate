
# Device Identity and Credentials

## 1. Purpose

This document defines the device identity model and the lifecycle of
device-specific authentication credentials in KnockGate.

The identity model separates public device identification from
cryptographic authentication secrets.

## 2. Design Principles

- ClientID is a public device identifier.
- ClientID is not a secret and must never be treated as an authenticator.
- Knowledge of a ClientID must never grant network access.
- K_knock is a separate device-specific authentication secret.
- Device certificates provide cryptographic device identity through mTLS.
- Device identity, authentication credentials, and certificates have
  separate lifecycle responsibilities.

## 3. ClientID

Each registered device has a unique, non-zero ClientID.

ClientID:

- Is generated using a cryptographically secure random generator.
- Is stored in the device registry.
- Is used to associate identity, credentials, certificates, policies,
  and sessions.
- Is included in the KnockGate protocol header.
- Is used by XDP for preliminary packet filtering.

ClientID is not a password, token, key, or proof of device possession.

An unknown ClientID must be rejected by the XDP prefilter without
performing expensive cryptographic operations.

An accepted ClientID only allows a packet to proceed to deeper
protocol validation. It does not authenticate the device.

## 4. Device Authentication Secret

Each device has an independent 256-bit secret named K_knock.

K_knock:

- Is generated using a cryptographically secure random generator.
- Is unique to each device.
- Is used for the Knock/Proof authentication protocol.
- Must never be returned by ordinary device registry methods.
- Must never appear in logs, events, diagnostics, or ordinary API responses.
- Must be encrypted before persistent storage.

K_knock is distinct from the device private key used for mTLS.

## 5. Device Registration

Device registration must create the following logical objects:

1. Device identity.
2. ClientID.
3. K_knock credential.
4. Credential provisioning state.

Device creation and credential persistence must be atomic.

A registration operation must not leave a device record without its
required authentication credential.

If credential generation, protection, or persistence fails, the
registration transaction must fail.

## 6. Credential Provisioning

Initial K_knock provisioning uses a one-time provisioning artifact.

Supported presentation formats:

- A one-time provisioning file.
- A QR code containing the same provisioning payload.

The provisioning artifact must be delivered to the administrator or
device through a protected channel.

The artifact must not be persistently exposed through ordinary
management interfaces.

The provisioning workflow must ensure that the client receives the
same secret that was persisted by the server.

The provisioning process must not expose the device private key.

## 7. Credential Access

Credential access must be separated from ordinary device lookup.

Ordinary device lookup must return public device metadata only.

Access to K_knock must be restricted to the internal authentication
component through a narrowly scoped interface.

Credential retrieval must verify that the device is eligible for
authentication.

## 8. Credential Rotation

Credential rotation must be an explicit operation.

A rotation operation must:

- Generate a new independent secret.
- Persist the protected replacement.
- Invalidate the previous credential.
- Require a new provisioning procedure.
- Avoid exposing the previous credential again.

The exact client/server rotation handshake is part of the provisioning
protocol specification.

## 9. Device Revocation

Revoking a device must prevent further authentication.

Revocation must invalidate the device's authentication credential.

The Admission Engine is responsible for preventing new sessions and
coordinating termination of existing sessions and access grants.

The existence of an old session record must not permit reauthentication.

## 10. Separation of Responsibilities

| Component | Responsibility |
|---|---|
| Identity | Device identity and lifecycle |
| Credential Store | Protected K_knock persistence |
| PKI | Device certificates and certificate trust |
| Admission Engine | Authentication orchestration |
| Session Manager | Logical device session lifecycle |
| Access Policy Engine | Resource authorization |
| Firewall Controller | Enforcement of network access |

## 11. Security Requirements

- Never store K_knock in plaintext in SQLite.
- Never expose K_knock through ordinary device lookup.
- Never log authentication secrets.
- Never use ClientID as proof of device possession.
- Never allow a revoked device to authenticate.
- Fail closed when credential protection or retrieval fails.
