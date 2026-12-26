
# Local PKI Architecture

## 1. Purpose

This document defines the local certificate authority architecture
used by a standalone KnockGate installation.

KnockGate operates its own local PKI and does not require an external
centralized certificate authority service.

## 2. PKI Hierarchy

The approved hierarchy consists of:

1. Root CA.
2. Intermediate CA.
3. Device certificates.

The Root CA is kept offline.

The Intermediate CA is used for routine device certificate issuance
and revocation operations.

## 3. Root CA

The Root CA is the trust anchor of the local KnockGate installation.

Requirements:

- Root CA private key must remain offline during normal operation.
- Root CA must not be used for routine device certificate issuance.
- Root CA signs the Intermediate CA certificate.
- Root CA private-key material must be stored separately from ordinary
  application data.
- Root CA recovery must be part of the installation backup procedure.

The online KnockGate Core must not require continuous access to the
Root CA private key.

## 4. Intermediate CA

The Intermediate CA performs routine certificate operations.

Responsibilities:

- Sign device certificate requests.
- Maintain certificate issuance records.
- Sign certificate revocation lists.
- Enforce certificate validity and issuance constraints.

The Intermediate CA private key must be protected using the
approved secure key storage mechanisms.

## 5. Device Certificates

Each device certificate represents one registered device.

The certificate profile includes:

- ECDSA P-256 public key.
- Digital Signature key usage.
- Client Authentication extended key usage.
- URI SAN binding to the device ClientID.
- CA Basic Constraints set to false.

The URI SAN format is:

    urn:knockgate:device:<ClientID>

Device private keys are generated on the client.

The client private key must never be transmitted to the server.

The server receives a certificate signing request (CSR), validates it,
and signs the corresponding public key.

## 6. Certificate Validity

The existing PKI implementation defines:

- Root CA default validity: 10 years.
- Intermediate CA default validity: 5 years.
- Device certificate default validity: 90 days.
- Device certificate maximum validity: 90 days.

Certificate validity must be checked during authentication.

Expired certificates must not be accepted.

## 7. Certificate Issuance Records

The PKI must maintain persistent issuance metadata.

Records must support:

- Certificate serial number.
- Associated ClientID.
- Certificate fingerprint.
- Issuance timestamp.
- Expiration timestamp.
- Revocation status.
- Revocation timestamp and reason, where applicable.

Certificate serial numbers must be unique within the issuing CA.

Serial-number uniqueness must survive application restarts.

## 8. Certificate Revocation

The Intermediate CA issues and signs CRLs.

The CRL lifecycle must support:

- Persistent CRL number.
- Monotonically increasing CRL number.
- Issuance timestamp.
- Next update timestamp.
- Revoked certificate serial numbers.
- Revocation reason.

The application must reject invalid, expired, incorrectly signed,
or stale CRLs.

The application must prevent CRL rollback.

Certificate revocation must be coordinated with the Admission Engine
and existing network access grants.

## 9. Certificate Verification

Certificate verification must include:

- Chain validation to the configured trust anchor.
- Certificate validity period.
- Client Authentication EKU.
- Digital Signature key usage.
- CA Basic Constraints.
- Public-key algorithm and curve requirements.
- Exactly one expected KnockGate device URI SAN.
- URI SAN ClientID binding.
- Certificate revocation status.

A valid certificate belonging to another ClientID must not authenticate
the current device.

## 10. Device Lifecycle Integration

Device revocation and certificate revocation are related but separate
operations.

The Identity component manages device status.

The PKI component manages certificate validity and revocation.

The Admission Engine must reject authentication if the device is
inactive or the certificate is invalid or revoked.

Existing sessions and firewall grants must be handled through the
appropriate lifecycle components.

## 11. Offline Root CA Operations

The initial installation must support:

1. Root CA creation in a protected offline environment.
2. Intermediate CA key and CSR generation on the KnockGate server.
3. Offline signing of the Intermediate CA CSR by the Root CA.
4. Import and validation of the signed Intermediate CA certificate.
5. Verification that the imported Intermediate CA chains to the
   configured Root CA.

The Root CA private key must not be imported into the normal running
KnockGate Core.

## 12. Separation of Responsibilities

| Component | Responsibility |
|---|---|
| Root CA | Trust anchor and Intermediate CA signing |
| Intermediate CA | Routine issuance and CRL signing |
| PKI Manager | Certificate lifecycle and validation |
| Identity | Device identity and status |
| Admission Engine | Authentication decision |
