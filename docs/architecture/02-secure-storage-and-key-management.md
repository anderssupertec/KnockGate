
# Secure Storage and Key Management

## 1. Purpose

This document defines the protection of persistent cryptographic
secrets used by KnockGate.

The storage design separates encrypted application data from the
operating-system-protected master key.

## 2. Design Principles

- Secrets must be encrypted before persistent storage.
- Encryption keys must not be stored alongside encrypted data in plaintext.
- Master-key access must be restricted to the KnockGate service identity.
- An unavailable or invalid master key must cause a fail-closed error.
- Existing encrypted data must never be silently abandoned or replaced
  with newly generated keys.
- Backup and recovery must account for both encrypted data and key material.

## 3. Data Encryption

K_knock and other application secrets must be encrypted before
being written to persistent storage.

The approved baseline encryption construction is:

- AES-256-GCM.
- A unique cryptographically random nonce for each encryption operation.
- Authenticated Additional Data (AAD) binding the encrypted value to
  its logical owner, including ClientID where applicable.

The storage format must be versioned to support future cryptographic
format migrations.

Authentication failure during decryption must be treated as a security
error. The application must not return partially decrypted data.

## 4. Master Key

The application master key:

- Contains 256 bits of cryptographically random key material.
- Is generated during secure initialization.
- Is protected by the operating system.
- Is not stored in plaintext in SQLite.
- Must not be logged or exposed through management interfaces.

The application must not silently generate a replacement master key
when an existing key is unreadable, invalid, or unavailable.

## 5. Windows Provider

On Windows, the baseline provider uses Windows Data Protection API
(DPAPI).

The protected master-key blob is associated with the Windows account
used by the KnockGate service.

Operational requirements:

- Run KnockGate under a dedicated, stable service account.
- Preserve the service account identity across restarts.
- Do not assume a DPAPI blob can be moved to another Windows account.
- Treat DPAPI decryption failure as a fatal key-access error.

TPM-backed protection may be used as an additional protection layer
where available.

## 6. Linux Provider

On Linux, the baseline provider uses a dedicated master-key file.

Requirements:

- The key directory must be owned by the KnockGate service account.
- The key directory must have permissions equivalent to 0700.
- The key file must have permissions equivalent to 0600.
- The key file must be a regular file.
- The key file must be owned by the KnockGate service account.
- Symbolic-link substitution must be rejected.
- Invalid permissions or ownership must cause initialization failure.

The Linux file provider is a baseline filesystem-protected mechanism.
It is not equivalent to hardware-backed key storage.

TPM 2.0 integration is an optional future provider.

## 7. Initialization and Failure Handling

The key provider must distinguish between:

- First-time initialization.
- Successful loading of an existing key.
- Missing key.
- Invalid key format.
- Permission or ownership failure.
- Operating-system protection failure.
- Decryption failure.

An existing but unreadable or malformed key must never be replaced
automatically.

The application must fail closed when secure key access is unavailable.

## 8. SQLite Storage

Encrypted device credentials must be stored separately from ordinary
device metadata.

The credential storage schema must support:

- Device association.
- Ciphertext.
- Nonce.
- Encryption format version.
- Provisioning state.
- Creation and update timestamps.

Database migrations must be forward-only.

Existing migrations must not be rewritten to introduce new security
requirements.

## 9. Backup and Recovery

A backup containing encrypted credentials is not sufficient by itself.

Recovery requires the corresponding protected master-key material.

Backup procedures must protect the master key independently from the
database backup.

For DPAPI-protected keys, recovery must account for the Windows account
and DPAPI protection context.

For Linux, recovery must account for the protected key file and its
access controls.

Restoring encrypted data without the corresponding key material must
not result in silent credential regeneration.

## 10. Operational Security

- Never log plaintext secrets.
- Never log master-key material.
- Never expose protected credentials through ordinary APIs.
- Restrict filesystem access to the service identity.
- Fail closed on key access errors.
- Do not introduce plaintext fallback modes.
