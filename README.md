# KnockGate

**Open-Source Zero Trust Network Access Protection**

KnockGate is an open-source network access protection system designed to make protected servers and services invisible to unauthorized network traffic.

Its core principle is simple:

**No authentication — no network visibility.**

KnockGate uses Dynamic Port Knocking, device identity verification, cryptographic authentication, and temporary firewall access grants to minimize the externally exposed attack surface of server infrastructure.

## Project Goals

- Minimize the externally exposed attack surface.
- Prevent unauthorized network discovery of protected services.
- Authenticate individual devices before granting network access.
- Use temporary, policy-controlled firewall permissions.
- Keep the architecture modular, auditable, and maintainable.
- Provide enterprise-grade security without commercial restrictions.

## Architecture

KnockGate is designed around several independent security layers:

1. **XDP/eBPF Filtering** — early Linux kernel-level filtering of incoming traffic.
2. **Dynamic Port Knocking** — device-specific, dynamically generated UDP sequences.
3. **Cryptographic Proof** — verification of device possession and authentication data.
4. **Mutual TLS 1.3** — strong device identity verification.
5. **Policy Engine** — evaluation of device permissions and requested resources.
6. **Dynamic Firewall Grants** — temporary access permissions managed through native operating system security mechanisms.
7. **KnockGateHealth** — independent health monitoring and recovery.

The system does not proxy user traffic. After authorization, clients connect directly to the protected services.

## Supported Platforms

- Linux — primary development platform.
- Windows Server — planned platform using Windows Filtering Platform (WFP).

## Technology Stack

- Go — primary implementation language.
- C / eBPF — Linux XDP kernel filtering.
- nftables — Linux firewall integration.
- Windows Filtering Platform — planned Windows firewall integration.
- SQLite — initial persistent storage.
- TLS 1.3 — secure device authentication and control channel.

## Security Principles

- Security by Minimal Attack Surface.
- Default Deny.
- No externally exposed management API.
- No independent remote administration interface.
- No unnecessary network listeners.
- Bounded resource consumption.
- Fail-closed admission behavior.
- Cryptographic operations based on established standards.
- Open and auditable source code.

## Project Status

**Early development / Architecture and MVP preparation.**

The architecture and security requirements are being defined. Implementation and validation will proceed incrementally, beginning with Linux.

KnockGate is not yet intended for production deployment.

## Licensing

KnockGate is intended to be released under the **Apache License 2.0**.

The project aims to remain free and open-source, with no mandatory registration, activation, paid features, or remote kill switch.

Commercial use, modification, and redistribution are permitted under the license terms.

## Contributing

Contributions, security research, testing, documentation, and constructive feedback are welcome.

The primary project language is English. Source-code comments, documentation, commit messages, and technical discussions should be written in English.

## Funding

KnockGate is intended to be supported through voluntary donations.

Financial contributions will never determine access to functionality or influence security decisions.

---

**Build security. Reduce exposure. Keep infrastructure under your control.**