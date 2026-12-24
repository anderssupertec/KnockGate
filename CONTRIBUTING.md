\# Contributing to KnockGate



Thank you for your interest in contributing to KnockGate.



KnockGate is an open-source security project. Contributions should prioritize security, reliability, simplicity, and maintainability.



\## Core Principles



All contributions must respect the following principles:



\- Security by Minimal Attack Surface.

\- Default Deny.

\- Fail-closed admission behavior.

\- Minimal external dependencies.

\- Transparent and auditable implementation.

\- No unnecessary network-facing interfaces.



\## Development Language



\- Go is the primary development language.

\- C may be used for Linux kernel-level eBPF/XDP components.

\- Source code comments must be written in English.

\- Documentation, commit messages, and technical discussions should use English.



\## Code Contributions



Please ensure that contributions:



\- Follow established Go conventions.

\- Include appropriate tests.

\- Handle errors explicitly.

\- Avoid unnecessary dependencies.

\- Do not introduce hardcoded credentials, secrets, or private keys.

\- Do not weaken existing security controls.

\- Include documentation for significant changes.



\## Dependencies and Licensing



Apache License 2.0 is the preferred license for third-party dependencies.



MIT and BSD-licensed dependencies may also be considered.



All direct and transitive dependencies must have their licenses reviewed before inclusion.



Dependencies with restrictive or incompatible licensing require explicit review.



\## Pull Requests



Please keep pull requests focused and reasonably small.



Each pull request should include:



\- A clear description of the change.

\- The reason for the change.

\- Relevant tests and test results.

\- Security implications, where applicable.

\- Documentation updates, if needed.



Security-sensitive changes require additional scrutiny.



\## Reporting Bugs



Use GitHub Issues for general bugs and feature requests.



Do not publish security vulnerabilities in public issues. Follow the instructions in \[SECURITY.md](SECURITY.md).



\## Design Changes



Significant architectural changes should be discussed before implementation.



Security, protocol, cryptographic, and firewall-related changes require particular care.



\## Licensing



By submitting a contribution, you agree that your contribution will be distributed under the project's Apache License 2.0 terms.



Thank you for helping make KnockGate more secure and accessible.

