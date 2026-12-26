# Packet Capture and Admission Engine Specification

**Status:** Normative Specification  
**Component:** `internal/capture`, `internal/session`, `internal/admission`, `platform/linux/xdp`  
**Protocol Compatibility:** KnockGate Wire Protocol v1 (`WIRE-PROTOCOL.md`)

---

## 1. Scope and Security Invariants

This document defines the unified engineering contract for packet capture, kernel-level prefiltering, the kernel-to-userspace binary ABI, session reservation semantics, temporary mTLS firewall gating, and the complete Admission Engine state machine in KnockGate v1.

### 1.1 Core Security Invariants

1. **Fail-Closed Default:** Any parsing error, boundary violation, ring buffer overflow, rate-limiter failure, policy evaluation error, empty authorization set, or firewall grant failure MUST result in rejection without granting network access.
2. **Public ClientID Rule:** `ClientID` is a public routing identifier. Knowledge or spoofing of a valid `ClientID` MUST NEVER grant network access or bypass cryptographic authentication.
3. **Zero Cryptography in Kernel:** eBPF/XDP programs MUST NOT execute HKDF, HMAC, TLS, or certificate validation.
4. **Silent Drop on KnockGate Signature:** Any non-fragmented UDP packet carrying the KnockGate protocol header prefix (`Magic == "KG"` and `Version == 0x01`) MUST ALWAYS return `XDP_DROP`, even if its `PacketType`, payload length, or `ClientID` is invalid, or if the Ring Buffer is full. It MUST NEVER reach the host UDP stack or trigger `ICMP Port Unreachable` responses.
5. **Non-Knock Traffic Preservation:** Ordinary UDP traffic lacking the KnockGate header prefix, non-UDP traffic, and fragmented IP packets MUST return `XDP_PASS` so host services and existing sessions remain unaffected.
6. **Bounded Resource Consumption:** Neither kernel BPF maps nor userspace admission structures may allocate unbounded state per source IP or per unauthenticated `ClientID`.

---

## 2. Linux Capture Architecture

### 2.1 Primary Production Backend: Native XDP + BPF Ring Buffer

For Linux production deployments, KnockGate MUST use **Native XDP (`XDP_FLAGS_DRV_MODE`)** paired with a **BPF Ring Buffer (`BPF_MAP_TYPE_RINGBUF`)** and pure-Go userspace loading (no CGo dependency required for the primary backend).

- **Generic XDP (`XDP_FLAGS_SKB_MODE`):** MUST NOT be used silently as an equivalent fallback. It is permitted only when explicitly enabled by administrator configuration and MUST trigger a degraded security posture warning in `KnockGateHealth`.

### 2.2 BPF Maps and Lifecycle Persistence

The Linux XDP program uses the following pinned BPF objects under `/sys/fs/bpf/knockgate/`:

| Object Name | BPF Type | Capacity / Sizing | Purpose |
|---|---|---|---|
| `kg_xdp_prog` | `BPF_PROG_TYPE_XDP` | 1 program | Early packet parser, `ClientID` prefilter, rate limiter |
| `kg_xdp_link` | `bpf_link` (pinned) | 1 attachment | Persistent XDP attachment surviving Core daemon restarts |
| `known_clients` | `BPF_MAP_TYPE_HASH` | Configurable (e.g., 65,536) | Maps active `uint32 ClientID` -> device state flags |
| `kg_events` | `BPF_MAP_TYPE_RINGBUF` | Power-of-two pages (e.g., 4 MiB) | Kernel-to-userspace event ring buffer |
| `src_rate_lru` | `BPF_MAP_TYPE_LRU_HASH` | 16,384 entries | Bounded per-source token/window rate state |
| `kg_stats` | `BPF_MAP_TYPE_PERCPU_ARRAY` | 1 struct per CPU | Lock-free per-CPU event budgets and drop counters |

### 2.3 Restart Persistence and State Reconciliation

1. **Pinning & Link Retention:** Both BPF maps and the `bpf_link` MUST be pinned in `bpffs`. During a normal Core daemon restart or crash, the XDP program remains attached and continues dropping unknown or malformed KnockGate packets.
2. **No Blind Map Wipe on Startup:** Core MUST NOT clear `known_clients` prior to reconciling current state.
3. **Startup Reconciliation:** On startup, Core attaches to the existing pinned maps/link (or creates them atomically if absent), queries active devices from `Identity` / `Storage`, inserts/updates all active `ClientID` entries first, and then deletes stale `ClientID` entries no longer active.
4. **Safe Update Ordering:** When registering a new device, `known_clients` MUST be updated only after atomic persistence of the device record and encrypted `K_knock`. When revoking a device, `known_clients` removal MUST occur immediately alongside session/grant revocation.

---

## 3. Packet Parsing and Classification

The XDP parser MUST validate packet boundaries strictly before every memory read (`data + offset <= data_end`).

| Layer | Parsing and Classification Rule |
|---|---|
| **Ethernet** | Support Ethernet II (`ETH_P_IP` `0x0800`, `ETH_P_IPV6` `0x86DD`). |
| **VLAN (802.1Q)** | Support up to 2 nested VLAN tags (`0x8100`, `0x88A8`). Packets with >2 VLAN tags are not classified as KnockGate and return `XDP_PASS`. |
| **IPv4** | Validate `version == 4`, `ihl >= 5`, full header within `data_end`, and `tot_len` consistency. |
| **IPv4 Fragmentation** | Check `frag_off & htons(0x3FFF) != 0` (`MF` flag or non-zero fragment offset). Fragmented IPv4 packets MUST NOT be parsed as KnockGate and MUST return `XDP_PASS`. |
| **IPv6** | Validate `version == 6` and 40-byte base header within `data_end`. |
| **IPv6 Extension Headers** | Only base header `nexthdr == IPPROTO_UDP (17)` is classified. Packets with extension headers (including Fragment Header `44`) are not classified as KnockGate and return `XDP_PASS`. |
| **UDP** | Validate 8-byte UDP header within `data_end` and verify `udp_len >= 8`. Calculate `payload_len = ntohs(udp->len) - 8`. |
| **Protocol Fragmentation Ban** | KnockGate v1 strictly forbids IP fragmentation of Knock and Proof packets. Any fragmented packet arriving at userspace fallback backends MUST be discarded. |

### 3.1 KnockGate Signature Detection vs. Ordinary UDP

To prevent malformed or truncated KnockGate probes from leaking into the host UDP stack and generating `ICMP Port Unreachable` responses, XDP separates packet classification into two strict steps:

1. **Signature Detection (`Magic` + `Version`):**
   - If `payload_len < 3` or `payload[0] != 0x4B` (`'K'`) or `payload[1] != 0x47` (`'G'`) or `payload[2] != 0x01` (`ProtocolVersion`):
     - The packet is **ordinary UDP traffic** -> return **`XDP_PASS`**.
   - Once `Magic == "KG"` and `Version == 0x01` match, the packet is classified as a **KnockGate v1 packet** and MUST NEVER return `XDP_PASS` under any subsequent condition.
2. **Structural and `ClientID` Validation (Fail-Closed `XDP_DROP`):**
   - Verify `(payload_len == 25 && payload[3] == 0x01)` OR `(payload_len == 56 && payload[3] == 0x02)`. If false: increment `malformed_kg_drops` and return **`XDP_DROP`**.
   - Read `client_id = ntohl(*(uint32_t *)(payload + 4))`.
   - If `client_id == 0` or `bpf_map_lookup_elem(&known_clients, &client_id) == NULL`: increment `unknown_client_drops` and return **`XDP_DROP`**.
---

## 4. BPF ABI (`struct kg_event`)

Kernel-to-userspace communication uses a fixed-size, naturally aligned **112-byte** C structure with explicit zeroed padding and no implicit compiler holes.

### 4.1 Binary Layout (112 Bytes Total)

| Offset | Size | C Field | Endianness | Description |
|---:|---:|---|---|---|
| 0 | 8 | `uint64_t timestamp_ns` | Host | Monotonic kernel timestamp (`bpf_ktime_get_ns()`) |
| 8 | 4 | `uint32_t ifindex` | Host | Ingress network interface index (`ctx->ingress_ifindex`) |
| 12 | 2 | `uint16_t src_port` | Host | Source UDP port (converted via `bpf_ntohs`) |
| 14 | 2 | `uint16_t dst_port` | Host | Destination UDP port (converted via `bpf_ntohs`) |
| 16 | 1 | `uint8_t ip_family` | Raw | `4` for IPv4, `6` for IPv6 |
| 17 | 1 | `uint8_t payload_len` | Raw | Exact UDP payload length (`25` or `56`) |
| 18 | 6 | `uint8_t reserved[6]` | Raw | Explicit zero padding (`0x00 * 6`) |
| 24 | 16 | `uint8_t src_ip[16]` | Network | IPv4 in `src_ip[0..3]` (zero-padded `4..15`), or 16-byte IPv6 |
| 40 | 16 | `uint8_t dst_ip[16]` | Network | IPv4 in `dst_ip[0..3]` (zero-padded `4..15`), or 16-byte IPv6 |
| 56 | 56 | `uint8_t payload[56]` | Network | Exact UDP payload (25 bytes + 31 zero bytes for Knock; 56 bytes for Proof) |

### 4.2 Compile-Time and Runtime ABI Assertions

- **C eBPF Assertion:**
  ```c
  _Static_assert(sizeof(struct kg_event) == 112, "kg_event ABI size must be 112 bytes");
  _Static_assert(__builtin_offsetof(struct kg_event, payload) == 56, "payload offset mismatch");
  ```
- **Go Userspace Assertion:** Unit tests MUST assert `unsafe.Sizeof(rawKGEvent{}) == 112` and verify exact `unsafe.Offsetof` values for every field, plus verify that unused bytes in `reserved`, IPv4 trailing bytes, and Knock payload trailing bytes are zeroed.

---

## 5. Rate Limiting and Resource Budgets

Because `ClientID` is public, an attacker can spoof a valid `ClientID` from many source addresses to flood the Ring Buffer or evict entries from an LRU map.

### 5.1 Two-Tier Rate Limiting in XDP

1. **Tier 1 — Per-Source Bounded LRU Limiter (`src_rate_lru`, 16,384 entries):**
   - Key: `{uint8_t ip_family, uint8_t pad[3], uint8_t src_ip[16]}` (20 bytes).
   - Enforces a strict token bucket / sliding window per source IP (e.g., max 64 Knock/Proof packets per second, burst 24).
   - If the source exceeds its rate limit: increment `src_ratelimit_drops` and return `XDP_DROP`.
   - If `bpf_map_update_elem` fails when creating/updating a rate entry: fail closed, increment `ratelimit_err_drops`, and return `XDP_DROP`.
2. **Tier 2 — Aggregated Per-CPU Event Budget (`kg_stats` per-CPU state):**
   - Because `BPF_MAP_TYPE_LRU_HASH` evicts oldest entries under distributed IP spoofing, XDP MUST also enforce a lock-free per-CPU event budget (e.g., max 2,000 events/sec per CPU core).
   - Total host submission throughput is bounded by the **aggregated per-CPU budget** (`NumCPU * PerCPUBudget`) rather than an uncoordinated global lock.
   - Excess packets increment `percpu_budget_drops` and return `XDP_DROP`.
3. **Ring Buffer Reservation Failure:**
   - If `bpf_ringbuf_reserve(&kg_events, sizeof(struct kg_event), 0)` returns `NULL`, increment `ringbuf_drops` and return `XDP_DROP`.

---

## 6. `PacketSource` API (Userspace Capture Contract)

All capture backends MUST implement the `PacketSource` interface in `internal/capture`:

```go
type CaptureSource uint8

const (
	CaptureSourceXDPRingBuf CaptureSource = 1
	CaptureSourceLibpcap    CaptureSource = 2
	CaptureSourceWindows    CaptureSource = 3
)

type CapturedPacket struct {
	TimestampNS uint64
	IngressIf   uint32

	SrcIP netip.Addr
	DstIP netip.Addr

	SrcPort uint16
	DstPort uint16

	PayloadLen uint8
	Payload    [56]byte

	Source CaptureSource
}

type CaptureStats struct {
	PacketsReceived      uint64
	PacketsDropped       uint64
	MalformedPackets     uint64
	RingBufferDrops      uint64
	UnknownClientDrops   uint64
	RateLimitDrops       uint64
	UserspaceQueueDrops  uint64
}

type PacketSource interface {
	Start(ctx context.Context) error
	Packets() <-chan CapturedPacket
	Stats() CaptureStats
	Close() error
}
```

### 6.1 Queueing and Lifecycle Guarantees

- `Packets()` MUST be backed by a **bounded channel** (e.g., capacity 1,024).
- If the Admission Engine consumes slower than incoming events, the capture reader MUST perform a non-blocking send (`select { case ch <- pkt: default: atomic.AddUint64(&stats.UserspaceQueueDrops, 1) }`) rather than blocking the kernel Ring Buffer consumer indefinitely.
- `Close()` MUST be idempotent, stop all reader goroutines cleanly without leaks, and close the `Packets()` channel only after reader termination.
---

## 7. Admission State Machine

The Admission Engine orchestrates device admission across UDP Knock/Proof and the TLS 1.3 mTLS Control Channel.

### 7.1 States

1. **`Idle`:** No active incomplete admission attempt for `ClientID`.
2. **`Knocking`:** Valid `KnockPacket` (`SequenceIndex == 0`) received for an active `ClientID`; awaiting remaining `knock_length - 1` packets in strict sequential order (`1 .. knock_length-1`) within the 4-second attempt deadline.
3. **`ProofPending`:** All `knock_length` Knock packets validated; awaiting single `ProofPacket` on the derived `ProofPort` before the attempt deadline expires.
4. **`MTLSHandshaking`:** `ProofPacket` HMAC verified; temporary firewall mTLS gate opened for `(SrcIP -> DstIP:ControlTCPPort)` with a strict short TTL (e.g., 5 seconds); awaiting TLS 1.3 mTLS handshake.
5. **`MTLSAuthenticated`:** TLS 1.3 handshake completed; certificate chain, EKU, `urn:knockgate:device:<ClientID>` URI SAN, CRL revocation status, and active device status verified. Temporary mTLS gate closed.
6. **`SessionPending`:** Logical device session reserved in `PENDING` state inside `Session Manager`; bulk policy snapshot evaluated across enabled resources. If zero `ALLOW` grants result, reservation is aborted and admission rejects without activating a session.
7. **`GrantsApplying`:** Authorized temporary firewall access grants being applied transactionally through `Firewall Controller`.
8. **`Active`:** All authorized grants confirmed applied in kernel firewall; reserved session promoted to `ACTIVE`.
9. **`Terminal (Rejected / Expired / Failed / Degraded)`:** Attempt failed, timed out, superseded, or entered degraded rollback reconciliation; temporary mTLS gate closed and transient attempt state purged.

### 7.2 State Transitions

```text
Idle
  └─[Valid Knock seq=0 & ClientID ACTIVE]──▶ Knocking
       ├─[Seq 1..N-1 valid & in-order]──▶ ProofPending
       ├─[Out-of-order / Dup / Timeout]──▶ Terminal (Rejected/Expired)
       └─[New valid seq=0 AttemptID]─────▶ Knocking (replaces old attempt)

ProofPending
  ├─[Valid Proof HMAC on ProofPort]────────────▶ MTLSHandshaking (opens temp TCP mTLS gate)
  └─[Invalid HMAC / Wrong Port / Timeout]──────▶ Terminal (Rejected)

MTLSHandshaking
  ├─[TLS 1.3 + Cert + SAN + CRL + Active OK]───▶ MTLSAuthenticated (closes temp TCP mTLS gate)
  └─[Handshake fail / Cert invalid / Timeout]──▶ Terminal (Rejected, closes temp TCP mTLS gate)

MTLSAuthenticated
  └─[Reserve Session PENDING]──────────────────▶ SessionPending
       ├─[Zero ALLOW Grants]───────────────────▶ Abort Reservation & Terminal (Rejected)
       └─[>= 1 ALLOW Grants]───────────────────▶ GrantsApplying
            ├─[All Grants Applied]─────────────▶ Activate Session & Active
            ├─[Grant Apply Error + Rollback OK]▶ Abort Reservation & Terminal (Failed)
            └─[Grant Apply Error + Rollback ERR]▶ Record Residual Grants & DEGRADED
```

---

## 8. Concurrency and Replay Protection

1. **Single Incomplete Attempt per `ClientID`:**
   - The Admission Engine maintains at most one active incomplete attempt (`Knocking`, `ProofPending`, or `MTLSHandshaking`) per `ClientID`.
   - Receiving a validly formatted `KnockPacket` with `SequenceIndex == 0` and a new `AttemptID` for an ACTIVE device supersedes and discards the previous incomplete attempt for that `ClientID` (including closing any open temporary mTLS gate from the superseded attempt).
   - To mitigate `SequenceIndex == 0` reset floods from spoofed source IPs, a new `seq=0` attempt MUST only supersede an existing attempt if per-`ClientID` attempt-replacement rate limits are not exceeded (e.g., max 2 new attempts per second per `ClientID`).
2. **Active Session Isolation:**
   - A failed, malformed, or timed-out new admission attempt MUST NEVER terminate or degrade an already `ACTIVE` session for that `ClientID`.
3. **First-Completion Wins:**
   - State transitions MUST be serialized per `ClientID` (via per-`ClientID` mutex or actor serialization) so concurrent operations race safely and the first completed admission wins atomically.
4. **Replay Prevention:**
   - `AttemptID` values are bound to `HKDF` salt and `HMAC` tags.
   - Once an attempt transitions out of `ProofPending` (either to `MTLSHandshaking` or `Terminal`), the attempt record is consumed and MUST NOT accept any subsequent `ProofPacket`.
   - Replaying any captured Knock or Proof packet after attempt consumption or expiration (> 4 seconds) MUST fail silently.
5. **Global Attempt Capacity:**
   - Total concurrent incomplete attempts across all devices MUST be bounded (e.g., max 4,096 active attempts globally). New attempts exceeding global capacity fail closed.

---

## 9. Identity, PKI, and Authorization

1. **Temporary mTLS Gate Contract:**
   - Opened exclusively upon valid Proof verification for the exact tuple `(SrcIP, DstIP, TCP, ControlTCPPort, IngressIf)` with a strict short TTL (default: 5 seconds).
   - MUST NOT permit access to any protected application resources—only the local TLS 1.3 Control Channel listener.
   - MUST be explicitly removed immediately upon ANY handshake outcome (success, TLS error, certificate failure, timeout, or attempt superseding), with kernel timeout fallback as a safety net.
2. **TLS 1.3 Control Channel Enforcement:**
   - Minimum and maximum TLS version MUST be `TLS 1.3`; `0-RTT` (Early Data) MUST be disabled.
   - Client certificates are mandatory (`tls.RequireAndVerifyClientCert` plus custom peer verification).
   - Concurrent handshakes and handshake duration MUST be strictly bounded.
3. **Cryptographic Identity Binding:**
   - Verify leaf certificate chain against Root CA and Intermediate CA, `BasicConstraints` (`IsCA == false`), `KeyUsageDigitalSignature`, `ExtKeyUsageClientAuth`, non-expired CRL status, and active device status in `Identity`.
   - Verify exactly one KnockGate URI SAN matching `urn:knockgate:device:<ClientID>`, where `<ClientID>` equals the `ClientID` authenticated during Knock/Proof.
4. **Bulk Policy Snapshot Evaluation & Empty-Grant Rule:**
   - Upon entering `SessionPending`, evaluate all enabled resources from `Resource Registry` for `ClientID` via `Access Policy Engine` using a consistent snapshot.
   - Default decision is `DENY`.
   - **Zero-Grant Rejection Rule:** If policy evaluation yields **zero** authorized `ALLOW` grants, the device MUST NOT transition to `Active`. The Admission Engine MUST abort the `PENDING` session reservation and reject admission cleanly.
---

## 10. Session Reservation and Firewall Transaction

Transitioning a device to `Active` requires an explicit reservation lifecycle in `Session Manager` (`internal/session`) coordinated with `Firewall Controller`:

### 10.1 Session Reservation Contract (`Reserve` / `Activate` / `Abort`)

1. **`Reserve(clientID, metadata)` -> `PendingSession`:**
   - Creates a bounded `PENDING` session reservation with a strict reservation TTL (e.g., 10 seconds).
   - Does NOT terminate or overwrite an existing `ACTIVE` session for `clientID` until `Activate` succeeds.
   - If a newer reservation for the same `clientID` is initiated while an older reservation is still `PENDING`, the older `PENDING` reservation is aborted.
   - If `Activate` is not called before the reservation TTL expires, `Session Manager` automatically expires and purges the `PENDING` reservation.
2. **`Activate(reservationID)` -> `ActiveSession`:**
   - Atomically promotes the `PENDING` reservation to `ACTIVE` only after all dynamic firewall grants are confirmed applied.
   - If an older `ACTIVE` session existed for `clientID` (e.g., during IP roaming or full re-authentication), atomically replaces/transitions it and triggers cleanup of superseded grants for the old `SrcIP`.
3. **`Abort(reservationID, reason)`:**
   - Immediately discards the `PENDING` reservation without affecting any pre-existing `ACTIVE` session.

### 10.2 Transactional Firewall Grant Application and Verifiable Rollback

1. **`GrantsApplying`:**
   - Apply each authorized grant `(SrcIP, DstIP/CIDR, Protocol, PortRange, IngressIf)` with initial lease TTL (default: 5 minutes) through `Firewall Controller`.
   - Before applying, verify no intervening device/certificate revocation or resource disablement occurred (TOCTOU protection).
2. **Verifiable Rollback on Failure:**
   - If applying any grant fails or an intervening revocation occurs, `Admission Engine` MUST attempt to revoke all grants already applied in the current transaction and verify rollback completion.
   - **Rollback Succeeded:** Call `SessionManager.Abort(reservationID)` and transition to `Terminal (Failed)`.
   - **Rollback Failed (Residual Grants Present):** Call `SessionManager.Abort(reservationID)`, record the exact unrevoked residual grant identifiers in `KnockGateHealth` / `Firewall Controller` dirty-grant registry, transition system health posture to **`DEGRADED`** (disabling new admissions), and schedule immediate high-priority firewall reconciliation until residual grants are verified removed.
3. **`Active`:**
   - Once all grants are confirmed active, call `SessionManager.Activate(reservationID)` and start periodic grant renewal (every 60s while 10s heartbeats remain healthy) and reconciliation (every 60s).

---

## 11. Failure Handling and Reconciliation

| Failure Scenario | Required System Behavior (Fail-Closed) |
|---|---|
| **Ring Buffer Overflow (`ringbuf_drops > 0`)** | XDP drops the packet (`XDP_DROP`), increments `ringbuf_drops`, and never leaks the packet to the host UDP stack. `KnockGateHealth` records backpressure telemetry. |
| **Core Daemon Crash / Restart** | Pinned XDP program and `known_clients` BPF map remain active in kernel, dropping unknown or malformed KnockGate traffic. Dynamic firewall grants and temporary mTLS gates expire naturally in kernel (`nftables` set timeouts / WFP filters) if Core is not restarted before lease expiration. On restart, Core reconciles `known_clients` and purges stale dynamic grants. |
| **Rollback Failure (Residual Grants)** | System enters `DEGRADED` mode immediately, blocks new admissions, registers residual grants as dirty, and runs continuous reconciliation until confirmed clean. |
| **Device or Certificate Revocation** | `Identity` / `PKI` notifies `Admission Engine`, `Session Manager`, and `Firewall Controller`. In-flight attempts and `PENDING` reservations are aborted; `ACTIVE` sessions transition to `REVOKED`; dynamic firewall grants are immediately removed; `ClientID` is removed from `known_clients` BPF map. |
| **Client IP Roaming** | Client performs full Knock -> Proof -> mTLS sequence from new `SrcIP`. Upon `Activate`, grants for the previous `SrcIP` are revoked atomically as grants for the new `SrcIP` are activated. |
| **System Mode `DEGRADED` or `OFF`** | In `DEGRADED`: new admissions are rejected immediately. In `OFF`: new admissions are disabled, all dynamic firewall grants and temporary mTLS gates are removed, permanent admin firewall rules remain intact, and Core does not auto-enable. |

---

## 12. Platform Backends and Implementation Order

### 12.1 Supported Platform Backends

1. **Linux Primary (`Native XDP + BPF Ring Buffer`):** Production default. Enforces `ClientID` prefiltering, malformed KnockGate drop, and two-tier rate limiting in driver space, emitting 112-byte `kg_event` records.
2. **Linux Diagnostic / Fallback (`libpcap / AF_PACKET`):** Optional non-default backend when NIC drivers lack Native XDP support. Requires host `nftables` `input` chain default policy `DROP` and suppression of `ICMP Port Unreachable` responses. `KnockGateHealth` MUST report reduced DDoS resilience.
3. **Windows Server (`Windows Filtering Platform / WFP`):** Uses native Windows packet capture/filtering mechanisms rather than emulating Linux XDP, normalizing events into `CapturedPacket` (`CaptureSourceWindows`).

### 12.2 Normative Implementation Order

Implementation MUST proceed in the following dependency order so Go contracts and state transitions are verified independently of kernel/driver bindings:

1. **`internal/capture`:** Normalized `CapturedPacket`, 112-byte `kg_event` ABI decoder, `PacketSource` interface, bounded queue, `CaptureStats`, and ABI/lifecycle tests.
2. **`internal/session` (Extension):** `PENDING` state, `Reserve` / `Activate` / `Abort` contract, reservation TTL expiration, and concurrency tests.
3. **`internal/admission`:** Knock/Proof state machine, temporary mTLS gate lifecycle, TLS 1.3 + PKI/CRL verification, bulk policy snapshot with zero-grant rejection, transactional firewall grants with verifiable rollback, and `-race` test suites.
4. **`platform/linux/xdp`:** C eBPF program (`kg_xdp.c`), `cilium/ebpf` loader, map/link pinning, startup reconciliation, and kernel ABI/parser tests.

---

## 13. Security Tests and Acceptance Criteria

Before marking the Capture and Admission layers complete, automated test suites MUST verify:

1. **ABI Layout Tests:** Exact 112-byte size, field offsets, endianness, and zero-padding of `struct kg_event` across C and Go.
2. **Parser Boundary & Fuzz Tests:** Fuzzing of L2 (Ethernet, 1/2/3 VLAN tags), IPv4 (IHL, `tot_len`, `MF`/offset fragmentation), IPv6 (base vs extension headers), UDP length mismatches, and malformed `KG` packets without out-of-bounds reads or `XDP_PASS` leaks.
3. **XDP Action Verification:** Confirm `XDP_DROP` on unknown `ClientID`, `XDP_DROP` on malformed `KG` packets, `XDP_DROP` on recognized Knock/Proof (including on Ring Buffer full), and `XDP_PASS` on ordinary UDP and fragmented IP packets.
4. **Rate-Limiter Resilience:** Verify per-source LRU limits and aggregated per-CPU event budgets under simulated multi-IP `ClientID` spoofing floods.
5. **Session Reservation & Concurrency Tests (`go test -race`):**
   - `Reserve` -> `Activate` and `Reserve` -> `Abort` isolation from existing `ACTIVE` sessions.
   - Automatic expiration of unactivated `PENDING` reservations.
   - Out-of-order, duplicate-index, and expired (>4s) Knock sequences; Proof replay; cross-`ClientID` certificate substitution.
6. **Zero-Grant Rejection & Verifiable Rollback Tests:**
   - Authenticated device with zero `ALLOW` policies rejected without activating a session.
   - Simulated `Firewall Controller` failure during `GrantsApplying` verifying rollback, plus simulated rollback failure triggering `DEGRADED` posture and residual grant registration.
7. **Restart Reconciliation Tests:** Simulated Core restart verifying `known_clients` sync and cleanup of orphaned firewall grants.

---

**End of Specification**