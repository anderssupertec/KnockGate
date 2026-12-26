# Packet Capture and Admission Engine Specification

**Status:** Normative Specification  
**Component:** `internal/capture`, `internal/session`, `internal/admission`, `platform/linux/xdp`  
**Protocol Compatibility:** KnockGate Wire Protocol v1 (`WIRE-PROTOCOL.md`)

---

## 1. Scope and Security Invariants

This document defines the engineering contract for packet capture, kernel-level prefiltering, the kernel-to-userspace binary ABI, session reservation semantics, temporary mTLS firewall gating, and the Admission Engine state machine in KnockGate v1.

### 1.1 Core Security Invariants

1. **Fail-Closed Default:** Any parsing error, boundary violation, ring buffer overflow, rate-limiter failure, policy evaluation error, empty authorization set, or firewall grant failure MUST result in rejection without granting network access.
2. **Public ClientID Rule:** `ClientID` is a public routing identifier. Knowledge or spoofing of a valid `ClientID` MUST NEVER grant network access or bypass cryptographic authentication.
3. **Zero Cryptography in Kernel:** eBPF/XDP programs MUST NOT execute HKDF, HMAC, TLS, or certificate validation.
4. **Silent Drop on KnockGate Signature:** Any non-fragmented UDP packet carrying the KnockGate v1 signature (`Magic == "KG"` and `Version == 0x01`) MUST ALWAYS return `XDP_DROP`, regardless of its `PacketType`, payload length, `ClientID`, rate-limit status, or Ring Buffer availability. It MUST NEVER reach the host UDP stack or trigger `ICMP Port Unreachable` responses.
5. **Non-Knock Traffic Preservation:** Ordinary UDP traffic without the complete KnockGate v1 signature, non-UDP traffic, and fragmented IP packets MUST return `XDP_PASS`.
6. **Bounded Resource Consumption:** Neither kernel BPF maps nor userspace admission structures may allocate unbounded state per source IP or unauthenticated `ClientID`.
7. **Authentication Before Authorization:** A recognized `ClientID` is only a preliminary lookup key. Admission requires successful Knock, Proof, TLS 1.3 mTLS, certificate validation, device status validation, and policy evaluation.
8. **No Premature Session Activation:** A session MUST NOT become `ACTIVE` before all required firewall grants have been successfully committed and verified.
9. **Active Session Isolation:** A failed new admission attempt MUST NOT terminate an existing active session for the same device.
10. **Kernel/User-Space Boundary:** XDP performs bounded packet classification and filtering only. Protocol state, cryptographic verification, policy evaluation, session management, and firewall orchestration belong to userspace.

---

## 2. Linux Capture Architecture

### 2.1 Primary Production Backend: Native XDP + BPF Ring Buffer

For Linux production deployments in v1, KnockGate MUST use:

- Native XDP (`XDP_FLAGS_DRV_MODE`);
- `BPF_MAP_TYPE_RINGBUF`;
- a pinned `bpf_link` attachment;
- pure-Go userspace loading and management;
- a bounded userspace packet queue.

The primary backend MUST NOT silently switch to another capture mechanism.

**Generic XDP (`XDP_FLAGS_SKB_MODE`) is outside the scope of KnockGate v1.** It MUST NOT be used as an automatic fallback or presented as equivalent to Native XDP.

If the selected network interface or driver does not support the required Native XDP capabilities, the Linux XDP backend MUST fail initialization. The system MUST report the unsupported capability and MUST NOT silently downgrade its packet-filtering guarantees.

Hardware XDP offload is not required in v1. Native driver-mode XDP and hardware offload are distinct capabilities.

### 2.2 Diagnostic Capture

`libpcap` and `AF_PACKET` may be used in isolated development, diagnostics, troubleshooting, and test tooling.

They MUST NOT be used as production fallback implementations of the Linux `PacketSource` backend in v1.

A diagnostic capture tool MUST NOT be presented as providing the same early-drop, resource-protection, or DDoS-resilience properties as Native XDP.

### 2.3 BPF Maps and Lifecycle Persistence

The Linux XDP backend uses the following pinned objects under:

`/sys/fs/bpf/knockgate/`

| Object Name | BPF Type | Capacity / Sizing | Purpose |
|---|---|---|---|
| `kg_xdp_prog` | `BPF_PROG_TYPE_XDP` | 1 program | Early packet parser, ClientID prefilter, rate limiter |
| `kg_xdp_link` | `bpf_link` | 1 attachment | Persistent XDP attachment surviving Core restarts |
| `kg_meta` | `BPF_MAP_TYPE_ARRAY` | 1 entry | Versioned metadata and lifecycle state |
| `known_clients` | `BPF_MAP_TYPE_HASH` | Configurable | Active `uint32 ClientID` membership |
| `kg_events` | `BPF_MAP_TYPE_RINGBUF` | Configurable | Kernel-to-userspace event transport |
| `src_rate_lru` | `BPF_MAP_TYPE_LRU_HASH` | 16,384 entries | Bounded per-source rate state |
| `kg_stats` | `BPF_MAP_TYPE_PERCPU_ARRAY` | 1 entry per CPU | Per-CPU event budgets and counters |

The exact map layouts, maximum entries, byte sizes, metadata version, and compatibility rules MUST be defined by the Linux XDP lifecycle specification.

The `known_clients` map value is a `uint32` flags field. In v1, all values MUST be zero. Membership in the map is the only meaning of an entry; non-zero flags are reserved and MUST be rejected by the loader.

The Ring Buffer size MUST be a power-of-two number of bytes and MUST satisfy the kernel's page-size alignment requirements. The configured value MUST be validated against the actual system page size.

### 2.4 Restart Persistence and State Reconciliation

1. **Pinning and Link Retention:** BPF maps and the `bpf_link` MUST be pinned in `bpffs`. During a normal Core restart or crash, the XDP program remains attached and continues applying its kernel-level filtering rules.
2. **No Blind Map Wipe:** Core MUST NOT clear `known_clients` before reconciling current Identity and Storage state.
3. **Startup Reconciliation:** Core MUST attach to compatible existing pinned objects or create a new object set according to the lifecycle contract. It MUST query active devices, upsert all active `ClientID` entries first, and delete stale entries only after all required upserts succeed.
4. **Safe Update Ordering:** A new device MUST be persisted together with its encrypted `K_knock` before it is inserted into `known_clients`.
5. **Revocation Ordering:** Device revocation MUST invalidate in-flight admissions, terminate the device session, remove its firewall grants, and remove its `ClientID` from `known_clients`. The operation MUST be coordinated so that a stale queued event cannot result in a new grant.
6. **No Partial READY State:** If map capacity is insufficient or any required map update fails, the backend MUST NOT report READY or permit new admissions.

---

## 3. Packet Parsing and Classification

The XDP parser MUST validate packet boundaries before every memory access.

All offsets and lengths MUST be checked against both the available frame boundary (`data_end`) and the protocol-defined enclosing packet length.

### 3.1 Ethernet and VLAN

| Layer | Parsing and Classification Rule |
|---|---|
| Ethernet | Support Ethernet II with `ETH_P_IP` (`0x0800`) and `ETH_P_IPV6` (`0x86DD`). |
| VLAN | Support up to two nested VLAN tags (`0x8100`, `0x88A8`). |
| Excess VLAN Tags | Frames with more than two VLAN tags are not classified as KnockGate and return `XDP_PASS`. |
| Unsupported EtherType | Return `XDP_PASS`. |

The implementation MUST account for NIC VLAN offload behavior. The effective packet representation visible to the XDP program depends on the driver and offload configuration. The backend MUST NOT assume that every on-wire VLAN tag is necessarily present in the packet data.

### 3.2 IPv4

The parser MUST:

- validate `version == 4`;
- validate `ihl >= 5`;
- validate that the complete IPv4 header is inside `data_end`;
- validate that `tot_len` is at least `ihl * 4 + 8`;
- validate that the IPv4 total length does not exceed the available frame data;
- validate the UDP header and payload against the IPv4 total length;
- reject malformed length relationships from KnockGate classification.

IPv4 fragmentation MUST be detected using the fragment offset and MF flag:

`frag_off & htons(0x3FFF) != 0`

Fragmented IPv4 packets MUST NOT be parsed as KnockGate and MUST return `XDP_PASS`.

The parser MUST NOT interpret non-initial fragments as UDP packets.

### 3.3 IPv6

The parser MUST:

- validate `version == 6`;
- validate that the 40-byte base header is inside `data_end`;
- validate the IPv6 payload length against available frame data;
- classify UDP only when the base header's `nexthdr == IPPROTO_UDP (17)`.

IPv6 extension headers, including the Fragment Header (`44`), are not traversed in v1. Packets containing extension headers MUST return `XDP_PASS`.

IPv6 jumbograms are not supported in v1 and MUST NOT be classified as KnockGate packets.

### 3.4 UDP

The parser MUST:

- validate the complete 8-byte UDP header;
- validate `udp_len >= 8`;
- calculate the UDP payload length as `ntohs(udp->len) - 8`;
- validate that the UDP length does not exceed the enclosing IP payload;
- require the UDP length to match the enclosing IP payload length for packets classified as KnockGate;
- validate all packet boundaries before accessing UDP payload bytes.

Ethernet padding beyond the IP packet length MUST NOT be interpreted as UDP payload.

### 3.5 Protocol Fragmentation Ban

KnockGate v1 strictly forbids IP fragmentation of Knock and Proof packets.

Native XDP MUST NOT attempt to reassemble fragments.

Any fragmented packet received by a future diagnostic or non-XDP parser MUST be discarded from KnockGate protocol processing. Such a parser MUST NOT reconstruct an admission packet from fragments.

### 3.6 KnockGate Signature Detection

XDP MUST distinguish ordinary UDP traffic from KnockGate v1 traffic before applying protocol-specific validation.

**Step 1 — Signature Detection**

If any of the following conditions is true:

- UDP payload length is less than 3;
- `payload[0] != 0x4B` (`'K'`);
- `payload[1] != 0x47` (`'G'`);
- `payload[2] != 0x01` (`ProtocolVersion`);

the packet is ordinary UDP traffic and MUST return `XDP_PASS`.

**Step 2 — KnockGate Structural Validation**

Once the complete signature matches, the packet is classified as KnockGate v1 and MUST NEVER return `XDP_PASS`.

The parser MUST validate:

- Knock: `payload_len == 25` and `payload[3] == 0x01`;
- Proof: `payload_len == 56` and `payload[3] == 0x02`.

Any other packet type or payload length MUST increment the malformed KnockGate counter and return `XDP_DROP`.

**Step 3 — ClientID Prefilter**

The parser MUST read the 32-bit ClientID in network byte order.

If `ClientID == 0` or the ClientID is absent from `known_clients`, the packet MUST increment the unknown-client counter and return `XDP_DROP`.

A successful lookup is not authentication. It only allows the packet to proceed to the next bounded filtering stage.

### 3.7 Ring Buffer Submission

For a structurally valid packet with a recognized ClientID:

1. Apply the required rate limits.
2. Construct a zero-initialized `kg_event`.
3. Reserve Ring Buffer space.
4. Populate the event.
5. Submit the event.
6. Return `XDP_DROP`.

If rate limiting rejects the packet, it MUST return `XDP_DROP`.

If Ring Buffer reservation fails, the packet MUST increment `ringbuf_drops` and return `XDP_DROP`.

A recognized KnockGate packet MUST NEVER reach the host UDP stack, regardless of whether an event was successfully submitted.

---

## 4. BPF ABI (`struct kg_event`)

Kernel-to-userspace communication uses a fixed-size, naturally aligned 112-byte C structure with explicit zeroed padding and no implicit compiler holes.

### 4.1 Binary Layout

| Offset | Size | C Field | Endianness | Description |
|---:|---:|---|---|---|
| 0 | 8 | `uint64_t timestamp_ns` | Host | Monotonic kernel timestamp (`bpf_ktime_get_ns()`) |
| 8 | 4 | `uint32_t ifindex` | Host | Ingress interface index |
| 12 | 2 | `uint16_t src_port` | Host | Source UDP port |
| 14 | 2 | `uint16_t dst_port` | Host | Destination UDP port |
| 16 | 1 | `uint8_t ip_family` | Raw | `4` for IPv4, `6` for IPv6 |
| 17 | 1 | `uint8_t payload_len` | Raw | Exact UDP payload length (`25` or `56`) |
| 18 | 6 | `uint8_t reserved[6]` | Raw | Explicit zero padding |
| 24 | 16 | `uint8_t src_ip[16]` | Network | IPv4 in bytes 0–3 with zero padding, or full IPv6 |
| 40 | 16 | `uint8_t dst_ip[16]` | Network | IPv4 in bytes 0–3 with zero padding, or full IPv6 |
| 56 | 56 | `uint8_t payload[56]` | Network | Exact UDP payload, followed by zero padding when shorter |

The ABI size is exactly 112 bytes.

IPv4-mapped IPv6 addresses MUST remain IPv6 addresses in the Go representation. The decoder MUST NOT silently unmap them.

### 4.2 Compile-Time and Runtime Assertions

C eBPF code MUST include compile-time layout assertions:

```c
_Static_assert(sizeof(struct kg_event) == 112,
               "kg_event ABI size must be 112 bytes");

_Static_assert(__builtin_offsetof(struct kg_event, timestamp_ns) == 0,
               "timestamp offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, ifindex) == 8,
               "ifindex offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, src_port) == 12,
               "src_port offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, dst_port) == 14,
               "dst_port offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, ip_family) == 16,
               "ip_family offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, payload_len) == 17,
               "payload_len offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, reserved) == 18,
               "reserved offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, src_ip) == 24,
               "src_ip offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, dst_ip) == 40,
               "dst_ip offset mismatch");

_Static_assert(__builtin_offsetof(struct kg_event, payload) == 56,
               "payload offset mismatch");
```

Go unit tests MUST assert:

- exact 112-byte ABI size;
- exact offset of every field;
- host byte order for metadata fields;
- correct network byte order for IP addresses and protocol payload;
- zeroed reserved bytes;
- zeroed IPv4 trailing bytes;
- zeroed unused Knock payload bytes;
- preservation of IPv4-mapped IPv6 addresses.

The C and Go ABI definitions MUST be updated together. An ABI change requires an explicit ABI version change and compatibility handling.

---

## 5. Rate Limiting and Resource Budgets

Because `ClientID` is public, an attacker can spoof a valid ClientID from many source addresses to flood the Ring Buffer or cause LRU churn.

XDP MUST enforce two independent bounded filtering tiers before Ring Buffer submission.

### 5.1 Tier 1 — Per-Source Bounded LRU Limiter

Map: `src_rate_lru` (`BPF_MAP_TYPE_LRU_HASH`).

Capacity: 16,384 entries.

Key layout:

```c
struct kg_rate_key {
    uint8_t ip_family;
    uint8_t pad[3];
    uint8_t src_ip[16];
};
```

The key is exactly 20 bytes.

IPv4 addresses MUST occupy the first four address bytes, with the remaining twelve address bytes zeroed. IPv6 addresses MUST occupy all sixteen address bytes.

The map value MUST contain an explicitly versioned rate-limiter state. Its final field layout MUST be defined in the Linux XDP lifecycle specification and shared by C and Go where applicable.

The implementation MUST enforce a per-source rate limit using a bounded token-bucket or equivalent algorithm.

The previously discussed values (for example, 64 packets per second and burst 24) are preliminary examples, NOT normative v1 limits. Final parameters MUST be established through controlled load testing and documented before production release.

**Concurrency requirements:**

- Concurrent CPUs MUST NOT perform unsynchronized read-modify-write operations on shared rate state.
- The implementation MUST use a verifier-supported synchronization strategy, such as a supported BPF spin-lock or atomic algorithm.
- Required kernel capabilities MUST be probed at startup.
- If the selected synchronization mechanism is unavailable, the backend MUST fail initialization rather than silently use an unsafe limiter.
- LRU eviction MUST NOT disable aggregate protection.
- Failure to create or update a required rate entry MUST fail closed and increment the rate-limiter error counter.

### 5.2 Tier 2 — Aggregated Per-CPU Event Budget

Map: `kg_stats` (`BPF_MAP_TYPE_PERCPU_ARRAY`).

The backend MUST enforce an aggregate event-submission budget using per-CPU state.

The purpose is to bound total userspace event submission even when an attacker distributes spoofed traffic across many source addresses and causes LRU churn.

The aggregate host submission rate is bounded by the sum of configured per-CPU budgets.

The implementation MUST define:

- the monotonic time window;
- the budget counter;
- the maximum budget per CPU;
- safe update semantics;
- behavior on counter rollover;
- behavior when the budget state cannot be read or updated.

Per-CPU map storage alone does not make a composite token-bucket or window update automatically atomic. The implementation MUST prevent unsafe concurrent updates on the same CPU.

The numeric per-CPU budget and window duration remain implementation parameters until validated by load testing. The illustrative value of 2,000 events per second per CPU is not a normative limit.

If the aggregate budget is exhausted, XDP MUST increment `percpu_budget_drops` and return `XDP_DROP`.

### 5.3 Ring Buffer Reservation Failure

If:

```c
bpf_ringbuf_reserve(&kg_events, sizeof(struct kg_event), 0)
```

returns `NULL`, XDP MUST increment `ringbuf_drops` and return `XDP_DROP`.

The backend MUST expose Ring Buffer backpressure through capture statistics and system health telemetry.

Ring Buffer overflow MUST NOT cause recognized KnockGate packets to pass to the host stack.

### 5.4 Counter Semantics and Userspace Mapping

Kernel counters and normalized userspace capture statistics serve different purposes and MUST NOT be conflated.

The kernel MUST maintain distinct internal counters for at least:

- malformed KnockGate signatures and packet structures;
- unknown or zero ClientIDs;
- per-source rate-limit rejections;
- aggregate per-CPU budget rejections;
- rate-limiter state operation failures;
- Ring Buffer reservation failures.

The exact kernel counter layout is defined by the Linux XDP lifecycle specification.

The Go `CaptureStats` contract MUST preserve the following semantics:

| Go Counter | Normative Meaning |
|---|---|
| `PacketsReceived` | Number of normalized events successfully received by the userspace packet reader. It does not count all packets inspected or dropped by XDP. |
| `PacketsDropped` | Aggregate number of packets dropped by the kernel or platform capture backend, including packets represented by specific kernel drop counters. |
| `MalformedPackets` | Number of malformed ABI events or normalized packet records rejected by the userspace decoder or capture backend. It does not include XDP parser rejections. |
| `RingBufferDrops` | Number of recognized KnockGate packets dropped because Ring Buffer reservation failed. |
| `UnknownClientDrops` | Number of recognized KnockGate packets dropped because ClientID was zero or absent from `known_clients`. |
| `RateLimitDrops` | Aggregate number of packets rejected by Tier 1 per-source limiting and Tier 2 aggregate per-CPU event budgeting. |
| `QueueEnqueued` | Number of normalized packets successfully enqueued into the bounded userspace queue. |
| `UserspaceQueueDrops` | Number of normalized packets rejected because the bounded userspace queue was full or closed. |

The following additional rules are mandatory:

1. `PacketsReceived` MUST be incremented when the userspace reader successfully receives an event from the Ring Buffer or equivalent production capture source.
2. `PacketsDropped` MUST count each dropped packet no more than once in its aggregate total, even when a corresponding specific drop counter is also incremented.
3. `PacketsDropped` is an aggregate counter and overlaps with specific drop counters. It MUST NOT be added to `RingBufferDrops`, `UnknownClientDrops`, or `RateLimitDrops` when calculating totals.
4. `MalformedPackets` MUST retain its userspace decoding and framing semantics. XDP malformed-packet counters MUST remain separate kernel telemetry.
5. Tier 1 and Tier 2 rejection counters MUST remain separately observable in kernel telemetry even though both are represented by the aggregate `RateLimitDrops` field in the common Go API.
6. Rate-limiter state operation failures MUST have a dedicated kernel diagnostic counter and MUST be exposed through backend health and observability telemetry. They MUST NOT be silently classified as successful rate-limit operations.
7. Kernel parser drops, unknown-client drops, rate-limit drops, and Ring Buffer drops MUST be observable without requiring those packets to reach userspace.
8. `QueueEnqueued` and `UserspaceQueueDrops` MUST count userspace queue outcomes, not kernel packet-filtering decisions.
9. Counter snapshots are best-effort independent reads. They are not guaranteed to represent one globally atomic instant.

The common `CaptureStats` structure MUST NOT be expanded solely to mirror every internal kernel diagnostic counter. Platform-specific diagnostic counters may be exposed through the backend's observability interface without changing the normalized `PacketSource` contract.

---

## 6. `PacketSource` API

All production capture backends MUST implement the `PacketSource` contract in `internal/capture`.

The Linux Native XDP backend is the only production Linux capture backend in v1. Windows may provide a separate native WFP backend under its own platform implementation.

Diagnostic capture tools such as libpcap are not production `PacketSource` backends in v1.

### 6.1 Normalized Capture Types

The current Go contract is:

```go
type CaptureSource uint8

const (
    XDPRingBuf CaptureSource = 1
    Libpcap    CaptureSource = 2
    Windows    CaptureSource = 3
)

const MaxPayloadSize = 56

type CapturedPacket struct {
    TimestampNS uint64
    IngressIf   uint32

    SrcIP netip.Addr
    DstIP netip.Addr

    SrcPort uint16
    DstPort uint16

    PayloadLen uint8
    Payload    [MaxPayloadSize]byte

    Source CaptureSource
}

type CaptureStats struct {
    PacketsReceived     uint64
    PacketsDropped      uint64
    MalformedPackets    uint64
    RingBufferDrops     uint64
    UnknownClientDrops  uint64
    RateLimitDrops      uint64
    QueueEnqueued       uint64
    UserspaceQueueDrops uint64
}

type PacketSource interface {
    Start(ctx context.Context) error
    Packets() <-chan CapturedPacket
    Stats() CaptureStats
    Close() error
}
```

The source field identifies the backend that produced the normalized packet. It is not part of the 112-byte kernel ABI.

The Linux XDP ABI decoder MUST set `Source` to `XDPRingBuf`.

### 6.2 Queueing and Lifecycle Guarantees

1. `Packets()` MUST be backed by a bounded channel.
2. The default userspace queue capacity is 1,024 packets unless explicitly configured.
3. The Ring Buffer reader MUST use non-blocking queue delivery.
4. If the userspace queue is full, the reader MUST increment `UserspaceQueueDrops` and continue draining the kernel Ring Buffer.
5. The reader MUST NOT block indefinitely waiting for Admission Engine consumption.
6. `Start(ctx)` MUST NOT be called more than once on the same source instance.
7. `Close()` MUST be idempotent.
8. `Close()` MUST stop all reader goroutines cleanly.
9. The `Packets()` channel MUST be closed only after all producer goroutines have terminated.
10. The backend MUST NOT close the queue while a producer can still enqueue.
11. Context cancellation MUST initiate orderly reader shutdown.
12. A zero-value queue or source MUST NOT be treated as a successfully initialized backend.

The Linux XDP backend owns the Ring Buffer reader and its bounded userspace queue. The Admission Engine consumes normalized `CapturedPacket` values and MUST NOT depend on raw BPF ABI structures.

---

## 7. Admission State Machine

The Admission Engine orchestrates device admission across UDP Knock, UDP Proof, and the TLS 1.3 mTLS Control Channel.

### 7.1 States

1. **`Idle`:** No active incomplete admission attempt exists for the ClientID.
2. **`Knocking`:** A valid Knock packet with `SequenceIndex == 0` has initiated an attempt for an active device. The engine awaits the remaining packets in strict sequential order within the attempt deadline.
3. **`ProofPending`:** All Knock packets have been validated. The engine awaits the single Proof packet on the derived Proof port.
4. **`MTLSHandshaking`:** Proof HMAC has been verified. A temporary firewall gate is opened for the exact TCP mTLS control-channel tuple.
5. **`MTLSAuthenticated`:** TLS 1.3 handshake, certificate chain, EKU, URI SAN, CRL status, and active device status have been verified. The temporary new-connection gate is closed.
6. **`SessionPending`:** A bounded PENDING session reservation has been created. The Admission Engine evaluates all enabled resources and their policies using a consistent snapshot.
7. **`GrantsApplying`:** Authorized dynamic firewall grants are being installed under the Firewall Controller's transaction contract.
8. **`Active`:** All authorized grants have been committed and verified. The reservation is promoted to an ACTIVE session.
9. **`Terminal`:** The attempt was rejected, expired, superseded, failed, or entered degraded rollback reconciliation. Transient attempt state is purged.

### 7.2 Protocol Timing

The Knock sequence uses the protocol-defined length, normally 16 packets, with the allowed range of 12–20 packets.

The complete attempt deadline is 4 seconds.

The client sends packets at the protocol-defined interval. The Admission Engine MUST enforce the attempt deadline using a monotonic clock.

No incomplete Knock or Proof attempt may be resumed after process restart.

### 7.3 State Transitions

```text
Idle
  └─[Valid Knock seq=0 & ClientID ACTIVE]──▶ Knocking
       ├─[Valid sequential Knock packets]──▶ ProofPending
       ├─[Out-of-order / Duplicate / Timeout]──▶ Terminal
       └─[New permitted seq=0 AttemptID]──▶ Knocking (replaces old attempt)

ProofPending
  ├─[Valid Proof HMAC on derived ProofPort]──▶ MTLSHandshaking
  └─[Invalid Proof / Wrong Port / Timeout]──▶ Terminal

MTLSHandshaking
  ├─[TLS 1.3 + certificate + SAN + CRL + ACTIVE device]──▶ MTLSAuthenticated
  └─[Handshake failure / Invalid certificate / Timeout]──▶ Terminal

MTLSAuthenticated
  └─[Reserve PENDING session]──▶ SessionPending
       ├─[Zero ALLOW grants]──▶ Abort Reservation / Terminal
       └─[One or more ALLOW grants]──▶ GrantsApplying
            ├─[All grants committed and verified]──▶ Activate Session / Active
            ├─[Grant failure + rollback verified]──▶ Abort Reservation / Terminal
            └─[Rollback failure]──▶ Abort Reservation / DEGRADED
```

---

## 8. Concurrency, Source Binding, and Replay Protection

### 8.1 Single Incomplete Attempt per ClientID

The Admission Engine MUST maintain at most one incomplete admission attempt per ClientID.

A validly formatted Knock packet with `SequenceIndex == 0` and a new AttemptID may supersede the previous incomplete attempt only when:

- the device is currently ACTIVE in Identity;
- the packet is valid for the expected derived destination port;
- the AttemptID is new for the attempt;
- the per-ClientID attempt-replacement rate limit permits replacement.

Superseding an attempt MUST discard its transient state and close any temporary mTLS gate belonging to that attempt.

A malformed packet or invalid new attempt MUST NOT supersede an existing valid attempt.

The per-ClientID replacement rate limit MUST be bounded. The previously discussed value of two new attempts per second is an initial example, not a final normative production parameter.

### 8.2 Active Session Isolation

A failed, malformed, or timed-out new admission attempt MUST NEVER terminate or degrade an already ACTIVE session for the same ClientID.

A new admission attempt and an existing active session are separate lifecycle objects until a new session has successfully activated.

### 8.3 First-Completion Wins

State transitions MUST be serialized per ClientID, using a per-ClientID mutex, actor serialization, or an equivalent concurrency-safe mechanism.

Concurrent Proof, mTLS completion, timeout, revocation, and superseding operations MUST NOT produce multiple active reservations or duplicate firewall grant transactions.

The first valid terminal or activation transition wins atomically.

### 8.4 Source Binding

The Admission Engine MUST bind an attempt to the network-observed source tuple.

The following values MUST be consistent throughout the attempt:

- source IP address;
- destination IP address;
- ingress interface identity.

The source address MUST be obtained from the captured packet or trusted kernel/socket metadata. It MUST NOT be accepted from a client-supplied protocol field.

The Proof packet MUST match the source binding established by the Knock sequence.

The mTLS TCP connection MUST originate from the same bound source IP and reach the expected destination and control-channel port.

If any required binding changes, the attempt MUST be rejected and a complete new admission attempt is required.

Source port is not a stable device identity and MUST NOT be used as a substitute for ClientID or certificate identity.

NAT and roaming behavior MUST be documented as deployment constraints. A legitimate source-address change requires a full new Knock → Proof → mTLS sequence.

### 8.5 Replay Prevention

1. AttemptID is bound to the protocol's HKDF derivation and HMAC authentication.
2. Once an attempt leaves `ProofPending`, its attempt record is consumed.
3. A consumed attempt MUST NOT accept another Proof packet.
4. A replayed Knock or Proof packet after attempt consumption or expiration MUST fail silently.
5. An attempt MUST NOT be accepted after its monotonic deadline.
6. Process restart MUST discard all incomplete attempt state.

### 8.6 Global Attempt Capacity

The total number of incomplete attempts across all devices MUST be bounded.

The previously discussed capacity of 4,096 attempts is a design baseline and MUST be validated against actual memory and CPU budgets before being finalized as a production default.

Attempts exceeding the configured global capacity MUST be rejected without unbounded allocation.

---

## 9. Identity, PKI, and Authorization

### 9.1 Temporary mTLS Gate Contract

The temporary mTLS gate is opened only after successful Proof verification.

It MUST be restricted to the exact tuple:

`(SrcIP, DstIP, TCP, ControlTCPPort, IngressIf)`

The default gate lease is 5 seconds.

The gate MUST:

- permit only the local TLS 1.3 Control Channel listener;
- NOT grant access to protected application resources;
- be removed immediately after any handshake outcome;
- have a kernel-enforced timeout as a safety net;
- be removed when its attempt is superseded or revoked.

Removal of the temporary new-connection gate MUST NOT unintentionally terminate an already authenticated and established control-channel TCP connection.

The Firewall Controller MUST explicitly distinguish the temporary permission to establish a new mTLS connection from the lifecycle of an established authenticated control connection. The latter remains governed by the session and control-channel lifecycle.

### 9.2 TLS 1.3 Control Channel

- Minimum and maximum TLS version MUST be TLS 1.3.
- TLS 0-RTT Early Data MUST be disabled.
- Client certificates are mandatory.
- Concurrent handshakes MUST be bounded.
- Handshake duration MUST be bounded.
- Handshake failure MUST close the temporary gate and discard the attempt.

### 9.3 Cryptographic Identity Binding

The Admission Engine MUST verify:

- certificate chain against the configured Root CA and Intermediate CA;
- leaf certificate `BasicConstraints` (`IsCA == false`);
- `KeyUsageDigitalSignature`;
- `ExtKeyUsageClientAuth`;
- certificate validity;
- CRL signature, issuer, validity, and revocation status;
- active device status in Identity;
- exactly one KnockGate URI SAN matching `urn:knockgate:device:<ClientID>`.

The ClientID in the certificate URI SAN MUST match the ClientID authenticated during Knock and Proof.

A certificate for another device MUST NOT be accepted, even if it chains to the same CA.

### 9.4 Bulk Policy Snapshot Evaluation

Upon entering `SessionPending`, the Admission Engine MUST evaluate all enabled resources for the authenticated ClientID using a consistent Storage snapshot.

The evaluation MUST follow these rules:

- disabled resources are excluded;
- missing policies default to DENY;
- explicit DENY policies do not produce grants;
- only enabled resources with an explicit ALLOW policy produce grants;
- malformed records or evaluation errors fail closed.

**Zero-Grant Rejection Rule:** If the resulting authorization set contains zero ALLOW grants, admission MUST be rejected. The PENDING reservation MUST be aborted, and no session may become ACTIVE.

The Admission Engine MUST NOT allow the client to select or request a subset of resources during this admission flow.

### 9.5 Authorization Revalidation

A consistent database snapshot provides a point-in-time view. It does not by itself prevent policy or device changes between evaluation and firewall application.

Before grants are committed, the Admission Engine MUST revalidate relevant device, certificate, resource, and policy state.

Revocation and policy changes MUST be coordinated with grant application so that an obsolete snapshot cannot create or preserve unauthorized access.

If the implementation cannot establish that the authorization state is still valid, it MUST abort the reservation and MUST NOT activate the session.

---

## 10. Session Reservation and Firewall Transaction

Transitioning a device to ACTIVE requires an explicit reservation lifecycle in `Session Manager`, coordinated with the Firewall Controller.

### 10.1 Session Reservation Contract

The Session Manager MUST expose the following logical operations:

#### `Reserve(clientID, metadata) -> PendingSession`

- Creates a bounded PENDING reservation.
- Uses a strict reservation TTL; the initial design value is 10 seconds.
- MUST NOT terminate or overwrite an existing ACTIVE session.
- A newer reservation for the same ClientID MUST invalidate the older PENDING reservation.
- MUST NOT permit two concurrent valid reservations for the same ClientID.
- An unactivated reservation MUST expire and be purged after its TTL.

#### `Activate(reservationID) -> ActiveSession`

- Atomically promotes a valid PENDING reservation to ACTIVE.
- MUST be called only after all required firewall grants are committed and verified.
- If an older ACTIVE session exists, replacement and cleanup of its superseded grants MUST be coordinated with activation.
- MUST reject expired, aborted, or superseded reservation IDs.

#### `Abort(reservationID, reason)`

- Immediately invalidates the PENDING reservation.
- MUST NOT affect a pre-existing ACTIVE session.
- MUST be safe to call more than once.

The reservation lifecycle MUST be concurrency-safe and covered by `go test -race`.

### 10.2 Firewall Grant Application

Each authorized grant represents a bounded permission containing:

- source IP;
- destination IP or CIDR;
- protocol;
- destination port or port range;
- ingress interface scope where configured;
- owning session;
- lease expiration.

The initial dynamic grant lease is 5 minutes.

The Firewall Controller MUST track grant ownership and MUST NOT remove a shared rule while another valid owner still requires it.

### 10.3 Transaction and Atomic Visibility

All grants belonging to one admission transaction MUST be applied without exposing a partially authorized resource set.

The platform backend MUST use an atomic firewall batch/transaction where available, or an equivalent staging-and-commit mechanism that prevents traffic from using partially applied grants.

Sequentially installing effective allow rules and hoping to roll them back later is not an acceptable substitute for transaction semantics.

The Admission Engine MUST NOT call `SessionManager.Activate` until the Firewall Controller confirms that the complete grant set is committed and verified.

### 10.4 TOCTOU Protection

Before committing grants, the Admission Engine MUST verify that:

- the device remains ACTIVE;
- the certificate has not been revoked;
- the reservation remains valid;
- all granted resources remain enabled;
- the relevant policies still authorize the grants.

Any failed revalidation MUST abort the transaction.

### 10.5 Verifiable Rollback

If grant application fails or authorization becomes invalid during the transaction, the Admission Engine MUST attempt to remove every grant installed by that transaction.

**Rollback succeeded:**

- verify that no transaction-owned residual grant remains;
- abort the PENDING reservation;
- transition the attempt to Terminal.

**Rollback failed:**

- abort the PENDING reservation;
- record exact residual grant identifiers;
- enter DEGRADED health posture;
- disable new admissions;
- schedule immediate high-priority firewall reconciliation;
- remain DEGRADED until residual grants are verified removed.

The system MUST NOT report a clean rollback based only on a successful delete request. It MUST verify the resulting firewall state.

### 10.6 Activation and Renewal

After all grants have been committed and verified:

1. Activate the reservation.
2. Establish the active control-channel/session lifecycle.
3. Start grant renewal.
4. Reconcile grants periodically.

Grant renewal occurs every 60 seconds while the session's 10-second heartbeat remains healthy.

Grant reconciliation occurs every 60 seconds.

Renewal MUST NOT continue for disconnected, expired, revoked, or otherwise invalid sessions.

---

## 11. Failure Handling and Reconciliation

| Failure Scenario | Required System Behavior |
|---|---|
| Ring Buffer overflow | XDP returns `XDP_DROP`, increments `ringbuf_drops`, and never leaks the packet to the host stack. Health records backpressure telemetry. |
| Rate limiter failure | XDP returns `XDP_DROP`; the backend records the limiter failure. |
| Core crash or restart | Pinned XDP program and maps remain active. Dynamic firewall grants and temporary gates expire through kernel-enforced leases if Core does not renew them. |
| Startup map reconciliation failure | Backend MUST NOT report READY or enable admissions. Existing compatible XDP filtering remains attached. |
| Firewall rollback failure | System enters DEGRADED, blocks new admissions, records residual grants, and reconciles until clean. |
| Device or certificate revocation | In-flight attempts and PENDING reservations are aborted; active session is revoked; dynamic grants are removed; ClientID is removed from `known_clients`. |
| Resource disablement or policy change | Affected grants are reconciled and removed. A stale snapshot MUST NOT authorize new grants. |
| Client IP roaming | Client performs a full Knock → Proof → mTLS sequence from the new source address. Grants for the previous source are removed under the session replacement transaction. |
| DEGRADED mode | New admissions are rejected. Grant renewal is disabled where required by the health contract; existing leases expire unless a valid recovery policy explicitly permits otherwise. |
| OFF mode | New admissions are disabled; KnockGate-owned dynamic grants and temporary gates are removed; permanent administrative firewall rules remain intact. OFF MUST NOT automatically re-enable itself. |

### 11.1 Stale Ring Buffer Events

Events may remain queued or unread when Core crashes or restarts.

The Linux XDP lifecycle implementation MUST follow the recovery procedure in `06-linux-xdp-lifecycle.md`.

Admission MUST remain paused during recovery and reconciliation.

No incomplete attempt may be reconstructed from old Ring Buffer events.

The backend MUST establish a monotonic recovery cutoff and discard stale events according to the lifecycle specification before forwarding new events to Admission.

### 11.2 Revocation Race Protection

Removing a ClientID from `known_clients` prevents subsequent packets from being admitted by XDP, but it does not retroactively erase events already submitted to the Ring Buffer or already delivered to userspace.

Therefore, Admission MUST revalidate device status before Proof processing, before mTLS acceptance, and before firewall grant commitment.

A queued event for a revoked device MUST NOT result in a new session or firewall grant.

---

## 12. Platform Backends and Implementation Order

### 12.1 Linux

The only supported production Linux capture backend in v1 is:

**Native XDP + BPF Ring Buffer.**

It provides:

- early KnockGate signature classification;
- unknown ClientID prefiltering;
- malformed KnockGate packet dropping;
- bounded per-source rate limiting;
- aggregate per-CPU event budgets;
- normalized 112-byte event delivery.

Generic XDP and libpcap/AF_PACKET are not production fallback backends in v1.

### 12.2 Windows

Windows Server requires a native Windows Filtering Platform (WFP) implementation.

The WFP backend MUST normalize captured events into the common `CapturedPacket` contract.

It MUST implement equivalent admission, source-binding, and bounded-resource guarantees using Windows-native filtering mechanisms. It MUST NOT attempt to emulate Linux XDP.

The Windows implementation is a separate platform backend and does not change the Linux Native XDP requirements.

### 12.3 Normative Implementation Order

Implementation MUST proceed in the following dependency order:

1. **`internal/capture`:** Normalized `CapturedPacket`, 112-byte `kg_event` ABI decoder, `PacketSource`, bounded queue, capture statistics, ABI and lifecycle tests.
2. **`internal/session`:** PENDING state, `Reserve` / `Activate` / `Abort`, reservation TTL, concurrency and isolation tests.
3. **`internal/admission`:** Knock/Proof state machine, source binding, temporary mTLS gate lifecycle, TLS 1.3 and PKI/CRL verification, bulk policy snapshot, zero-grant rejection, transactional firewall grants, verifiable rollback, and race tests.
4. **`platform/linux/xdp`:** C eBPF program, pure-Go loader, capability probing, map/link pinning, interface selection, lifecycle recovery, Ring Buffer reader, and kernel parser tests.
5. **Integration:** Full admission tests using the Linux XDP backend and the platform Firewall Controller.

The implementation MUST preserve the separation between protocol logic, Admission Engine orchestration, platform capture, and firewall operations.

---

## 13. Security Tests and Acceptance Criteria

Before marking Capture and Admission complete, automated tests MUST verify the following.

### 13.1 ABI and Decoder

- Exact 112-byte C and Go structure size.
- Exact offsets for every ABI field.
- Host and network byte order.
- Zeroed reserved bytes and unused payload bytes.
- IPv4 trailing zero bytes.
- IPv4-mapped IPv6 preservation.
- Invalid family, address, interface, port, and payload length rejection.

### 13.2 Parser Boundary and Fuzz Tests

Fuzzing MUST cover:

- Ethernet header truncation;
- one, two, and three VLAN tags;
- IPv4 IHL and total-length boundaries;
- IPv4 MF and fragment-offset handling;
- IPv6 base header and extension-header handling;
- IPv6 payload-length boundaries;
- UDP length mismatches;
- Ethernet padding;
- malformed KnockGate signatures;
- malformed Knock and Proof packets.

No parser path may perform an out-of-bounds access.

### 13.3 XDP Action Verification

Tests MUST confirm:

- unknown ClientID → `XDP_DROP`;
- malformed recognized KnockGate packet → `XDP_DROP`;
- valid Knock/Proof packet → `XDP_DROP` after event submission;
- Ring Buffer full → `XDP_DROP`;
- rate-limit rejection → `XDP_DROP`;
- ordinary UDP → `XDP_PASS`;
- non-UDP traffic → `XDP_PASS`;
- fragmented IP traffic → `XDP_PASS`;
- unsupported IPv6 extension-header traffic → `XDP_PASS`.

### 13.4 Rate-Limiter Resilience

Tests MUST verify:

- per-source rate enforcement;
- aggregate per-CPU budget enforcement;
- concurrent updates under the selected synchronization mechanism;
- LRU eviction behavior;
- map update failure behavior;
- counter and time-window rollover behavior;
- multi-source spoofing pressure;
- Ring Buffer backpressure.

The implementation MUST NOT rely on unsynchronized shared read-modify-write operations.

### 13.5 PacketSource Lifecycle

Tests MUST verify:

- bounded queue behavior;
- non-blocking producer behavior;
- queue-full accounting;
- concurrent producers and consumers;
- context cancellation;
- repeated `Close()` calls;
- channel closure only after producer termination;
- rejection of repeated `Start()` calls;
- no goroutine leaks during shutdown.

### 13.6 Admission and Session Concurrency

Using `go test -race`, tests MUST verify:

- one incomplete attempt per ClientID;
- valid replacement of an incomplete attempt;
- invalid replacement does not destroy a valid attempt;
- active session isolation;
- first-completion-wins behavior;
- `Reserve` → `Activate`;
- `Reserve` → `Abort`;
- reservation TTL expiration;
- no activation of expired or superseded reservations;
- Proof replay rejection;
- source-binding mismatch rejection;
- cross-ClientID certificate substitution rejection.

### 13.7 Authorization and Firewall Transaction

Tests MUST verify:

- zero ALLOW grants reject admission;
- disabled resources do not produce grants;
- missing policy defaults to DENY;
- policy changes during admission are detected;
- device revocation during admission is detected;
- grants are not partially exposed;
- successful rollback removes all transaction-owned grants;
- failed rollback records residual grants and triggers DEGRADED;
- an existing ACTIVE session survives a failed new admission;
- activation occurs only after firewall commit verification.

### 13.8 Restart and Lifecycle Recovery

Tests MUST verify:

- compatible pinned XDP objects survive Core restart;
- `known_clients` reconciliation inserts active IDs before deleting stale IDs;
- map capacity failure prevents READY;
- stale Ring Buffer events are discarded;
- no incomplete attempts resume after restart;
- orphaned dynamic grants are reconciled;
- OFF removes KnockGate-owned dynamic grants without removing permanent administrative rules;
- incompatible pinned objects are not blindly overwritten or detached.

---

## 14. Compatibility and Normative References

This specification MUST be read together with:

- `WIRE-PROTOCOL.md` — KnockGate Wire Protocol v1;
- `06-linux-xdp-lifecycle.md` — Linux Native XDP compatibility, interface selection, BPF object lifecycle, and recovery;
- the implementation contracts in `internal/capture`, `internal/session`, `internal/admission`, and the platform Firewall Controller.

If an implementation detail conflicts with a normative security invariant in this document, the implementation MUST be corrected or the specification MUST be explicitly revised and versioned.

Changes to the binary ABI, protocol behavior, map layouts, admission state machine, or firewall transaction semantics require coordinated updates to the relevant specifications and tests.

---

**End of Specification**