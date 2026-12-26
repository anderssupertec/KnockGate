# Linux XDP Compatibility, Interface Selection, and BPF Object Lifecycle

**Status:** Normative Specification
**Component:** `platform/linux/xdp`, `internal/observability`
**Minimum Kernel:** Linux 5.10 LTS
**Recommended Kernel:** Linux 6.1 LTS or newer
**Protocol:** KnockGate v1
**Related Specification:** `docs/architecture/05-capture-and-admission-spec.md`

---

## 1. Scope and Security Invariants

This document defines the Linux Native XDP backend lifecycle, kernel compatibility requirements, network interface selection, BPF object ownership, persistent pinning, startup recovery, and controlled uninstall.

The Linux backend is responsible for:

- Loading the KnockGate XDP program.
- Creating and validating required BPF maps.
- Attaching the program in Native XDP driver mode.
- Maintaining the BPF Ring Buffer reader.
- Synchronizing active ClientIDs.
- Preserving owned BPF objects across Core restarts.
- Recovering from interrupted initialization and shutdown.
- Detaching and removing owned objects during explicit uninstall.

The backend MUST comply with the packet processing and admission contracts defined in `05-capture-and-admission-spec.md`.

### 1.1. Mandatory security invariants

1. Native XDP is the only production Linux capture backend in v1.
2. Generic XDP is outside the v1 scope.
3. libpcap and AF_PACKET MAY be used for development diagnostics but MUST NOT be used as production capture fallbacks.
4. The backend MUST NOT replace, detach, or modify an XDP program it does not own.
5. The backend MUST NOT blindly delete or recreate pinned BPF objects.
6. The backend MUST preserve a valid attached XDP program and its maps across an ordinary Core restart.
7. An incompatible or unrecognized object set MUST NOT be automatically destroyed.
8. Admission MUST remain disabled until the capture backend is fully initialized and verified.
9. A failed initialization MUST NOT leave the system reporting READY.
10. Uninstall MUST be explicit and resumable.
11. All BPF objects MUST be verified before they are used or removed.
12. Kernel capability detection MUST be based on actual runtime operations, not solely on `uname -r`.

### 1.2. Out of scope

The following are not part of Linux XDP v1:

- Generic XDP.
- Hardware XDP offload.
- Multiple simultaneous capture interfaces.
- Automatic interface migration.
- Automatic replacement of foreign XDP programs.
- libpcap production fallback.
- Automatic destruction of incompatible pinned objects.

Hardware offload is distinct from Native XDP driver mode and MUST NOT be treated as an equivalent attachment mode.

---

## 2. Kernel Compatibility and Runtime Capability Detection

### 2.1. Kernel baseline

Linux 5.10 LTS is the minimum supported kernel baseline.

Linux 6.1 LTS or newer is recommended for production deployments.

The kernel version alone MUST NOT be treated as proof that a required feature is available. Distribution-specific kernel configurations, backports, driver implementations, and BPF subsystem restrictions may affect actual capability.

### 2.2. Required capabilities

The backend MUST verify the following capabilities before entering READY:

| Capability | Requirement |
|---|---|
| BPF syscall | Required |
| XDP program type | Required |
| Native XDP driver attachment | Required |
| BPF map creation | Required |
| BPF map pin/get operations | Required |
| BPF object information queries | Required |
| BPF Ring Buffer map | Required |
| Ring Buffer userspace reader | Required |
| BPF link support for XDP | Required |
| Required map types | Required |
| Required helper functions | Required |
| Required verifier acceptance | Required |

The implementation MUST test actual availability through controlled capability probes and object creation or loading operations.

A failed capability probe MUST NOT be silently interpreted as permission to use Generic XDP.

### 2.3. XDP attachment mode

The backend MUST attach using Native XDP driver mode.

The requested attachment mode MUST be explicit in the XDP attach operation.

The backend MUST NOT silently fall back to:

- Generic XDP.
- Hardware offload.
- An alternative packet capture mechanism.

If Native XDP attachment fails, initialization MUST fail or enter DEGRADED according to the lifecycle state. Admission MUST remain disabled.

### 2.4. BPF link support

The backend MUST use an XDP BPF link for attachment ownership and lifecycle management.

If the kernel or environment does not support the required XDP BPF link operations, the backend MUST NOT silently substitute a legacy attachment mechanism in v1.

The backend MUST verify the resulting link information and its relationship to the expected program and interface.

---

## 3. Network Interface Selection

### 3.1. Single-interface model

KnockGate v1 supports one configured ingress interface per Linux Core instance.

The selected interface is used for:

- Native XDP attachment.
- Ingress interface identification in captured events.
- Source-binding information passed to Admission Engine.
- Interface-scoped firewall grant evaluation.

Multiple simultaneous XDP interfaces are outside the v1 scope.

### 3.2. Interface identification

The interface MUST be selected through explicit administrator configuration.

The backend MUST resolve the configured interface name to its current interface index (`ifindex`) during startup.

The backend MUST validate:

- The interface exists.
- The interface is not a loopback interface.
- The interface index is valid and nonzero.
- The interface can be queried successfully.
- The interface is suitable for Native XDP attachment.

An interface that is administratively DOWN SHOULD produce a clear warning. The backend MUST NOT assume that the interface is operational merely because it exists.

The backend MUST NOT impose an arbitrary Ethernet-only device-type whitelist. Native XDP capability and actual attachment success determine compatibility.

### 3.3. Interface identity changes

The configured interface name is not a permanent interface identity.

The backend MUST compare the resolved `ifindex` with the interface index recorded in the owned BPF metadata.

If the configured interface resolves to a different index than the existing attachment:

- The existing attachment MUST NOT be detached automatically.
- The existing pinned object set MUST NOT be silently reused for the new interface.
- The backend MUST enter an incompatible or recovery-required state.
- Administrator intervention or an explicit migration procedure is required.

Automatic interface migration is outside v1.

### 3.4. Foreign XDP attachment detection

Before attempting attachment, the backend MUST inspect the selected interface for an existing XDP attachment.

If an attachment exists, the backend MUST determine whether it belongs to the current KnockGate instance.

The backend MUST NOT:

- Replace an unknown program.
- Detach an unknown program.
- Assume that an existing program belongs to KnockGate because its name resembles a KnockGate program name.
- Use an unconditional replace flag.

A race between the pre-check and the attachment operation MUST be handled by the kernel attachment operation itself. If the attachment cannot be acquired without replacing an existing program, initialization MUST fail safely.

---

## 4. Process Ownership and Lifecycle Lock

### 4.1. Lock location

The Linux backend MUST use:

`/run/lock/knockgate-xdp.lock`

The lock MUST be acquired using `flock`.

### 4.2. Lock ownership

The Core process MUST acquire the lock before performing any operation that can modify the KnockGate XDP lifecycle.

The lock MUST remain held for the entire period during which the process owns and manages the backend.

Operations protected by the lock include:

- Initialization.
- BPF object creation.
- BPF object pinning.
- XDP attachment.
- Recovery.
- Interface compatibility checks that lead to mutation.
- ClientID map synchronization.
- Uninstall.

Administrative commands that modify the same lifecycle MUST acquire the same lock.

Read-only diagnostic commands MAY inspect objects without acquiring the exclusive lifecycle lock, but MUST NOT modify them.

### 4.3. Concurrent startup

If the lock is already held, a second Core instance MUST terminate startup with an explicit `ALREADY_RUNNING` result.

The second process MUST NOT:

- Modify pinned maps.
- Attach another XDP program.
- Detach an existing program.
- Reinitialize the Ring Buffer.
- Change lifecycle metadata.

### 4.4. Lock recovery

The lock is released automatically by the operating system when the owning process exits.

A stale lock file MUST NOT be interpreted as proof that a process is still running. The kernel lock state, not the existence of the file, determines ownership.

The lock file MUST have restrictive permissions and be located in a directory not writable by untrusted users.

---

## 5. Pinned BPF Object Storage

### 5.1. Pin directory

All persistent KnockGate BPF objects MUST reside under:

`/sys/fs/bpf/knockgate/`

The directory MUST be located on a mounted BPF filesystem.

The backend MUST verify the filesystem type using `statfs` and the BPF filesystem magic value:

`0xcafe4a11`

The directory MUST:

- Be owned by the configured KnockGate service UID.
- Have permissions equivalent to `0700`.
- Not be a symbolic link.
- Be a real directory.
- Be located on the expected BPF filesystem.

The backend MUST NOT follow symbolic links when validating the directory or its contents.

### 5.2. Directory identity

The backend MUST retain the verified directory identity during lifecycle operations.

Before and after BPF object pin/get operations, it MUST revalidate that the directory still refers to the expected directory and filesystem.

The implementation SHOULD retain an open directory file descriptor and use descriptor-relative operations where supported.

### 5.3. BPF pin/get pathname semantics

`BPF_OBJ_PIN` and `BPF_OBJ_GET` use pathname-based object operations. They MUST NOT be documented or implemented as though these commands directly accept a directory file descriptor.

The backend MUST use fixed, validated object basenames and construct paths rooted in the verified KnockGate pin directory.

The implementation MUST:

- Reject path separators in object basenames.
- Reject `.` and `..`.
- Never accept administrator-supplied arbitrary object paths.
- Revalidate the directory identity around pathname-based BPF operations.
- Use descriptor-relative `unlinkat` operations for removing pinned entries where applicable.
- Avoid recursive deletion.

Only the backend may create or remove objects in this directory.

### 5.4. Object naming

The following object names are reserved for KnockGate v1:

| Object | Pinned name |
|---|---|
| Metadata map | `kg_meta` |
| Active ClientID map | `known_clients` |
| Ring Buffer map | `kg_events` |
| Source rate limiter | `src_rate_lru` |
| Per-CPU statistics | `kg_stats` |
| XDP program | `kg_xdp_prog` |
| XDP link | `kg_xdp_link` |

Unknown objects in the directory MUST NOT be deleted automatically.

An unexpected object MUST cause the backend to enter a recovery-required or incompatible state.

---

## 6. BPF Object Manifest

The backend MUST create or verify the following object set.

### 6.1. `kg_meta`

| Property | Value |
|---|---|
| Map type | `BPF_MAP_TYPE_ARRAY` |
| Key size | 4 bytes |
| Value size | 64 bytes |
| Maximum entries | 1 |

This map stores the lifecycle metadata described in Section 7.

### 6.2. `known_clients`

| Property | Value |
|---|---|
| Map type | `BPF_MAP_TYPE_HASH` |
| Key size | 4 bytes |
| Value size | 4 bytes |
| Maximum entries | Configurable |
| Default maximum | 65,536 |
| Minimum | 1 |
| Maximum | 1,048,576 |

The key is the public 32-bit ClientID.

The value is a 32-bit flags field.

All flags MUST be zero in v1. Unknown or nonzero flags MUST NOT be interpreted as authorization.

Only ACTIVE devices may be present in this map.

ClientID is an early packet-filtering identifier, not an authenticator.

### 6.3. `kg_events`

| Property | Value |
|---|---|
| Map type | `BPF_MAP_TYPE_RINGBUF` |
| Minimum size | 256 KiB |
| Default size | 4 MiB |
| Maximum size | 64 MiB |

The configured size MUST:

- Be a power of two.
- Be a multiple of the actual system page size.
- Be within the supported kernel and implementation limits.

The userspace reader MUST consume events without blocking the XDP packet-processing path.

Ring Buffer overflow MUST be treated as a packet event loss condition and handled according to Specification 05. The XDP program MUST still drop recognized KnockGate packets even when it cannot submit an event.

### 6.4. `src_rate_lru`

| Property | Value |
|---|---|
| Map type | `BPF_MAP_TYPE_LRU_HASH` |
| Key size | 20 bytes |
| Value size | Versioned `kg_rate_val` |
| Maximum entries | 16,384 |

The key identifies the source IP address and address family.

IPv4 keys MUST use the first four bytes for the IPv4 address and zero-fill the remaining twelve bytes.

IPv6 keys MUST use all sixteen address bytes.

IPv4-mapped IPv6 addresses MUST remain distinguishable from IPv4 addresses.

The rate-limiter value layout and synchronization algorithm MUST be defined in the implementation ABI and validated by C and Go layout tests.

The implementation MUST NOT perform unsynchronized read-modify-write operations on shared per-source rate-limiter state.

### 6.5. `kg_stats`

| Property | Value |
|---|---|
| Map type | `BPF_MAP_TYPE_PERCPU_ARRAY` |
| Key size | 4 bytes |
| Value size | 64 bytes |
| Maximum entries | 1 |

The map contains per-CPU counters and aggregate-budget state.

The value layout MUST be versioned and MUST have matching C and Go layout assertions.

Updates to shared budget state MUST use a concurrency-safe mechanism.

### 6.6. XDP program

The loaded program MUST:

- Use the XDP program type.
- Reference only the expected KnockGate maps.
- Implement the packet parsing and classification rules from Specification 05.
- Use the required verifier-compatible helpers.
- Avoid cryptographic verification in XDP.
- Return the specified XDP action for each packet category.

The backend MUST verify the program's map relationships through kernel object information.

### 6.7. XDP link

The pinned XDP link MUST identify:

- The expected program.
- The expected interface index.
- Native driver attachment mode.

The backend MUST verify the link/program/interface relationship during startup and recovery.

---

## 7. BPF Metadata ABI

### 7.1. Metadata structure

`kg_meta` contains a single 64-byte value.

The normative layout is:

| Field | Offset | Size |
|---|---:|---:|
| `magic` | 0 | 8 |
| `abi_version` | 8 | 4 |
| `metadata_version` | 12 | 4 |
| `lifecycle_state` | 16 | 4 |
| `ifindex` | 20 | 4 |
| `xdp_flags` | 24 | 4 |
| `ringbuf_bytes` | 28 | 4 |
| `program_sha256` | 32 | 32 |
| **Total** | **0** | **64** |

All integer fields use native host byte order.

The magic field MUST contain the fixed KnockGate metadata signature defined by the implementation.

### 7.2. Version fields

`abi_version` identifies the BPF/userspace data ABI.

`metadata_version` identifies the metadata structure and lifecycle semantics.

A change to field layout or interpretation MUST increment the corresponding version.

An unsupported version MUST be treated as incompatible.

### 7.3. Lifecycle states

The following metadata lifecycle states are defined:

- `INITIALIZING`
- `ATTACHED`
- `UNINSTALLING`

The metadata state MUST be updated at the corresponding lifecycle transitions.

The metadata state is not, by itself, proof that an attachment exists. The backend MUST independently verify actual kernel objects and attachment state.

### 7.4. Attachment flags

The metadata `xdp_flags` field MUST identify Native XDP driver mode.

It MUST NOT identify Generic XDP or hardware offload as an acceptable v1 mode.

### 7.5. Program hash

`program_sha256` identifies the embedded BPF ELF object used by the backend.

The backend MUST calculate the hash from the exact embedded ELF bytes before loading.

The hash is a compatibility and provenance identifier stored in metadata. It is not independently recoverable from the kernel's loaded program information.

Runtime object identity MUST be verified separately through kernel program IDs, map IDs, link information, and expected relationships.

### 7.6. ABI validation

The C and Go implementations MUST contain compile-time or test-time assertions for:

- Total metadata size.
- Every field offset.
- Every field size.
- Map key and value sizes.

Any mismatch MUST prevent initialization.

---

## 8. Rate Limiter Compatibility and Concurrency

### 8.1. Two-tier model

The backend MUST implement the two-tier rate-limiting model defined in Specification 05:

1. Per-source limiter using `src_rate_lru`.
2. Aggregate per-CPU event budget using `kg_stats`.

The per-source map MUST have a maximum capacity of 16,384 entries.

### 8.2. Concurrency requirements

The implementation MUST NOT assume that an LRU map provides synchronization for concurrent value updates.

Concurrent packets from multiple CPUs MUST NOT be able to bypass the intended rate limit through unsynchronized updates.

The implementation MUST use an explicitly verified concurrency-safe design, such as supported atomic operations or an appropriate BPF synchronization primitive.

If a design depends on BTF, spinlocks, or another kernel feature, the backend MUST verify that feature at runtime and MUST NOT silently use an unsafe alternative.

### 8.3. Aggregate budget

The aggregate budget MUST be maintained per CPU as specified in the capture contract.

The implementation MUST use a safe update mechanism for:

- Budget window transitions.
- Budget consumption.
- Counter updates.

The backend MUST NOT assume that a per-CPU map automatically makes all operations safe when multiple execution contexts can access the same CPU's value.

### 8.4. Numeric policy

The final refill rate, burst capacity, aggregate event budget, and budget window are implementation parameters that require load testing.

This specification does not assign arbitrary numeric values to those parameters.

The implementation MUST document the selected values and their operational rationale before production release.

### 8.5. LRU eviction and failures

An LRU eviction MUST NOT create an authorization bypass.

A new source entry MUST begin with a valid initial limiter state.

Any failure that prevents reliable limiter state initialization or update MUST follow the fail-closed behavior specified in Specification 05.

---

## 9. Object Ownership Verification

### 9.1. General rule

A pinned object is not considered KnockGate-owned merely because its name matches a reserved object name.

The backend MUST verify object identity and compatibility.

### 9.2. Required checks

For every existing object, the backend MUST verify the applicable properties:

- Expected object type.
- Key size.
- Value size.
- Maximum entries.
- Map flags.
- ABI compatibility.
- Metadata compatibility.
- Expected map/program relationships.
- Expected interface index.
- Expected attachment mode.
- Expected program and link identity.

The backend MUST reject objects that do not match the manifest.

### 9.3. Program and map relationships

The backend MUST verify that the pinned XDP program references the expected maps.

It MUST NOT rely solely on the names of pinned map entries.

Kernel object information, map IDs, program IDs, and link information MUST be used to establish ownership relationships.

### 9.4. Partial object sets

A partial object set MUST NOT be treated as a valid complete installation during ordinary startup.

The exception is an explicitly recognized interrupted initialization or uninstall state, handled according to Sections 11 and 14.

Unknown partial states MUST be preserved for administrator investigation.

---

## 10. Cold Start and Initialization

### 10.1. Preconditions

Before initialization, the backend MUST:

1. Acquire the lifecycle lock.
2. Validate the pin directory.
3. Resolve and validate the configured interface.
4. Probe required kernel capabilities.
5. Inspect existing XDP attachments.
6. Inspect the pinned object directory.
7. Determine whether the system requires a cold start or recovery.

Admission MUST remain paused throughout initialization.

### 10.2. Cold Start sequence

When no existing KnockGate object set is present, the backend MUST perform the following sequence:

1. Acquire the lifecycle lock.
2. Verify the BPF filesystem and pin directory.
3. Verify that the selected interface has no foreign XDP attachment.
4. Create the required BPF maps.
5. Initialize map contents and counters.
6. Populate `kg_meta` with the expected ABI, interface, program hash, and `INITIALIZING` state.
7. Pin the maps using the reserved names.
8. Load and verify the XDP program.
9. Verify the program's map relationships.
10. Open and initialize the Ring Buffer reader.
11. Prepare the userspace reader and bounded queue while Admission remains paused.
12. Establish the startup monotonic timestamp cutoff.
13. Attach the program in Native XDP driver mode.
14. Create and pin the XDP link.
15. Verify the actual attachment and link relationship.
16. Update metadata to `ATTACHED`.
17. Synchronize the complete active ClientID set.
18. Start or enable normal event forwarding to Admission Engine.
19. Enable Admission.
20. Report backend readiness.

The backend MUST NOT report READY before all required steps have completed successfully.

### 10.3. Failure during cold start

If initialization fails before attachment, the backend MAY remove objects created by the current initialization attempt after verifying their ownership.

If attachment has already succeeded, the backend MUST NOT blindly detach it as a generic error cleanup action.

The backend MUST first determine whether the attachment is valid and recoverable.

A valid attachment SHOULD be preserved for warm recovery.

If safe recovery is impossible, the backend MUST enter a recovery-required state and preserve objects for administrator inspection.

---

## 11. Startup Recovery

### 11.1. Recovery principles

Recovery MUST distinguish between:

- A clean installation.
- An interrupted initialization.
- A valid attached installation.
- An incompatible installation.
- An interrupted uninstall.
- An unrecognized or corrupted object set.

The backend MUST NOT interpret every startup error as permission to delete pinned objects.

Admission MUST remain paused until recovery completes.

### 11.2. Empty pin directory

An empty KnockGate pin directory with no metadata may represent an interrupted cleanup after a previously successful uninstall.

The backend MAY remove the empty directory only after verifying:

- The directory is owned by the configured service UID.
- The directory has the expected restrictive permissions.
- The directory is on the expected BPF filesystem.
- The directory is actually empty.
- The configured interface has no KnockGate-owned attachment.
- No remaining KnockGate object is present.

The backend MUST NOT infer an interface identity from missing metadata.

If any object remains while metadata is absent, the state MUST be treated as corrupted or recovery-required.

### 11.3. `INITIALIZING` without an active owned attachment

If metadata indicates `INITIALIZING` and no KnockGate-owned attachment is active, the backend MAY remove verified objects belonging to the interrupted initialization and perform a new cold start.

Before cleanup, every object MUST pass ownership verification.

Foreign or unrecognized objects MUST be preserved.

### 11.4. `INITIALIZING` with an active owned attachment

If metadata indicates `INITIALIZING` but the expected KnockGate link is already attached, the backend MUST attempt to finalize the installation.

It MUST verify:

- Link identity.
- Program identity.
- Interface index.
- Native attachment mode.
- Map relationships.
- ABI compatibility.

If all checks succeed, the backend MAY complete initialization without detaching the program.

### 11.5. Compatible `ATTACHED` state

If metadata indicates `ATTACHED` and all objects are compatible, the backend MUST use warm recovery.

Warm recovery MUST preserve:

- The existing XDP program.
- The existing XDP link.
- Existing pinned maps.
- The active ClientID map until reconciliation is complete.

The backend MUST NOT detach and reload the program merely because the Core process restarted.

### 11.6. Incompatible `ATTACHED` state

If the existing object set is incompatible with the running binary or configuration, the backend MUST enter `INCOMPATIBLE`.

It MUST NOT automatically:

- Detach the existing XDP program.
- Delete maps.
- Recreate pinned objects.
- Rewrite incompatible metadata.

The existing attachment MUST be preserved until an explicit migration or uninstall procedure is authorized.

### 11.7. `UNINSTALLING` state

If metadata indicates `UNINSTALLING`, normal startup MUST stop with `UNINSTALL_IN_PROGRESS`.

The Core MUST NOT automatically resume ordinary operation.

The explicit uninstall command MAY resume the interrupted uninstall after acquiring the lifecycle lock and verifying object ownership.

---

## 12. Ring Buffer Reader Recovery

### 12.1. Admission pause

Admission MUST remain paused throughout warm recovery.

No event from the Ring Buffer may initiate a new admission while the backend is reconciling its state.

### 12.2. Reader initialization

The userspace Ring Buffer reader MUST be opened before event forwarding is enabled.

The reader MUST begin draining the Ring Buffer while recovery reconciliation is in progress.

Events observed during reconciliation MUST be discarded and MUST NOT be queued for later admission processing.

This prevents old buffered events from being treated as fresh authentication attempts.

### 12.3. Monotonic cutoff

After recovery reconciliation has completed, the backend MUST sample a startup cutoff using `CLOCK_MONOTONIC`.

The BPF timestamp source, `bpf_ktime_get_ns()`, and userspace `CLOCK_MONOTONIC` MUST be treated as the same monotonic time domain on the supported Linux platform.

After the cutoff is established:

- Events with `timestamp_ns <= startup_cutoff_ns` MUST be discarded.
- Events with `timestamp_ns > startup_cutoff_ns` MAY be forwarded.
- Events discarded during reconciliation MUST NOT be replayed.

The comparison MUST use strict greater-than semantics.

### 12.4. Attempt state

No incomplete authentication attempt from before a Core restart may be resumed.

The Admission Engine MUST treat post-recovery events as inputs to fresh attempts only.

Existing logical sessions and firewall grants are handled independently according to the session and grant lifecycle contracts.

---

## 13. Active ClientID Synchronization

### 13.1. Source of truth

The authoritative source of active devices is the Identity subsystem.

Only devices in the `ACTIVE` state may be represented in `known_clients`.

The BPF map is a fast prefilter, not an authoritative identity database.

### 13.2. Synchronization sequence

The backend MUST synchronize the complete active ClientID set.

The synchronization algorithm MUST:

1. Obtain a consistent active ClientID snapshot from Identity.
2. Validate that the number of active ClientIDs does not exceed map capacity.
3. Upsert all ClientIDs in the snapshot.
4. Verify successful completion of all required upserts.
5. Only after successful upserts, identify stale map entries.
6. Delete stale entries.
7. Verify the resulting map state.

The backend MUST NOT delete stale entries before all required upserts have succeeded.

### 13.3. Failure behavior

If the active ClientID set exceeds map capacity, synchronization MUST fail.

If any required upsert fails, the backend MUST NOT proceed to READY.

If stale-entry removal fails, the backend MUST NOT report synchronization as complete.

The backend MUST enter DEGRADED or another explicit recovery-required state.

Admission MUST remain disabled until a complete synchronization succeeds.

### 13.4. Revocation race

A ClientID may be revoked while packets are already in the Ring Buffer or userspace queue.

Removing a ClientID from `known_clients` does not cancel events already captured.

Admission Engine MUST revalidate device status before completing Proof, mTLS authentication, or applying firewall grants.

Device revocation MUST also trigger session termination and grant removal through the appropriate Identity, Admission, Session, and Firewall components.

---

## 14. Lifecycle States and Shutdown

### 14.1. READY

READY means:

- The lifecycle lock is held.
- The pin directory is valid.
- The Native XDP attachment is verified.
- The Ring Buffer reader is active.
- All required maps are compatible.
- Active ClientIDs are synchronized.
- Event forwarding is enabled.
- Admission may operate.

### 14.2. DEGRADED

DEGRADED means the backend cannot guarantee normal admission safety.

In DEGRADED:

- New admissions MUST be disabled.
- New firewall grants MUST NOT be created.
- Dynamic grant renewals MUST stop.
- Existing grants MUST be allowed to expire naturally unless a specific security event requires earlier revocation.
- The existing valid XDP attachment SHOULD remain active.
- Recovery MUST be bounded and observable.

A DEGRADED transition MUST NOT automatically detach a valid XDP program.

### 14.3. OFF

OFF is an intentional administrator-controlled disable state.

When entering OFF:

- New admissions MUST stop.
- Dynamic KnockGate grants MUST be removed.
- Permanent administrator firewall rules MUST be preserved.
- Shared rules MUST be preserved while another valid owner still requires them.
- The XDP program MAY remain attached and continue dropping recognized KnockGate packets.
- The backend MUST NOT automatically re-enable Admission.

OFF is not equivalent to uninstall.

### 14.4. Core crash

If Core crashes:

- The kernel XDP attachment SHOULD remain active.
- Pinned BPF objects SHOULD remain available.
- The Ring Buffer may accumulate events until capacity is exhausted.
- Recognized KnockGate packets MUST continue to be dropped by XDP.
- Existing dynamic firewall grants MUST expire according to their lease.
- A subsequent Core startup MUST perform warm recovery.

The backend MUST NOT rely on a userspace process remaining alive to preserve the XDP attachment.

### 14.5. Normal shutdown

A normal Core shutdown MUST:

1. Disable new admissions.
2. Stop forwarding events to Admission Engine.
3. Stop and join the Ring Buffer reader.
4. Close the userspace reader.
5. Preserve the pinned maps, program, and link.
6. Preserve the valid XDP attachment.
7. Release the lifecycle lock.

Normal shutdown MUST NOT perform uninstall.

### 14.6. PacketSource lifecycle

The Linux Ring Buffer backend MUST implement the `PacketSource` lifecycle contract from Specification 05.

The Ring Buffer reader is the backend-specific producer.

The backend MUST ensure:

- `Start(ctx)` is called at most once.
- `Close()` is idempotent.
- Cancellation stops reader activity.
- The packet channel is closed only after all producer goroutines have exited.
- The bounded queue is not closed while a producer can still enqueue.
- Queue overflow is counted and does not block the Ring Buffer reader indefinitely.

---

## 15. Explicit and Resumable Uninstall

### 15.1. Authorization

Uninstall MUST be an explicit administrator action.

Normal startup, Core shutdown, DEGRADED, and OFF MUST NOT trigger uninstall.

### 15.2. Preconditions

The uninstall command MUST:

1. Acquire the lifecycle lock.
2. Verify the pin directory.
3. Verify ownership of every object.
4. Identify the exact attached KnockGate link and interface.
5. Confirm that the attachment is owned by this installation.
6. Disable new admissions.
7. Stop grant renewal.
8. Remove KnockGate-owned dynamic grants using the Firewall Controller.
9. Set metadata lifecycle state to `UNINSTALLING`.

The command MUST NOT modify foreign XDP programs or unrelated firewall rules.

### 15.3. Detachment

The backend MUST unpin the owned XDP link and close its own file descriptors.

It MUST then verify whether the XDP attachment has actually been detached.

Unpinning a link does not, by itself, prove that no other process holds a reference to it.

If an external file descriptor keeps the link alive, the backend MUST report:

`DETACH_NOT_CONFIRMED`

In this state:

- The backend MUST preserve the remaining program and map pins.
- It MUST NOT delete maps still referenced by an active program.
- It MUST NOT report successful uninstall.
- It MUST allow the administrator to retry after the external reference is released.

The backend MUST NOT use an unconditional legacy XDP detach operation that could remove an unrelated attachment.

### 15.4. Object removal order

After detachment has been confirmed, the backend MAY remove the remaining owned objects.

The removal order MUST preserve dependency safety:

1. Unpin the XDP link.
2. Close backend-owned link file descriptors.
3. Verify actual detachment.
4. Unpin the XDP program.
5. Unpin maps.
6. Remove metadata last.
7. Verify that the pin directory is empty.
8. Remove the empty directory using a non-recursive operation.

The backend MUST NOT recursively delete the pin directory.

### 15.5. Interrupted uninstall

Uninstall MUST be resumable.

If the process exits while metadata indicates `UNINSTALLING`, a later explicit uninstall command MUST inspect the remaining objects and continue safely.

The command MUST tolerate already-removed objects only when the remaining object set and lifecycle state are consistent with a valid uninstall sequence.

If metadata is absent but objects remain, the state MUST be treated as corrupted or recovery-required.

If metadata is absent and the directory is empty, the backend MAY remove the empty directory after verifying that no KnockGate-owned attachment remains on the configured interface.

### 15.6. Successful uninstall

Uninstall is successful only when:

- The KnockGate XDP attachment is confirmed detached.
- All KnockGate-owned pins are removed.
- The pin directory is empty and removed.
- KnockGate-owned dynamic grants have been removed.
- Permanent and unrelated firewall rules remain untouched.
- No foreign XDP attachment has been modified.

---

## 16. Upgrade and Compatibility Policy

### 16.1. ABI compatibility

The backend MUST compare:

- BPF ABI version.
- Metadata version.
- Embedded program hash.
- Map definitions.
- Program/map relationships.
- Interface identity.
- Attachment mode.

A mismatch MUST NOT be silently accepted.

### 16.2. Incompatible upgrades

If a new binary cannot safely use the currently pinned object set, it MUST enter INCOMPATIBLE.

The backend MUST preserve the existing attachment and objects.

Automatic destructive migration is prohibited in v1.

A future migration mechanism may be introduced only through a separately specified and tested procedure.

### 16.3. Backward compatibility

The backend MUST NOT assume that a newer binary can safely interpret older pinned map values.

Versioned map value layouts MUST be checked before use.

An unsupported version MUST cause a safe failure rather than reinterpretation.

---

## 17. Observability and Operational Diagnostics

The backend MUST expose structured diagnostic information for:

- Kernel version.
- Selected interface name and `ifindex`.
- Native XDP capability result.
- BPF Ring Buffer availability.
- BPF link availability.
- Pin directory validation.
- Lifecycle lock acquisition.
- Metadata ABI and lifecycle state.
- Map compatibility results.
- Program and link identity.
- Active ClientID synchronization.
- Ring Buffer reader state.
- Rate limiter failures.
- Ring Buffer drops.
- Startup recovery result.
- Uninstall progress and failures.

The backend MUST distinguish at least:

- `READY`
- `DEGRADED`
- `INCOMPATIBLE`
- `ALREADY_RUNNING`
- `UNINSTALL_IN_PROGRESS`
- `DETACH_NOT_CONFIRMED`
- `RECOVERY_REQUIRED`

Diagnostic output MUST NOT disclose `K_knock`, private keys, certificate private material, or other device secrets.

---

## 18. Acceptance Tests

The Linux XDP backend MUST pass the following acceptance tests before v1 release.

### 18.1. Capability and interface tests

1. Native XDP attachment succeeds on a supported driver.
2. Native XDP attachment failure does not trigger Generic XDP fallback.
3. Missing Ring Buffer support prevents READY.
4. Missing required BPF link support prevents READY.
5. A nonexistent interface prevents initialization.
6. A loopback interface is rejected.
7. An existing foreign XDP attachment is preserved.
8. A race with another XDP attachment fails safely without replacement.

### 18.2. Lifecycle lock tests

9. A second Core process receives `ALREADY_RUNNING`.
10. The second process performs no lifecycle mutation.
11. Process termination releases the kernel lock.
12. A stale lock file does not prevent a new process from acquiring the lock.

### 18.3. Object ownership tests

13. An object with an unexpected map type is rejected.
14. An object with an unexpected key or value size is rejected.
15. An unsupported ABI version is rejected.
16. An unexpected object in the pin directory is preserved.
17. A symbolic-link pin directory is rejected.
18. A directory on a non-BPF filesystem is rejected.
19. A directory with incorrect ownership or permissions is rejected.

### 18.4. Initialization and recovery tests

20. A clean installation completes Cold Start.
21. Failure before attachment permits safe cleanup of verified initialization objects.
22. Failure after attachment preserves a valid attachment for recovery.
23. `INITIALIZING` without an attachment is recovered safely.
24. `INITIALIZING` with a valid owned attachment is finalized without detachment.
25. Compatible `ATTACHED` state completes Warm Recovery.
26. Incompatible `ATTACHED` state preserves the existing attachment.
27. An empty directory after interrupted uninstall is handled safely.
28. A missing metadata map with remaining objects enters recovery-required state.
29. A corrupted partial object set is not blindly deleted.

### 18.5. Ring Buffer recovery tests

30. Events are drained while Admission is paused.
31. Events observed during reconciliation are discarded.
32. The startup cutoff is sampled after reconciliation.
33. Events with timestamps equal to the cutoff are discarded.
34. Events newer than the cutoff are forwarded.
35. Incomplete pre-restart attempts are not resumed.

### 18.6. ClientID synchronization tests

36. All active ClientIDs are inserted before stale entries are deleted.
37. A capacity overflow prevents READY.
38. An upsert failure prevents READY.
39. A stale-entry deletion failure prevents READY.
40. A revoked ClientID cannot complete admission using an already queued event.

### 18.7. Rate limiter tests

41. Concurrent packets from multiple CPUs cannot bypass per-source synchronization.
42. Aggregate per-CPU budget updates remain concurrency-safe.
43. LRU eviction initializes a new source entry safely.
44. Limiter update failures follow fail-closed behavior.
45. C and Go rate-limiter ABI layouts match.

### 18.8. Shutdown and uninstall tests

46. Normal Core shutdown preserves the XDP attachment and pinned objects.
47. Core restart performs Warm Recovery without unnecessary detachment.
48. OFF removes KnockGate-owned grants but preserves permanent rules.
49. Interrupted uninstall can be resumed.
50. An external link reference prevents false uninstall success.
51. Uninstall does not remove a foreign XDP attachment.
52. Uninstall does not remove unrelated firewall rules.
53. Metadata is removed only after detachment is confirmed.
54. Final directory removal is non-recursive.

### 18.9. ABI tests

55. C and Go metadata structure sizes match.
56. All metadata field offsets match.
57. Map key and value sizes match the manifest.
58. The `kg_event` ABI matches Specification 05.

---

## 19. Implementation Order

The Linux XDP backend SHOULD be implemented in the following order:

1. Kernel capability probing.
2. Interface resolution and validation.
3. Lifecycle lock.
4. Pin directory validation.
5. BPF metadata ABI and layout tests.
6. Map creation and ownership verification.
7. XDP program loading and verifier validation.
8. Native XDP attachment through BPF link.
9. Ring Buffer reader lifecycle.
10. Cold Start sequence.
11. Warm Recovery and interrupted initialization handling.
12. Active ClientID synchronization.
13. Rate limiter concurrency validation.
14. DEGRADED and OFF integration.
15. Normal shutdown.
16. Explicit resumable uninstall.
17. Full acceptance and stress testing.

No implementation step may weaken the security invariants defined in this document or Specification 05.

---

## 20. Normative References

- Linux kernel BPF documentation.
- Linux kernel XDP documentation.
- Linux BPF syscall and object pinning documentation.
- Linux BPF Ring Buffer documentation.
- Linux BPF link documentation.
- `05-capture-and-admission-spec.md`.

The implementation MUST be validated against the actual kernel and driver capabilities of supported deployment environments.

**End of Specification.**
