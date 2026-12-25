# Resource Registry and Access Policy Engine (v1)

This package adds the first Resource Registry and Access Policy Engine implementation to KnockGate.

## Files

- `internal/resource/`: resource model, IPv4/IPv6 destination normalization, UUID generation, and Registry.
- `internal/policy/`: per-device policy model, policy manager, default-deny evaluator, and repository contracts.
- `internal/storage/migrations.go`: complete replacement; adds schema migration v3.
- `internal/storage/migrations_test.go`: complete replacement; updates migration validation and adds a v2-to-v3 upgrade test.
- `internal/storage/resources.go`: SQLite Resource Registry adapter.
- `internal/storage/access_policies.go`: SQLite policy adapter and consistent evaluation snapshot loader.
- `internal/storage/access_policy_resource_test.go`: SQLite integration tests for resources, policies, foreign keys, and snapshots.

## Construction

The Storage Store implements both resource and policy repository interfaces:

```go
store, err := storage.OpenStore(ctx, databasePath)
if err != nil {
    return err
}

defers.Close()

registry := resource.NewRegistry(store)
policyManager := policy.NewManager(store)
policyEngine := policy.NewEngine(store)
```

The exact application wiring remains the responsibility of a future Management API and Admission Engine. The policy engine does not issue firewall grants.

## v1 behavior

- Policies are assigned to one `ClientID` and one `ResourceID`.
- Exactly one policy exists per `(ClientID, ResourceID)` pair.
- Effects are `ALLOW` or `DENY`; there is no priority or group model.
- Missing policy, inactive or expired device, missing or disabled resource, invalid request, and storage failure all fail closed.
- Resource destinations accept IPv4/IPv6 addresses and CIDR prefixes. Host addresses are stored as `/32` or `/128`; network prefixes are masked before persistence.
- Universal prefixes `0.0.0.0/0` and `::/0` are rejected.
- DNS names, wildcard destinations, dynamic DNS, and interface names are excluded from v1.
- Resource deletion is restricted while access policies reference it. Policies must be deleted explicitly first.
- Evaluation reads device, resource, and policy in one SQLite read transaction. There is no decision cache.

## Validation

Run on the project's supported Go toolchain and with the real SQLite driver:

```powershell
gofmt -w internal/resource internal/policy internal/storage
go test ./...
go test -race ./...
 go vet ./...
 git diff --check
```

The authoring environment used for this package did not have Go 1.27.5 or network access to download the pinned SQLite driver. All packages were compile-checked using a temporary local driver stub; Resource Registry and Policy Engine unit tests, race tests, and `go vet ./...` passed. SQLite integration tests were compiled but could not be executed here. The migration SQL, foreign-key constraints, and resource-delete restriction were independently checked with SQLite.

## Integration security note

An evaluation decision describes a consistent database snapshot; it does not reserve the device state. Admission Engine must revalidate device/session state immediately before issuing a firewall grant and must coordinate revocation with removal of existing grants. That integration is intentionally outside this module change.
