# Module `wire.matter`

- **V6 Surface:** `net.matter` (P2)
- **Import:** `import wire.matter`
- **Layer:** 2
- **Allowed runtime imports:** `wire`, `wire.threadmesh`, `base.context`, `base.errors`, `codec.schema`, `embedded.hal`, `inspect`, `math`, `observe`, `security`, `sync`
- **Error code range:** `130800..130899`

## Responsibility

Matter application interoperability adapter binding `Fabric` trust scopes,
commissioned `Node` identity, schema-versioned `Cluster` descriptors
(`codec.schema.SchemaVersion`), typed `AttributeSpec`/`AttributeValue` records
with units and `embedded.hal.SampleQuality`, and explicit ACL privilege checks
over `MatterProviderRef`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130801` | `invalid_input` | Invalid `Fabric`, `Cluster`, `AttributeSpec`, or `MatterProviderRef` |
| `err_uninitialized` | `130802` | `invalid_input` | Operation on zero-valued or destroyed `Node` |
| `err_fabric_mismatch` | `130803` | `conflict` | Request targeted a different `Fabric` than the commissioned `Node` |
| `err_acl_denied` | `130804` | `conflict` | Caller `AccessPrivilege` below `AttributeSpec.min_privilege` or invalid `Principal` |
| `err_read_only` | `130805` | `conflict` | Write attempted on non-writable attribute |
| `err_type_mismatch` | `130806` | `invalid_input` | `AttributeValue.kind` or `cluster_id`/`attribute_id` mismatch, or `NaN`/`Inf` float |
| `err_schema_mismatch` | `130807` | `conflict` | Cluster schema revision mismatch with provider |
| `err_limit_exceeded` | `130808` | `limit_exceeded` | Attribute byte payload exceeds `max_value_bytes` |
| `err_canceled` | `130809` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130810` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `130811` | `unavailable` | Underlying commissioning/cluster provider failed |
| `err_attribute_not_found` | `130812` | `not_found` | Attribute ID not registered in `Node`'s trusted attribute registry |

## Public Types & Functions

- Enums (`.unset` first): `AccessPrivilege`, `AttributeKind`.
- `Fabric` (`new_fabric`, `clone_owned`, `matches`, `validate() !`, `destroy()`), `Cluster` (`validate() !`, `destroy()`), `AttributeSpec` (`validate() !`, `destroy()`), `AttributeValue` (`new_attribute_value`, `validate(max_bytes int) !`, `destroy()`), `AclEntry` (`validate() !`, `destroy()`).
- `MatterProviderRef` (`MatterCommissionFn`, `MatterReadFn`, `MatterWriteFn`, `MatterInvokeFn`), `NodeConfig`, `Node` (`commission_node`, `grant_acl`, `register_attribute`, `read`, `write`, `invoke`, `fabric_id`, `node_id`, `destroy`).

## Invariants & Boundaries

- Commissioning and CASE/PASE cryptography are delegated to `MatterProviderRef`; `wire.matter` enforces fabric isolation, ACL privilege dominance, schema version checks, and finite values fail-closed before invoking the provider.
