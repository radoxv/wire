# Module `wire.dds`

- **V6 Surface:** `net.dds` (P2)
- **Import:** `import wire.dds`
- **Layer:** 2
- **Allowed runtime imports:** `wire`, `wire.messaging`, `base.context`, `base.errors`, `codec.schema`, `flow`, `observe`, `sync`
- **Error code range:** `131300..131399`

## Responsibility

OMG DDS (Data Distribution Service / ROS 2) pub/sub adapter enforcing exact
OMG DDS Request-vs-Offered (RxO) QoS compatibility, versioned `codec.schema`
topics, bounded `Participant` lifecycle, and explicit `lost_samples` and
`missed_deadlines` accounting on `DataReader`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `131301` | `invalid_input` | Invalid `Qos`, `ParticipantConfig`, or `TopicSpec` |
| `err_uninitialized` | `131302` | `invalid_input` | Operation on zero-valued or destroyed `Participant`, `Topic`, `DataWriter`, or `DataReader` |
| `err_qos_incompatible` | `131303` | `conflict` | Offered QoS does not satisfy Requested QoS under OMG DDS RxO rules |
| `err_domain_mismatch` | `131304` | `conflict` | Topic or entity belongs to a different DDS `domain_id` |
| `err_schema_mismatch` | `131305` | `conflict` | Topic schema incompatible or uninitialized |
| `err_limit_exceeded` | `131306` | `limit_exceeded` | Payload, topic count, or `keep_all` sample capacity exceeded |
| `err_closed` | `131307` | `closed` | Operation on closed `Participant`, `DataWriter`, or `DataReader` |
| `err_canceled` | `131308` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `131309` | `timeout` | `bctx.Context` deadline exceeded |
| `err_topic_conflict` | `131310` | `conflict` | Conflicting same-name topic registered on `Participant` |
| `err_unsupported_durability` | `131311` | `unsupported` | `.transient` or `.persistent` durability requested on volatile in-memory `Participant` |

## Public Types & Functions

- `pub fn is_durable() bool` (always `false`)
- Enums (`.unset` first): `ReliabilityKind`, `DurabilityKind`, `HistoryKind`, `SampleState`.
- `Qos` (`validate() !`), `is_rxo_compatible(offered Qos, requested Qos) !bool`.
- `TopicSpec`, `Topic` (`validate() !`, `destroy()`), `Sample` (`is_valid_data() bool`, `destroy()`).
- `ParticipantConfig`, `Participant` (`new_participant`, `create_topic`, `open_writer`, `open_reader`, `close`, `destroy`).
- `DataWriter` (`write`, `close`, `destroy`), `DataReader` (`take`, `check_deadline`, `lost_samples`, `missed_deadlines`, `buffered`, `close`, `destroy`).

## Invariants & Boundaries

- OMG DDS RxO compatibility requires: `offered.reliability >= requested.reliability`, `offered.durability >= requested.durability`, and `offered.deadline_ns <= requested.deadline_ns`.
- Under `.keep_last`, ring eviction increments `lost_samples()` atomically so sample loss is always observable.
- Under `.keep_all`, full capacity fails closed with `err_limit_exceeded` leaving existing samples untouched.
