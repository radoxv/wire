# Module `wire.messaging`

- **V6 Surface:** `messaging` (P1)
- **Import:** `import wire.messaging`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `codec`, `flow`, `observe`, `sync`
- **Error code range:** `130300..130399`

## Responsibility

Bounded in-memory competing-consumer pub/sub queue (`is_durable() == false`)
with explicit delivery semantics (`at_most_once`, `at_least_once`), ordering
disclosure, idempotency-key deduplication, bounded prefetch/inflight quotas,
attempt-scoped `DeliveryReceipt` ack/nack/expiry redelivery, and inspectable
dead-letter routing.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130301` | `invalid_input` | Invalid `MessagingLimits` or `BrokerConfig` |
| `err_uninitialized` | `130302` | `invalid_input` | Operation on zero-valued or destroyed `Broker`, `Publisher`, or `Subscription` |
| `err_invalid_message` | `130303` | `invalid_input` | Empty ID/topic, control bytes, or invalid `NackAction` |
| `err_limit_exceeded` | `130304` | `limit_exceeded` | Payload, topic/ID length, queue depth, or dedup ceiling exceeded |
| `err_inflight_full` | `130305` | `unavailable` | Subscription reached bounded prefetch / `max_inflight` |
| `err_stale_receipt` | `130306` | `conflict` | `ack`/`nack` receipt belongs to a superseded delivery attempt |
| `err_unknown_delivery` | `130307` | `not_found` | `ack`/`nack` receipt not currently in flight on this subscription |
| `err_closed` | `130308` | `closed` | Operation on closed `Broker`, `Publisher`, or `Subscription` |
| `err_canceled` | `130309` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130310` | `timeout` | `bctx.Context` deadline exceeded |
| `err_topic_scope_denied` | `130311` | `conflict` | Publish topic outside `Publisher` `topic_prefix` |
| `err_out_of_bounds` | `130312` | `invalid_input` | `dead_letter_at` index out of range |

## Public Types & Functions

- `pub fn guarantees_exactly_once_effects() bool` (always `false`)
- `pub fn is_durable() bool` (always `false`)
- Enums (`.unset` first): `DeliverySemantics`, `OrderingGuarantee`, `NackAction`.
- `DeliveryReceipt`, `MessagingLimits` (`validate() !`), `BrokerConfig` (`validate() !`), `MessageInput` (`validate(limits) !`), `Message` (`destroy()`), `BrokerStats`.
- `Broker` (`new_broker`, `open_publisher`, `open_subscription`, `dead_letter_count`, `dead_letter_at`, `stats`, `close`, `destroy`).
- `Publisher` (`publish`, `destroy`).
- `Subscription` (`try_receive`, `ack`, `nack`, `redeliver_expired`, `in_flight`, `close`, `destroy`).

## Invariants & Boundaries

- Conservation law: `acked + inflight + queued + dead_letter == unique_accepted_publishes`.
- Duplicate `idempotency_key` publishes return the original sequence without enqueueing a duplicate message.
- Messages exceeding `max_redeliveries` transition deterministically to the dead-letter queue instead of infinite redelivery loops or silent drops.
