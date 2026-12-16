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
attempt-scoped `DeliveryReceipt` ack/nack/expiry redelivery, inspectable
dead-letter routing, versioned Weighted Rendezvous Hashing (`RendezvousRouter`),
and an explicit epoch/drain `.per_key_fifo` rebalance fence preventing
concurrent dual-owner key delivery.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130301` | `invalid_input` | Invalid `MessagingLimits`, `BrokerConfig`, `RouterConfig`, or `RouterNode` |
| `err_uninitialized` | `130302` | `invalid_input` | Operation on zero-valued or destroyed `Broker`, `Publisher`, `Subscription`, or `RendezvousRouter` |
| `err_invalid_message` | `130303` | `invalid_input` | Empty ID/topic/key, control bytes, invalid `NackAction`, or zero lease epoch |
| `err_limit_exceeded` | `130304` | `limit_exceeded` | Payload, topic/ID/key length, queue depth, dedup, node, weight, epoch, or inflight-key ceiling exceeded |
| `err_inflight_full` | `130305` | `unavailable` | Subscription reached bounded prefetch / `max_inflight` or same-owner key lease already active |
| `err_stale_receipt` | `130306` | `conflict` | `ack`/`nack` receipt or `release_key` lease belongs to a superseded attempt, owner, or epoch |
| `err_unknown_delivery` | `130307` | `not_found` | `ack`/`nack` receipt or `release_key` key is not currently in flight |
| `err_closed` | `130308` | `closed` | Operation on closed `Broker`, `Publisher`, or `Subscription` |
| `err_canceled` | `130309` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130310` | `timeout` | `bctx.Context` deadline exceeded |
| `err_topic_scope_denied` | `130311` | `conflict` | Publish topic outside `Publisher` `topic_prefix` |
| `err_out_of_bounds` | `130312` | `invalid_input` | `dead_letter_at` or `node_id_into` index out of range |
| `err_buffer_too_small` | `130313` | `invalid_input` | Caller `dst` buffer too small in `route_into` / `node_id_into` / `route_key_into` (left untouched) |
| `err_router_empty` | `130314` | `invalid_input` / `conflict` / `unavailable` | Empty router topology, removing the final remaining node, or routing requested when not enabled |
| `err_duplicate_node` | `130315` | `conflict` | Duplicate `RouterNode.id` in topology or `add_node` |
| `err_node_not_found` | `130316` | `not_found` | Target `node_id` absent from current router topology |
| `err_rebalance_in_progress` | `130317` | `conflict` | Overlapping rebalance while `.draining`, or enabling routing on an already-routed/in-flight broker |
| `err_key_draining` | `130318` | `conflict` | New owner fenced from acquiring a migrating key until prior-epoch owner drains its in-flight lease |
| `err_route_mismatch` | `130319` | `conflict` | `acquire_key` attempted by a consumer other than the current HRW target owner |

## Public Types & Functions

- `pub fn guarantees_exactly_once_effects() bool` (always `false`)
- `pub fn is_durable() bool` (always `false`)
- Enums (`.unset` first): `DeliverySemantics`, `OrderingGuarantee`, `NackAction`, `HashVersion`, `RebalancePhase`.
- `DeliveryReceipt`, `MessagingLimits` (`validate() !`), `BrokerConfig` (`validate() !`), `MessageInput` (`validate(limits) !`), `Message` (`destroy()`), `BrokerStats`.
- `RouterConfig` (`validate() !`), `RouterNode` (`validate(max_node_id_bytes) !`), `RouteTarget` (`is_valid() bool`), `RouteLease` (`is_valid() bool`), `RebalanceStatus`.
- `RendezvousRouter` (`new_rendezvous_router`, `route`, `route_into`, `node_id_into`, `node_weight`, `begin_rebalance`, `add_node`, `remove_node`, `set_weight`, `acquire_key`, `release_key`, `revoke_consumer_leases`, `status`, `inflight_count`, `destroy`).
- `Broker` (`new_broker`, `open_publisher`, `open_subscription`, `enable_rendezvous_routing`, `rebalance_routing`, `routing_status`, `route_key_into`, `dead_letter_count`, `dead_letter_at`, `stats`, `close`, `destroy`).
- `Publisher` (`publish`, `destroy`).
- `Subscription` (`try_receive`, `ack`, `nack`, `redeliver_expired`, `in_flight`, `close`, `destroy`).

## Invariants & Boundaries

- Conservation law: `acked + inflight + queued + dead_letter == unique_accepted_publishes`.
- Duplicate `idempotency_key` publishes return the original sequence without enqueueing a duplicate message.
- Messages exceeding `max_redeliveries` transition deterministically to the dead-letter queue instead of infinite redelivery loops or silent drops.
- Weighted HRW (`HashVersion.siphash_2_4_v1`) computes deterministic cross-platform pure-integer Q6.56 `-ln(U)` scores (zero `libm` / zero floating-point rounding drift) with exact 128-bit cross-multiplied comparison and lexicographical `node_id` tie-breaking; topology `epoch` is never mixed into hashed key/node material so removing a node moves zero keys from surviving nodes and adding a node remaps keys exclusively onto the new node (`moved_fraction ≈ w_changed / sum(w)`).
- Epoch/drain FIFO transition fence: during `RebalancePhase.draining`, prior owners cannot start new deliveries for migrated keys and new owners are strictly blocked until all prior-owner in-flight deliveries for that key settle via `ack`, `nack`, `redeliver_expired`, `close`, `release_key`, or `revoke_consumer_leases` (guaranteeing zero concurrent dual-owner key delivery even under `.none_ordered`, strict `.per_key_fifo` sequence order across NACK/expiry redelivery, and strict head-of-topic ordering under `.total_fifo`). `RouteLease` carries a monotonic `lease_id` alongside `epoch` to prevent ABA lease releases, `node_id_into` checks `expected_epoch`, and `Broker.enable_rendezvous_routing` enforces `cfg.max_node_id_bytes <= limits.max_id_bytes <= cfg.max_key_bytes`. When `MessageInput.partition_key` is empty on a routed broker, HRW and `.per_key_fifo` deterministically fall back to `MessageInput.id`.
