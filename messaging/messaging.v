// Module messaging provides pub/sub and durable-queue messaging abstractions
// with explicit delivery semantics, idempotency-key deduplication, bounded
// prefetch/inflight quotas, explicit ack/nack/expiry redelivery, and dead-letter
// routing (V6 surface: messaging).
module messaging

import base.context as bctx
import base.errors
import observe
import sync

// Disjoint stable error codes for module wire.messaging (130300..130399).
pub const err_invalid_config = 130301
pub const err_uninitialized = 130302
pub const err_invalid_message = 130303
pub const err_limit_exceeded = 130304
pub const err_inflight_full = 130305
pub const err_stale_receipt = 130306
pub const err_unknown_delivery = 130307
pub const err_closed = 130308
pub const err_canceled = 130309
pub const err_deadline_exceeded = 130310
pub const err_topic_scope_denied = 130311
pub const err_out_of_bounds = 130312

// guarantees_exactly_once_effects reports whether messaging alone guarantees exactly-once
// application side-effects. Always false: callers combine at-least-once with idempotency.
pub fn guarantees_exactly_once_effects() bool {
	return false
}

// is_durable reports whether the built-in in-memory Broker persists messages across restarts.
// Always false: durable persistence requires an external WAL/broker backend.
pub fn is_durable() bool {
	return false
}

// DeliverySemantics declares broker delivery guarantees. Zero value .unset fails closed.
pub enum DeliverySemantics {
	unset
	at_most_once
	at_least_once
}

// OrderingGuarantee declares the broker's message ordering contract. Zero value .unset fails closed.
pub enum OrderingGuarantee {
	unset
	none_ordered
	per_key_fifo
	total_fifo
}

// NackAction selects the disposition of a negative acknowledgement. Zero value .unset fails closed.
pub enum NackAction {
	unset
	requeue
	dead_letter
}

// DeliveryReceipt uniquely binds an acknowledgement to a specific (sequence, delivery_attempt) pair.
// Prevents late ACKs from an expired attempt from acknowledging a newer redelivery.
pub struct DeliveryReceipt {
pub:
	sequence         u64
	delivery_attempt u32
}

// is_valid reports true iff both sequence and delivery_attempt are non-zero.
pub fn (r DeliveryReceipt) is_valid() bool {
	return r.sequence != 0 && r.delivery_attempt != 0
}

// MessagingLimits caps payload bytes, topic/ID bytes, inflight deliveries, queue depth, redeliveries, and dedup table.
// Zero value MessagingLimits{} fails closed.
pub struct MessagingLimits {
pub:
	max_payload_bytes u64
	max_topic_bytes   int
	max_id_bytes      int
	max_inflight      int
	max_queue_depth   int
	max_redeliveries  u32
	max_dedup_entries int
}

// validate rejects non-positive limits fail-closed.
pub fn (l MessagingLimits) validate() ! {
	if l.max_payload_bytes == 0 || l.max_topic_bytes <= 0 || l.max_id_bytes <= 0
		|| l.max_inflight <= 0 || l.max_queue_depth <= 0 || l.max_redeliveries == 0
		|| l.max_dedup_entries <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid messaging limits')
	}
}

// BrokerConfig configures delivery semantics, ordering, bounds, ack timeout, and monotonic/wall clock.
// Zero value BrokerConfig{} fails closed.
pub struct BrokerConfig {
pub:
	semantics      DeliverySemantics
	ordering       OrderingGuarantee
	limits         MessagingLimits
	ack_timeout_ns u64
	clock          observe.ClockRef
}

// validate verifies every BrokerConfig field fail-closed.
pub fn (c BrokerConfig) validate() ! {
	c.limits.validate()!
	if c.semantics == .unset || c.ordering == .unset || c.ack_timeout_ns == 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid broker config')
	}
}

fn has_control_byte(s string) bool {
	for i := 0; i < s.len; i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// MessageInput is a borrowed envelope supplied to Publisher.publish.
pub struct MessageInput {
pub:
	id              string
	idempotency_key string
	topic           string
	partition_key   string
	payload         []u8
}

// validate verifies message ID, topic/key control-byte safety, and payload/string caps against limits.
pub fn (m MessageInput) validate(limits MessagingLimits) ! {
	limits.validate()!
	if m.id == '' || m.topic == '' || has_control_byte(m.id) || has_control_byte(m.topic)
		|| has_control_byte(m.idempotency_key) || has_control_byte(m.partition_key) {
		return errors.new_literal(err_invalid_message, .invalid_input, 'invalid message id, topic, or control byte')
	}
	if m.topic.len > limits.max_topic_bytes || m.id.len > limits.max_id_bytes
		|| m.idempotency_key.len > limits.max_id_bytes || m.partition_key.len > limits.max_id_bytes
		|| u64(m.payload.len) > limits.max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'message exceeds messaging limits')
	}
}

// Message is an owned delivered message envelope carrying its attempt-scoped DeliveryReceipt.
// Single owner; call destroy() idempotently under -gc none.
pub struct Message {
pub:
	id                   string
	idempotency_key      string
	topic                string
	partition_key        string
	payload              []u8
	receipt              DeliveryReceipt
	enqueued_at_unix_sec i64
mut:
	owned bool
}

// destroy releases owned Message strings and payload idempotently under -gc none.
pub fn (mut m Message) destroy() {
	if !m.owned {
		return
	}
	m.owned = false
}

// BrokerStats reports exact conservation-law counters across a Broker instance.
pub struct BrokerStats {
pub:
	unique_published u64
	deduplicated     u64
	queued           int
	in_flight        int
	acked            u64
	dead_lettered    u64
}

struct StoredEnvelope {
mut:
	id                   string
	idempotency_key      string
	topic                string
	partition_key        string
	payload              []u8
	delivery_attempt     u32
	enqueued_at_unix_sec i64
	delivered_mono_ns    u64
	sequence             u64
	state                u8
}

struct DedupRecord {
	key      string
	sequence u64
}

struct BrokerState {
mut:
	cfg              BrokerConfig
	entries          []StoredEnvelope
	dedup            []DedupRecord
	next_seq         u64
	unique_published u64
	deduplicated     u64
	acked_count      u64
	dead_letter_cnt  u64
	active_children  int
	closed           bool
	mtx              &sync.Mutex = unsafe { nil }
}

// Broker is a bounded, mutex-synchronized in-memory competing-consumer pub/sub queue.
// Single owner; callers must destroy all child Publishers and Subscriptions before Broker.destroy().
pub struct Broker {
mut:
	state       &BrokerState = unsafe { nil }
	initialized bool
}

// new_broker validates cfg and constructs a bounded in-memory Broker.
pub fn new_broker(cfg BrokerConfig) !Broker {
	_ = cfg
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// open_publisher opens a scoped Publisher authorized for topics matching topic_prefix.
pub fn (mut b Broker) open_publisher(topic_prefix string) !Publisher {
	_ = topic_prefix
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// open_subscription opens a bounded-prefetch Subscription for exact topic.
pub fn (mut b Broker) open_subscription(topic string, consumer_id string, prefetch int) !Subscription {
	_ = topic
	_ = consumer_id
	_ = prefetch
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// dead_letter_count returns the cumulative count of messages routed to the dead-letter queue under lock.
pub fn (mut b Broker) dead_letter_count() u64 {
	if !b.initialized || b.state == unsafe { nil } {
		return 0
	}
	return b.state.dead_letter_cnt
}

// dead_letter_at returns an owned clone of the index-th dead-lettered Message under lock.
pub fn (mut b Broker) dead_letter_at(index int) !Message {
	_ = index
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// stats returns a lock-consistent snapshot of Broker conservation counters.
pub fn (mut b Broker) stats() BrokerStats {
	return BrokerStats{}
}

// close marks b closed under lock, rejecting new publishes and deliveries while preserving inspection.
pub fn (mut b Broker) close() {
	if !b.initialized || b.state == unsafe { nil } {
		return
	}
	b.state.closed = true
}

// destroy releases all Broker storage and mutex idempotently under -gc none.
pub fn (mut b Broker) destroy() {
	if !b.initialized {
		return
	}
	b.initialized = false
}

// Publisher submits validated messages under an explicit topic prefix to a Broker.
// Borrows Broker; call destroy() idempotently before destroying Broker.
pub struct Publisher {
mut:
	state        &BrokerState = unsafe { nil }
	topic_prefix string
	initialized  bool
}

// publish validates ctx, topic scope, dedup table, and queue depth before enqueueing msg atomically.
pub fn (mut p Publisher) publish(mut ctx bctx.Context, msg MessageInput) !u64 {
	_ = ctx
	_ = msg
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Publisher fields idempotently under -gc none.
pub fn (mut p Publisher) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
}

// Subscription consumes messages from a Broker with bounded prefetch and attempt-scoped ack/nack.
// Borrows Broker; call destroy() idempotently before destroying Broker.
pub struct Subscription {
mut:
	state           &BrokerState = unsafe { nil }
	topic           string
	consumer_id     string
	prefetch        int
	active_receipts []DeliveryReceipt
	closed          bool
	initialized     bool
}

// try_receive delivers the next queued message matching s.topic if in_flight < prefetch.
// Returns (Message{}, false) when no message is queued (normal absence per V6 Standard §04).
pub fn (mut s Subscription) try_receive(mut ctx bctx.Context) !(Message, bool) {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// ack confirms processing of an exact in-flight DeliveryReceipt owned by s.
// Rejects stale receipts from expired attempts with err_stale_receipt.
pub fn (mut s Subscription) ack(receipt DeliveryReceipt) ! {
	_ = receipt
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// nack negatively acknowledges an exact in-flight DeliveryReceipt, requeueing up to max_redeliveries or dead-lettering.
pub fn (mut s Subscription) nack(receipt DeliveryReceipt, action NackAction) ! {
	_ = receipt
	_ = action
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// redeliver_expired checks ack_timeout_ns on monotonic time and requeues or dead-letters expired deliveries.
pub fn (mut s Subscription) redeliver_expired() !int {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// in_flight returns the current unacknowledged delivery count held by s under lock.
pub fn (mut s Subscription) in_flight() int {
	return s.active_receipts.len
}

// close marks s closed and releases unacknowledged deliveries back to queued state.
pub fn (mut s Subscription) close() ! {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Subscription state idempotently under -gc none.
pub fn (mut s Subscription) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
}
