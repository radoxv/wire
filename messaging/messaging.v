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
	free_str_only(m.id)
	free_str_only(m.idempotency_key)
	free_str_only(m.topic)
	free_str_only(m.partition_key)
	if m.payload.cap > 0 {
		unsafe { m.payload.free() }
	}
	m = Message{}
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn clone_bytes(src []u8) []u8 {
	if src.len == 0 {
		return []u8{}
	}
	mut out := []u8{len: src.len}
	unsafe {
		vmemcpy(out.data, src.data, src.len)
	}
	return out
}

fn map_ctx_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
	}
	return errors.new_literal(err_canceled, .canceled, 'context canceled')
}

fn free_stored_envelope(mut e StoredEnvelope) {
	free_str_only(e.id)
	free_str_only(e.idempotency_key)
	free_str_only(e.topic)
	free_str_only(e.partition_key)
	free_str_only(e.owner_consumer_id)
	if e.payload.cap > 0 {
		unsafe { e.payload.free() }
	}
	e = StoredEnvelope{}
}

fn clear_envelope_owner(mut e StoredEnvelope) {
	free_str_only(e.owner_consumer_id)
	e.owner_consumer_id = ''
	e.delivery_epoch = 0
}

fn effective_routing_key(e &StoredEnvelope) string {
	return if e.partition_key != '' { e.partition_key } else { e.id }
}

fn count_broker_draining_inflight(state &BrokerState, nodes []WeightedNode) int {
	if !state.routed || nodes.len == 0 {
		return 0
	}
	mut draining := 0
	for i := 0; i < state.entries.len; i++ {
		if state.entries[i].state == 1 {
			key := effective_routing_key(&state.entries[i])
			target_idx := hrw_select_node(nodes, state.router_cfg.hash_version, key)
			if nodes[target_idx].id != state.entries[i].owner_consumer_id {
				draining++
			}
		}
	}
	return draining
}

fn maybe_complete_broker_rebalance(mut state BrokerState) {
	if !state.routed || state.router_phase != .draining {
		return
	}
	if count_broker_draining_inflight(state, state.router_nodes) == 0 {
		state.router_prev_epoch = 0
		state.router_phase = .stable
	}
}

fn clone_entry_message(e &StoredEnvelope) Message {
	return Message{
		id:                   clone_str(e.id)
		idempotency_key:      clone_str(e.idempotency_key)
		topic:                clone_str(e.topic)
		partition_key:        clone_str(e.partition_key)
		payload:              clone_bytes(e.payload)
		receipt:              DeliveryReceipt{
			sequence:         e.sequence
			delivery_attempt: e.delivery_attempt
		}
		enqueued_at_unix_sec: e.enqueued_at_unix_sec
		owned:                true
	}
}

fn ensure_entries_cap(mut entries []StoredEnvelope) {
	if entries.len < entries.cap {
		return
	}
	new_cap := if entries.cap < 16 { 16 } else { entries.cap * 2 }
	mut next := []StoredEnvelope{cap: new_cap}
	unsafe { next.flags.set(.noslices) }
	for e in entries {
		next << e
	}
	if entries.cap > 0 {
		unsafe { entries.free() }
	}
	entries = unsafe { next }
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
	owner_consumer_id    string
	delivery_epoch       u64
}

struct DedupRecord {
	key      string
	sequence u64
}

struct BrokerState {
mut:
	cfg                 BrokerConfig
	entries             []StoredEnvelope
	dedup               []DedupRecord
	next_seq            u64
	unique_published    u64
	deduplicated        u64
	acked_count         u64
	dead_letter_cnt     u64
	active_children     int
	closed              bool
	routed              bool
	router_cfg          RouterConfig
	router_epoch        u64
	router_prev_epoch   u64
	router_phase        RebalancePhase
	router_nodes        []WeightedNode
	router_total_weight u64
	mtx                 &sync.Mutex = unsafe { nil }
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
	cfg.validate()!
	mut mtx := &sync.Mutex{}
	mtx.init()
	init_cap := if cfg.limits.max_queue_depth < 64 { cfg.limits.max_queue_depth + 8 } else { 64 }
	mut entries := []StoredEnvelope{cap: init_cap}
	unsafe { entries.flags.set(.noslices) }
	mut dedup := []DedupRecord{cap: cfg.limits.max_dedup_entries}
	unsafe { dedup.flags.set(.noslices) }
	state := &BrokerState{
		cfg:     cfg
		entries: entries
		dedup:   dedup
		mtx:     mtx
	}
	return Broker{
		state:       state
		initialized: true
	}
}

// open_publisher opens a scoped Publisher authorized for topics matching topic_prefix.
pub fn (mut b Broker) open_publisher(topic_prefix string) !Publisher {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized broker')
	}
	if has_control_byte(topic_prefix) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'topic_prefix contains control byte')
	}
	if topic_prefix.len > b.state.cfg.limits.max_topic_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'topic_prefix exceeds max_topic_bytes')
	}
	b.state.mtx.lock()
	if b.state.closed {
		b.state.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'broker is closed')
	}
	b.state.active_children++
	b.state.mtx.unlock()
	return Publisher{
		state:        b.state
		topic_prefix: clone_str(topic_prefix)
		initialized:  true
	}
}

// open_subscription opens a bounded-prefetch Subscription for exact topic.
pub fn (mut b Broker) open_subscription(topic string, consumer_id string, prefetch int) !Subscription {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized broker')
	}
	if topic == '' || consumer_id == '' || has_control_byte(topic)
		|| has_control_byte(consumer_id) || prefetch <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid subscription parameters')
	}
	if topic.len > b.state.cfg.limits.max_topic_bytes
		|| consumer_id.len > b.state.cfg.limits.max_id_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'subscription topic or consumer_id exceeds limits')
	}
	b.state.mtx.lock()
	if b.state.closed {
		b.state.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'broker is closed')
	}
	b.state.active_children++
	b.state.mtx.unlock()
	mut active := []DeliveryReceipt{cap: prefetch}
	unsafe { active.flags.set(.noslices) }
	return Subscription{
		state:           b.state
		topic:           clone_str(topic)
		consumer_id:     clone_str(consumer_id)
		prefetch:        prefetch
		active_receipts: active
		initialized:     true
	}
}

// dead_letter_count returns the cumulative count of messages routed to the dead-letter queue under lock.
pub fn (mut b Broker) dead_letter_count() u64 {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return 0
	}
	b.state.mtx.lock()
	cnt := b.state.dead_letter_cnt
	b.state.mtx.unlock()
	return cnt
}

// dead_letter_at returns an owned clone of the index-th dead-lettered Message under lock.
pub fn (mut b Broker) dead_letter_at(index int) !Message {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized broker')
	}
	if index < 0 {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'dead letter index out of bounds')
	}
	b.state.mtx.lock()
	defer {
		b.state.mtx.unlock()
	}
	mut dl_idx := 0
	for i := 0; i < b.state.entries.len; i++ {
		if b.state.entries[i].state == 3 {
			if dl_idx == index {
				return clone_entry_message(&b.state.entries[i])
			}
			dl_idx++
		}
	}
	return errors.new_literal(err_out_of_bounds, .invalid_input, 'dead letter index out of bounds')
}

// stats returns a lock-consistent snapshot of Broker conservation counters.
pub fn (mut b Broker) stats() BrokerStats {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return BrokerStats{}
	}
	b.state.mtx.lock()
	defer {
		b.state.mtx.unlock()
	}
	mut queued := 0
	mut in_flight := 0
	for i := 0; i < b.state.entries.len; i++ {
		st := b.state.entries[i].state
		if st == 0 {
			queued++
		} else if st == 1 {
			in_flight++
		}
	}
	return BrokerStats{
		unique_published: b.state.unique_published
		deduplicated:     b.state.deduplicated
		queued:           queued
		in_flight:        in_flight
		acked:            b.state.acked_count
		dead_lettered:    b.state.dead_letter_cnt
	}
}

// enable_rendezvous_routing activates deterministic Weighted Rendezvous Hashing (HRW)
// with epoch/drain per-key FIFO transition fencing on b starting at epoch 1.
// Fails closed if b is closed, already routed, has pre-existing in-flight deliveries,
// if cfg.max_key_bytes < b.limits.max_id_bytes, or if cfg.max_node_id_bytes > b.limits.max_id_bytes.
pub fn (mut b Broker) enable_rendezvous_routing(cfg RouterConfig, initial_nodes []RouterNode) !RebalanceStatus {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized broker')
	}
	cfg.validate()!
	if cfg.max_key_bytes < b.state.cfg.limits.max_id_bytes
		|| cfg.max_node_id_bytes > b.state.cfg.limits.max_id_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'router key/node id bounds incompatible with broker max_id_bytes')
	}
	mut built, total_w := validate_and_build_weighted_nodes(cfg, initial_nodes)!
	b.state.mtx.lock()
	defer {
		b.state.mtx.unlock()
	}
	if b.state.closed {
		free_weighted_nodes(mut built)
		return errors.new_literal(err_closed, .closed, 'broker is closed')
	}
	if b.state.routed {
		free_weighted_nodes(mut built)
		return errors.new_literal(err_rebalance_in_progress, .conflict, 'broker rendezvous routing already enabled')
	}
	for i := 0; i < b.state.entries.len; i++ {
		if b.state.entries[i].state == 1 {
			free_weighted_nodes(mut built)
			return errors.new_literal(err_rebalance_in_progress, .conflict, 'cannot enable routing while unrouted deliveries are in flight')
		}
	}
	b.state.routed = true
	b.state.router_cfg = cfg
	b.state.router_epoch = 1
	b.state.router_prev_epoch = 0
	b.state.router_phase = .stable
	b.state.router_nodes = built
	b.state.router_total_weight = total_w
	return RebalanceStatus{
		enabled:           true
		epoch:             1
		prev_epoch:        0
		phase:             .stable
		node_count:        b.state.router_nodes.len
		total_weight:      total_w
		draining_inflight: 0
	}
}

// rebalance_routing atomically transitions b's weighted HRW topology to next_nodes at epoch + 1.
// Enters RebalancePhase.draining when any in-flight message's current owner differs from its new
// HRW target, fencing both old and new owners per key until all migrating deliveries settle.
pub fn (mut b Broker) rebalance_routing(next_nodes []RouterNode) !RebalanceStatus {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized broker')
	}
	b.state.mtx.lock()
	if b.state.closed {
		b.state.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'broker is closed')
	}
	if !b.state.routed {
		b.state.mtx.unlock()
		return errors.new_literal(err_invalid_config, .invalid_input, 'broker rendezvous routing not enabled')
	}
	cfg := b.state.router_cfg
	b.state.mtx.unlock()

	mut built, total_w := validate_and_build_weighted_nodes(cfg, next_nodes)!
	b.state.mtx.lock()
	defer {
		b.state.mtx.unlock()
	}
	if b.state.closed {
		free_weighted_nodes(mut built)
		return errors.new_literal(err_closed, .closed, 'broker is closed')
	}
	if b.state.router_phase == .draining {
		free_weighted_nodes(mut built)
		return errors.new_literal(err_rebalance_in_progress, .conflict, 'broker rebalance already draining prior epoch')
	}
	if b.state.router_epoch == hrw_max_u64 {
		free_weighted_nodes(mut built)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'broker router epoch overflow')
	}
	draining := count_broker_draining_inflight(b.state, built)
	old_epoch := b.state.router_epoch
	b.state.router_epoch++
	b.state.router_total_weight = total_w
	free_weighted_nodes(mut b.state.router_nodes)
	b.state.router_nodes = built
	if draining > 0 {
		b.state.router_prev_epoch = old_epoch
		b.state.router_phase = .draining
	} else {
		b.state.router_prev_epoch = 0
		b.state.router_phase = .stable
	}
	return RebalanceStatus{
		enabled:           true
		epoch:             b.state.router_epoch
		prev_epoch:        b.state.router_prev_epoch
		phase:             b.state.router_phase
		node_count:        b.state.router_nodes.len
		total_weight:      total_w
		draining_inflight: draining
	}
}

// routing_status returns a lock-consistent snapshot of b's HRW routing epoch and drain fence.
pub fn (mut b Broker) routing_status() RebalanceStatus {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return RebalanceStatus{}
	}
	b.state.mtx.lock()
	defer {
		b.state.mtx.unlock()
	}
	if !b.state.routed {
		return RebalanceStatus{}
	}
	draining := count_broker_draining_inflight(b.state, b.state.router_nodes)
	return RebalanceStatus{
		enabled:           true
		epoch:             b.state.router_epoch
		prev_epoch:        b.state.router_prev_epoch
		phase:             b.state.router_phase
		node_count:        b.state.router_nodes.len
		total_weight:      b.state.router_total_weight
		draining_inflight: draining
	}
}

// route_key_into writes the current weighted HRW target consumer_id for key into dst atomically.
pub fn (mut b Broker) route_key_into(key string, mut dst []u8) !int {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized broker')
	}
	b.state.mtx.lock()
	defer {
		b.state.mtx.unlock()
	}
	if !b.state.routed || b.state.router_nodes.len == 0 {
		return errors.new_literal(err_router_empty, .unavailable, 'broker rendezvous routing not enabled')
	}
	validate_router_key(key, b.state.router_cfg.max_key_bytes)!
	idx := hrw_select_node(b.state.router_nodes, b.state.router_cfg.hash_version, key)
	id := b.state.router_nodes[idx].id
	if dst.len < id.len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for consumer_id')
	}
	for i := 0; i < id.len; i++ {
		dst[i] = id[i]
	}
	return id.len
}

// close marks b closed under lock, rejecting new publishes and deliveries while preserving inspection.
pub fn (mut b Broker) close() {
	if !b.initialized || b.state == unsafe { nil } || b.state.mtx == unsafe { nil } {
		return
	}
	b.state.mtx.lock()
	b.state.closed = true
	b.state.mtx.unlock()
}

// destroy releases all Broker storage and mutex idempotently under -gc none.
pub fn (mut b Broker) destroy() {
	if !b.initialized {
		return
	}
	b.initialized = false
	if b.state != unsafe { nil } {
		free_weighted_nodes(mut b.state.router_nodes)
		for i := 0; i < b.state.entries.len; i++ {
			free_stored_envelope(mut b.state.entries[i])
		}
		if b.state.entries.cap > 0 {
			unsafe { b.state.entries.free() }
		}
		for i := 0; i < b.state.dedup.len; i++ {
			free_str_only(b.state.dedup[i].key)
		}
		if b.state.dedup.cap > 0 {
			unsafe { b.state.dedup.free() }
		}
		if b.state.mtx != unsafe { nil } {
			b.state.mtx.destroy()
			unsafe { free(b.state.mtx) }
			b.state.mtx = unsafe { nil }
		}
		unsafe { free(b.state) }
	}
	b = Broker{}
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
	if !p.initialized || p.state == unsafe { nil } || p.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized publisher')
	}
	ctx.check() or { return map_ctx_err(err) }
	if !msg.topic.starts_with(p.topic_prefix) {
		return errors.new_literal(err_topic_scope_denied, .conflict, 'message topic outside publisher prefix')
	}
	msg.validate(p.state.cfg.limits)!
	now_wall := p.state.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'clock wall time unavailable')
	}
	now_unix := now_wall.unix_seconds()
	p.state.mtx.lock()
	defer {
		p.state.mtx.unlock()
	}
	if p.state.closed {
		return errors.new_literal(err_closed, .closed, 'broker is closed')
	}
	if msg.idempotency_key != '' {
		for i := 0; i < p.state.dedup.len; i++ {
			if p.state.dedup[i].key == msg.idempotency_key {
				p.state.deduplicated++
				return p.state.dedup[i].sequence
			}
		}
	}
	mut queued_cnt := 0
	for i := 0; i < p.state.entries.len; i++ {
		if p.state.entries[i].state == 0 {
			queued_cnt++
		}
	}
	if queued_cnt >= p.state.cfg.limits.max_queue_depth {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'broker queue depth limit exceeded')
	}
	p.state.next_seq++
	seq := p.state.next_seq
	ensure_entries_cap(mut p.state.entries)
	p.state.entries << StoredEnvelope{
		id:                   clone_str(msg.id)
		idempotency_key:      clone_str(msg.idempotency_key)
		topic:                clone_str(msg.topic)
		partition_key:        clone_str(msg.partition_key)
		payload:              clone_bytes(msg.payload)
		delivery_attempt:     0
		enqueued_at_unix_sec: now_unix
		delivered_mono_ns:    0
		sequence:             seq
		state:                0
	}
	p.state.unique_published++
	if msg.idempotency_key != '' {
		if p.state.dedup.len >= p.state.cfg.limits.max_dedup_entries {
			free_str_only(p.state.dedup[0].key)
			p.state.dedup.delete(0)
		}
		p.state.dedup << DedupRecord{
			key:      clone_str(msg.idempotency_key)
			sequence: seq
		}
	}
	return seq
}

// destroy releases owned Publisher fields idempotently under -gc none.
pub fn (mut p Publisher) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
	if p.state != unsafe { nil } && p.state.mtx != unsafe { nil } {
		p.state.mtx.lock()
		if p.state.active_children > 0 {
			p.state.active_children--
		}
		p.state.mtx.unlock()
	}
	free_str_only(p.topic_prefix)
	p = Publisher{}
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

fn find_receipt_index(receipts []DeliveryReceipt, receipt DeliveryReceipt) int {
	for i := 0; i < receipts.len; i++ {
		if receipts[i].sequence == receipt.sequence
			&& receipts[i].delivery_attempt == receipt.delivery_attempt {
			return i
		}
	}
	return -1
}

fn find_entry_index(entries []StoredEnvelope, sequence u64) int {
	for i := 0; i < entries.len; i++ {
		if entries[i].sequence == sequence {
			return i
		}
	}
	return -1
}

fn move_to_dead_letter(mut state BrokerState, e_idx int) {
	clear_envelope_owner(mut state.entries[e_idx])
	state.entries[e_idx].state = 3
	state.dead_letter_cnt++
	mut dl_count := 0
	mut oldest_dl_idx := -1
	for i := 0; i < state.entries.len; i++ {
		if state.entries[i].state == 3 {
			if oldest_dl_idx < 0 {
				oldest_dl_idx = i
			}
			dl_count++
		}
	}
	if dl_count > state.cfg.limits.max_queue_depth && oldest_dl_idx >= 0 {
		free_stored_envelope(mut state.entries[oldest_dl_idx])
		state.entries.delete(oldest_dl_idx)
	}
}

// try_receive delivers the next queued message matching s.topic if in_flight < prefetch.
// When weighted HRW routing is enabled on the Broker, only messages routed to s.consumer_id
// whose key has no undrained prior-owner delivery in flight are eligible.
// Returns (Message{}, false) when no message is eligible (normal absence per V6 Standard §04).
pub fn (mut s Subscription) try_receive(mut ctx bctx.Context) !(Message, bool) {
	if !s.initialized || s.state == unsafe { nil } || s.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized subscription')
	}
	ctx.check() or { return map_ctx_err(err) }
	now_mono := s.state.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'clock monotonic time unavailable')
	}
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	if s.state.closed || s.closed {
		return errors.new_literal(err_closed, .closed, 'subscription or broker is closed')
	}
	mut broker_inflight := 0
	for i := 0; i < s.state.entries.len; i++ {
		if s.state.entries[i].state == 1 {
			broker_inflight++
		}
	}
	if s.active_receipts.len >= s.prefetch || broker_inflight >= s.state.cfg.limits.max_inflight {
		return errors.new_literal(err_inflight_full, .unavailable, 'subscription prefetch or broker max_inflight reached')
	}
	if s.state.cfg.ordering == .total_fifo {
		for i := 0; i < s.state.entries.len; i++ {
			if s.state.entries[i].state == 1 && s.state.entries[i].topic == s.topic {
				return Message{}, false
			}
		}
	}
	mut match_idx := -1
	for i := 0; i < s.state.entries.len; i++ {
		if s.state.entries[i].state == 0 && s.state.entries[i].topic == s.topic {
			if s.state.routed {
				eff_key := effective_routing_key(&s.state.entries[i])
				target_idx := hrw_select_node(s.state.router_nodes, s.state.router_cfg.hash_version,
					eff_key)
				if s.state.router_nodes[target_idx].id != s.consumer_id {
					// Under .total_fifo, never skip past the head queued message of s.topic.
					if s.state.cfg.ordering == .total_fifo {
						return Message{}, false
					}
					continue
				}
				// Dual-owner rebalance fence: never deliver eff_key while another consumer still holds
				// an in-flight delivery for the same (topic, eff_key), regardless of ordering mode.
				// Under .per_key_fifo, also block same-owner concurrent deliveries on the same eff_key
				// (covering both explicit partition_key and empty-partition_key id fallback).
				mut blocked := false
				for j := 0; j < s.state.entries.len; j++ {
					if j != i && s.state.entries[j].state == 1 && s.state.entries[j].topic == s.topic
						&& effective_routing_key(&s.state.entries[j]) == eff_key {
						if s.state.entries[j].owner_consumer_id != s.consumer_id
							|| s.state.cfg.ordering == .per_key_fifo {
							blocked = true
							break
						}
					}
				}
				if blocked {
					if s.state.cfg.ordering == .total_fifo {
						return Message{}, false
					}
					continue
				}
			} else if s.state.cfg.ordering == .per_key_fifo && s.state.entries[i].partition_key != '' {
				mut key_inflight := false
				for j := 0; j < i; j++ {
					if s.state.entries[j].state == 1 && s.state.entries[j].topic == s.topic
						&& s.state.entries[j].partition_key == s.state.entries[i].partition_key {
						key_inflight = true
						break
					}
				}
				if key_inflight {
					continue
				}
			}
			match_idx = i
			break
		}
	}
	if match_idx < 0 {
		return Message{}, false
	}
	s.state.entries[match_idx].state = 1
	s.state.entries[match_idx].delivery_attempt++
	s.state.entries[match_idx].delivered_mono_ns = now_mono
	clear_envelope_owner(mut s.state.entries[match_idx])
	if s.state.routed {
		s.state.entries[match_idx].owner_consumer_id = clone_str(s.consumer_id)
		s.state.entries[match_idx].delivery_epoch = s.state.router_epoch
	}
	receipt := DeliveryReceipt{
		sequence:         s.state.entries[match_idx].sequence
		delivery_attempt: s.state.entries[match_idx].delivery_attempt
	}
	s.active_receipts << receipt
	return clone_entry_message(&s.state.entries[match_idx]), true
}

// ack confirms processing of an exact in-flight DeliveryReceipt owned by s.
// Rejects stale receipts from expired attempts with err_stale_receipt.
pub fn (mut s Subscription) ack(receipt DeliveryReceipt) ! {
	if !s.initialized || s.state == unsafe { nil } || s.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized subscription')
	}
	if !receipt.is_valid() {
		return errors.new_literal(err_invalid_message, .invalid_input, 'invalid delivery receipt')
	}
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	if s.state.closed || s.closed {
		return errors.new_literal(err_closed, .closed, 'subscription or broker is closed')
	}
	e_idx := find_entry_index(s.state.entries, receipt.sequence)
	if e_idx < 0 {
		return errors.new_literal(err_unknown_delivery, .not_found, 'unknown delivery sequence')
	}
	if s.state.entries[e_idx].delivery_attempt > receipt.delivery_attempt
		|| s.state.entries[e_idx].state != 1 {
		return errors.new_literal(err_stale_receipt, .conflict, 'stale delivery receipt')
	}
	r_idx := find_receipt_index(s.active_receipts, receipt)
	if r_idx < 0 {
		return errors.new_literal(err_unknown_delivery, .not_found, 'delivery receipt not owned by subscription')
	}
	s.active_receipts.delete(r_idx)
	free_stored_envelope(mut s.state.entries[e_idx])
	s.state.entries.delete(e_idx)
	s.state.acked_count++
	maybe_complete_broker_rebalance(mut s.state)
}

// nack negatively acknowledges an exact in-flight DeliveryReceipt, requeueing up to max_redeliveries or dead-lettering.
pub fn (mut s Subscription) nack(receipt DeliveryReceipt, action NackAction) ! {
	if !s.initialized || s.state == unsafe { nil } || s.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized subscription')
	}
	if !receipt.is_valid() || action == .unset {
		return errors.new_literal(err_invalid_message, .invalid_input, 'invalid delivery receipt or nack action')
	}
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	if s.state.closed || s.closed {
		return errors.new_literal(err_closed, .closed, 'subscription or broker is closed')
	}
	e_idx := find_entry_index(s.state.entries, receipt.sequence)
	if e_idx < 0 {
		return errors.new_literal(err_unknown_delivery, .not_found, 'unknown delivery sequence')
	}
	if s.state.entries[e_idx].delivery_attempt > receipt.delivery_attempt
		|| s.state.entries[e_idx].state != 1 {
		return errors.new_literal(err_stale_receipt, .conflict, 'stale delivery receipt')
	}
	r_idx := find_receipt_index(s.active_receipts, receipt)
	if r_idx < 0 {
		return errors.new_literal(err_unknown_delivery, .not_found, 'delivery receipt not owned by subscription')
	}
	s.active_receipts.delete(r_idx)
	if s.state.cfg.semantics == .at_most_once || action == .dead_letter
		|| s.state.entries[e_idx].delivery_attempt >= s.state.cfg.limits.max_redeliveries {
		move_to_dead_letter(mut s.state, e_idx)
	} else {
		clear_envelope_owner(mut s.state.entries[e_idx])
		s.state.entries[e_idx].state = 0
	}
	maybe_complete_broker_rebalance(mut s.state)
}

// redeliver_expired checks ack_timeout_ns on monotonic time and requeues or dead-letters expired deliveries.
pub fn (mut s Subscription) redeliver_expired() !int {
	if !s.initialized || s.state == unsafe { nil } || s.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized subscription')
	}
	now_ns := s.state.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'clock monotonic time unavailable')
	}
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	if s.state.closed || s.closed {
		return errors.new_literal(err_closed, .closed, 'subscription or broker is closed')
	}
	timeout_ns := s.state.cfg.ack_timeout_ns
	mut transitioned := 0
	for i := s.active_receipts.len - 1; i >= 0; i-- {
		r := s.active_receipts[i]
		e_idx := find_entry_index(s.state.entries, r.sequence)
		if e_idx >= 0 && s.state.entries[e_idx].state == 1
			&& s.state.entries[e_idx].delivery_attempt == r.delivery_attempt {
			delivered_ns := s.state.entries[e_idx].delivered_mono_ns
			if now_ns >= delivered_ns && (now_ns - delivered_ns) >= timeout_ns {
				s.active_receipts.delete(i)
				if s.state.cfg.semantics != .at_most_once
					&& s.state.entries[e_idx].delivery_attempt < s.state.cfg.limits.max_redeliveries {
					clear_envelope_owner(mut s.state.entries[e_idx])
					s.state.entries[e_idx].state = 0
				} else {
					move_to_dead_letter(mut s.state, e_idx)
				}
				transitioned++
			}
		}
	}
	if transitioned > 0 {
		maybe_complete_broker_rebalance(mut s.state)
	}
	return transitioned
}

// in_flight returns the current unacknowledged delivery count held by s under lock.
pub fn (mut s Subscription) in_flight() int {
	if !s.initialized || s.state == unsafe { nil } || s.state.mtx == unsafe { nil } {
		return 0
	}
	s.state.mtx.lock()
	n := s.active_receipts.len
	s.state.mtx.unlock()
	return n
}

// close marks s closed and releases unacknowledged deliveries back to queued state.
pub fn (mut s Subscription) close() ! {
	if !s.initialized || s.state == unsafe { nil } || s.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized subscription')
	}
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	if s.closed {
		return
	}
	s.closed = true
	for i := 0; i < s.active_receipts.len; i++ {
		r := s.active_receipts[i]
		e_idx := find_entry_index(s.state.entries, r.sequence)
		if e_idx >= 0 && s.state.entries[e_idx].state == 1
			&& s.state.entries[e_idx].delivery_attempt == r.delivery_attempt {
			if s.state.cfg.semantics == .at_most_once {
				move_to_dead_letter(mut s.state, e_idx)
			} else {
				clear_envelope_owner(mut s.state.entries[e_idx])
				s.state.entries[e_idx].state = 0
			}
		}
	}
	s.active_receipts.clear()
	maybe_complete_broker_rebalance(mut s.state)
}

// destroy releases owned Subscription state idempotently under -gc none.
pub fn (mut s Subscription) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	if s.state != unsafe { nil } && s.state.mtx != unsafe { nil } {
		s.state.mtx.lock()
		if !s.closed {
			s.closed = true
			for i := 0; i < s.active_receipts.len; i++ {
				r := s.active_receipts[i]
				e_idx := find_entry_index(s.state.entries, r.sequence)
				if e_idx >= 0 && s.state.entries[e_idx].state == 1
					&& s.state.entries[e_idx].delivery_attempt == r.delivery_attempt {
					if s.state.cfg.semantics == .at_most_once {
						move_to_dead_letter(mut s.state, e_idx)
					} else {
						clear_envelope_owner(mut s.state.entries[e_idx])
						s.state.entries[e_idx].state = 0
					}
				}
			}
			s.active_receipts.clear()
			maybe_complete_broker_rebalance(mut s.state)
		}
		if s.state.active_children > 0 {
			s.state.active_children--
		}
		s.state.mtx.unlock()
	}
	free_str_only(s.topic)
	free_str_only(s.consumer_id)
	if s.active_receipts.cap > 0 {
		unsafe { s.active_receipts.free() }
	}
	s = Subscription{}
}
