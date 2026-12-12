// Module dds provides an OMG DDS (Data Distribution Service / ROS 2) adapter
// enforcing exact Request-vs-Offered (RxO) QoS compatibility, versioned
// codec.schema topics, bounded Participant/DataWriter/DataReader lifecycles,
// and explicit lost_samples & missed_deadlines accounting (V6 surface: net.dds).
module dds

import base.context as bctx
import base.errors
import codec.schema
import observe
import sync
import wire.messaging

// Disjoint stable error codes for module wire.dds (131300..131399).
pub const err_invalid_config = 131301
pub const err_uninitialized = 131302
pub const err_qos_incompatible = 131303
pub const err_domain_mismatch = 131304
pub const err_schema_mismatch = 131305
pub const err_limit_exceeded = 131306
pub const err_closed = 131307
pub const err_canceled = 131308
pub const err_deadline_exceeded = 131309
pub const err_topic_conflict = 131310
pub const err_unsupported_durability = 131311

// is_durable reports whether the built-in in-memory DDS Participant persists samples across restarts.
// Always false: .transient and .persistent durability require an external RTPS/DDS backend.
pub fn is_durable() bool {
	return false
}

// ReliabilityKind selects DDS sample delivery reliability. Zero value .unset fails closed.
pub enum ReliabilityKind {
	unset
	best_effort
	reliable
}

// delivery_semantics maps ReliabilityKind onto wire.messaging.DeliverySemantics.
pub fn (r ReliabilityKind) delivery_semantics() messaging.DeliverySemantics {
	return match r {
		.unset { messaging.DeliverySemantics.unset }
		.best_effort { messaging.DeliverySemantics.at_most_once }
		.reliable { messaging.DeliverySemantics.at_least_once }
	}
}

// DurabilityKind selects DDS historical sample retention level. Zero value .unset fails closed.
pub enum DurabilityKind {
	unset
	volatile
	transient_local
	transient
	persistent
}

// HistoryKind selects keep-last ring eviction vs fail-closed keep-all buffering.
// Zero value .unset fails closed.
pub enum HistoryKind {
	unset
	keep_last
	keep_all
}

// SampleState classifies the validity/lifecycle state of a received DDS Sample.
// Zero value .unset fails closed.
pub enum SampleState {
	unset
	valid_data
	disposed
	no_writers
}

// Qos configures OMG DDS reliability, durability, history, deadline, and max_samples.
// 0-heap pure value type. Zero value fails closed.
pub struct Qos {
pub:
	reliability   ReliabilityKind
	durability    DurabilityKind
	history       HistoryKind
	history_depth int
	deadline_ns   u64
	max_samples   int
}

// validate enforces all positive bounds and history_depth <= max_samples when .keep_last.
pub fn (q Qos) validate() ! {
	if q.reliability == .unset || q.durability == .unset || q.history == .unset
		|| q.deadline_ns == 0 || q.max_samples <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid dds qos')
	}
	if q.history == .keep_last && (q.history_depth <= 0 || q.history_depth > q.max_samples) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'keep_last requires 1 <= history_depth <= max_samples')
	}
}

// is_rxo_compatible evaluates OMG DDS Request-vs-Offered QoS compatibility:
// offered.reliability >= requested.reliability, offered.durability >= requested.durability,
// and offered.deadline_ns <= requested.deadline_ns.
pub fn is_rxo_compatible(offered Qos, requested Qos) !bool {
	offered.validate()!
	requested.validate()!
	return int(offered.reliability) >= int(requested.reliability)
		&& int(offered.durability) >= int(requested.durability)
		&& offered.deadline_ns <= requested.deadline_ns
}

// TopicSpec describes a named, typed DDS Topic with explicit QoS and payload cap.
// Zero value TopicSpec{} fails closed.
pub struct TopicSpec {
pub:
	name              string
	type_name         string
	qos               Qos
	max_payload_bytes u64
}

// validate verifies non-empty names, valid QoS, and positive payload cap.
pub fn (t TopicSpec) validate() ! {
	if t.name == '' || t.type_name == '' || t.max_payload_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid dds topic spec')
	}
	t.qos.validate()!
}

// Topic binds a validated TopicSpec to a Participant domain_id and codec.schema.SchemaVersion.
// Call destroy() idempotently under -gc none.
pub struct Topic {
pub:
	domain_id         u32
	name              string
	type_name         string
	schema_version    schema.SchemaVersion
	qos               Qos
	max_payload_bytes u64
mut:
	initialized bool
}

// validate checks that t is initialized and well-formed.
pub fn (t &Topic) validate() ! {
	if !t.initialized || t.name == '' || t.type_name == '' || t.max_payload_bytes == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'invalid or uninitialized dds topic')
	}
	t.schema_version.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_schema_mismatch, .conflict, 'invalid dds topic schema version')
	}
	t.qos.validate()!
}

// destroy releases owned Topic strings idempotently under -gc none.
pub fn (mut t Topic) destroy() {
	if !t.initialized {
		return
	}
	t.initialized = false
}

// Sample holds one DDS sample with sequence number, timestamps, state, and owned payload.
// Single owner; call destroy() idempotently under -gc none.
pub struct Sample {
pub:
	sequence            u64
	source_timestamp_ns i64
	reception_mono_ns   u64
	state               SampleState
	payload             []u8
mut:
	owned bool
}

// is_valid_data reports true iff state == .valid_data.
pub fn (s &Sample) is_valid_data() bool {
	return s.state == .valid_data
}

// destroy releases owned payload bytes idempotently under -gc none.
pub fn (mut s Sample) destroy() {
	if !s.owned {
		return
	}
	s.owned = false
}

// ParticipantConfig configures DDS domain_id, topic/reader ceilings, and clock.
// Zero value ParticipantConfig{} fails closed.
pub struct ParticipantConfig {
pub:
	domain_id   u32
	max_topics  int
	max_readers int
	clock       observe.ClockRef
}

// validate checks positive ceilings and valid ClockRef.
pub fn (c ParticipantConfig) validate() ! {
	if c.max_topics <= 0 || c.max_readers <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid dds participant config')
	}
}

struct RegisteredTopic {
	name              string
	type_name         string
	schema_version    schema.SchemaVersion
	max_payload_bytes u64
	qos               Qos
}

struct ReaderQueue {
mut:
	topic_name        string
	type_name         string
	schema_version    schema.SchemaVersion
	max_payload_bytes u64
	qos               Qos
	samples           []Sample
	lost              u64
	missed_deadlines  u64
	last_recv_mono_ns u64
	has_recv          bool
	closed            bool
}

struct ParticipantState {
mut:
	cfg             ParticipantConfig
	topics          []RegisteredTopic
	readers         []&ReaderQueue
	next_seq        u64
	active_children int
	closed          bool
	mtx             &sync.Mutex = unsafe { nil }
}

// Participant manages a DDS domain scope and coordinates typed writers and readers.
// Single owner; call destroy() after destroying all DataWriters and DataReaders.
pub struct Participant {
mut:
	state       &ParticipantState = unsafe { nil }
	initialized bool
}

// new_participant validates cfg and creates a DDS Participant.
pub fn new_participant(cfg ParticipantConfig) !Participant {
	_ = cfg
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// create_topic validates spec and topic_schema and binds a Topic to p's domain_id.
pub fn (mut p Participant) create_topic(spec TopicSpec, topic_schema &schema.Schema) !Topic {
	_ = spec
	_ = topic_schema
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// open_writer verifies domain_id and RxO compatibility against topic.qos and returns a DataWriter.
pub fn (mut p Participant) open_writer(topic &Topic, offered_qos Qos) !DataWriter {
	_ = topic
	_ = offered_qos
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// open_reader verifies domain_id and RxO compatibility against topic.qos and returns a DataReader.
pub fn (mut p Participant) open_reader(topic &Topic, requested_qos Qos) !DataReader {
	_ = topic
	_ = requested_qos
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close transitions p to closed, rejecting further writes and entity creation.
pub fn (mut p Participant) close() {
	if !p.initialized || p.state == unsafe { nil } {
		return
	}
	p.state.closed = true
}

// destroy releases Participant state and queues idempotently under -gc none.
pub fn (mut p Participant) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
}

// DataWriter publishes bounded Samples to RxO-compatible DataReaders on a matching typed Topic.
// Borrows Participant; call destroy() before destroying Participant.
pub struct DataWriter {
mut:
	state             &ParticipantState = unsafe { nil }
	topic_name        string
	type_name         string
	schema_version    schema.SchemaVersion
	domain_id         u32
	qos               Qos
	max_payload_bytes u64
	closed            bool
	initialized       bool
}

// write validates ctx and payload cap, delivering to every RxO-compatible reader on the topic.
pub fn (mut w DataWriter) write(mut ctx bctx.Context, payload []u8) !u64 {
	_ = ctx
	_ = payload
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close marks w closed.
pub fn (mut w DataWriter) close() {
	w.closed = true
}

// destroy releases owned DataWriter state idempotently under -gc none.
pub fn (mut w DataWriter) destroy() {
	if !w.initialized {
		return
	}
	w.initialized = false
}

// DataReader consumes Samples with explicit lost_samples and missed_deadlines tracking.
// Borrows Participant; call destroy() before destroying Participant.
pub struct DataReader {
mut:
	state       &ParticipantState = unsafe { nil }
	queue       &ReaderQueue      = unsafe { nil }
	domain_id   u32
	initialized bool
}

// take pops the oldest buffered Sample from r, returning (Sample{}, false) when empty.
pub fn (mut r DataReader) take() !(Sample, bool) {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// check_deadline compares current monotonic time against last reception and increments missed_deadlines if overdue.
pub fn (mut r DataReader) check_deadline() !bool {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// lost_samples returns cumulative samples evicted under .keep_last.
pub fn (mut r DataReader) lost_samples() u64 {
	if !r.initialized || r.queue == unsafe { nil } {
		return 0
	}
	return r.queue.lost
}

// missed_deadlines returns cumulative deadline misses recorded by check_deadline().
pub fn (mut r DataReader) missed_deadlines() u64 {
	if !r.initialized || r.queue == unsafe { nil } {
		return 0
	}
	return r.queue.missed_deadlines
}

// buffered returns the number of samples currently queued in r.
pub fn (mut r DataReader) buffered() int {
	if !r.initialized || r.queue == unsafe { nil } {
		return 0
	}
	return r.queue.samples.len
}

// close marks r closed.
pub fn (mut r DataReader) close() {
	if r.initialized && r.queue != unsafe { nil } {
		r.queue.closed = true
	}
}

// destroy releases DataReader handle idempotently under -gc none.
pub fn (mut r DataReader) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
}
