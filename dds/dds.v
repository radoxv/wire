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
	free_str_only(t.name)
	free_str_only(t.type_name)
	t = Topic{}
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
	if s.payload.cap > 0 {
		unsafe { s.payload.free() }
	}
	s = Sample{}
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

fn check_dds_ctx(ctx &bctx.Context) ! {
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
		}
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'context canceled')
		}
		return errors.new_literal(err_invalid_config, .invalid_input, 'uninitialized context')
	}
}

fn is_rxo_match_valid(offered Qos, requested Qos) bool {
	return int(offered.reliability) >= int(requested.reliability)
		&& int(offered.durability) >= int(requested.durability)
		&& offered.deadline_ns <= requested.deadline_ns
}

// new_participant validates cfg and creates a DDS Participant.
pub fn new_participant(cfg ParticipantConfig) !Participant {
	cfg.validate()!
	mut topics := []RegisteredTopic{cap: cfg.max_topics}
	unsafe { topics.flags.set(.noslices) }
	mut readers := []&ReaderQueue{cap: cfg.max_readers}
	unsafe { readers.flags.set(.noslices) }
	mtx := sync.new_mutex()
	state := &ParticipantState{
		cfg:     cfg
		topics:  topics
		readers: readers
		mtx:     mtx
	}
	return Participant{
		state:       state
		initialized: true
	}
}

// create_topic validates spec and topic_schema and binds a Topic to p's domain_id.
pub fn (mut p Participant) create_topic(spec TopicSpec, topic_schema &schema.Schema) !Topic {
	if !p.initialized || p.state == unsafe { nil } || p.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dds participant')
	}
	spec.validate()!
	if topic_schema == unsafe { nil } || !topic_schema.is_valid() {
		return errors.new_literal(err_schema_mismatch, .conflict, 'invalid dds topic schema')
	}
	if spec.qos.durability == .transient || spec.qos.durability == .persistent {
		return errors.new_literal(err_unsupported_durability, .unsupported, 'in-memory dds participant does not support transient or persistent durability')
	}
	sv := topic_schema.version()
	p.state.mtx.lock()
	defer {
		p.state.mtx.unlock()
	}
	if p.state.closed {
		return errors.new_literal(err_closed, .closed, 'dds participant is closed')
	}
	mut found := false
	for t in p.state.topics {
		if t.name == spec.name {
			if t.type_name != spec.type_name || t.schema_version != sv
				|| t.max_payload_bytes != spec.max_payload_bytes {
				return errors.new_literal(err_topic_conflict, .conflict, 'conflicting dds topic registration')
			}
			found = true
			break
		}
	}
	if !found {
		if p.state.topics.len >= p.state.cfg.max_topics {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'dds max_topics exceeded')
		}
		p.state.topics << RegisteredTopic{
			name:              clone_str(spec.name)
			type_name:         clone_str(spec.type_name)
			schema_version:    sv
			max_payload_bytes: spec.max_payload_bytes
			qos:               spec.qos
		}
	}
	return Topic{
		domain_id:         p.state.cfg.domain_id
		name:              clone_str(spec.name)
		type_name:         clone_str(spec.type_name)
		schema_version:    sv
		qos:               spec.qos
		max_payload_bytes: spec.max_payload_bytes
		initialized:       true
	}
}

// open_writer verifies domain_id and RxO compatibility against topic.qos and returns a DataWriter.
pub fn (mut p Participant) open_writer(topic &Topic, offered_qos Qos) !DataWriter {
	if !p.initialized || p.state == unsafe { nil } || p.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dds participant')
	}
	if topic == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'topic must not be nil')
	}
	topic.validate()!
	offered_qos.validate()!
	if offered_qos.durability == .transient || offered_qos.durability == .persistent {
		return errors.new_literal(err_unsupported_durability, .unsupported, 'in-memory dds participant does not support transient or persistent durability')
	}
	if topic.domain_id != p.state.cfg.domain_id {
		return errors.new_literal(err_domain_mismatch, .conflict, 'dds topic domain mismatch')
	}
	compat := is_rxo_compatible(offered_qos, topic.qos)!
	if !compat {
		return errors.new_literal(err_qos_incompatible, .conflict, 'offered qos incompatible with topic qos')
	}
	p.state.mtx.lock()
	defer {
		p.state.mtx.unlock()
	}
	if p.state.closed {
		return errors.new_literal(err_closed, .closed, 'dds participant is closed')
	}
	p.state.active_children++
	return DataWriter{
		state:             p.state
		topic_name:        clone_str(topic.name)
		type_name:         clone_str(topic.type_name)
		schema_version:    topic.schema_version
		domain_id:         p.state.cfg.domain_id
		qos:               offered_qos
		max_payload_bytes: topic.max_payload_bytes
		initialized:       true
	}
}

// open_reader verifies domain_id and RxO compatibility against topic.qos and returns a DataReader.
pub fn (mut p Participant) open_reader(topic &Topic, requested_qos Qos) !DataReader {
	if !p.initialized || p.state == unsafe { nil } || p.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dds participant')
	}
	if topic == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'topic must not be nil')
	}
	topic.validate()!
	requested_qos.validate()!
	if requested_qos.durability == .transient || requested_qos.durability == .persistent {
		return errors.new_literal(err_unsupported_durability, .unsupported, 'in-memory dds participant does not support transient or persistent durability')
	}
	if topic.domain_id != p.state.cfg.domain_id {
		return errors.new_literal(err_domain_mismatch, .conflict, 'dds topic domain mismatch')
	}
	compat := is_rxo_compatible(topic.qos, requested_qos)!
	if !compat {
		return errors.new_literal(err_qos_incompatible, .conflict, 'requested qos incompatible with topic qos')
	}
	now_mono := p.state.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'dds clock unavailable')
	}
	p.state.mtx.lock()
	defer {
		p.state.mtx.unlock()
	}
	if p.state.closed {
		return errors.new_literal(err_closed, .closed, 'dds participant is closed')
	}
	if p.state.readers.len >= p.state.cfg.max_readers {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'dds max_readers exceeded')
	}
	mut samples := []Sample{cap: requested_qos.max_samples}
	unsafe { samples.flags.set(.noslices) }
	q := &ReaderQueue{
		topic_name:        clone_str(topic.name)
		type_name:         clone_str(topic.type_name)
		schema_version:    topic.schema_version
		max_payload_bytes: topic.max_payload_bytes
		qos:               requested_qos
		samples:           samples
		last_recv_mono_ns: now_mono
	}
	p.state.readers << q
	p.state.active_children++
	return DataReader{
		state:       p.state
		queue:       q
		domain_id:   p.state.cfg.domain_id
		initialized: true
	}
}

// close transitions p to closed, rejecting further writes and entity creation.
pub fn (mut p Participant) close() {
	if !p.initialized || p.state == unsafe { nil } {
		return
	}
	if p.state.mtx != unsafe { nil } {
		p.state.mtx.lock()
		p.state.closed = true
		p.state.mtx.unlock()
	} else {
		p.state.closed = true
	}
}

// destroy releases Participant state and queues idempotently under -gc none.
pub fn (mut p Participant) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
	if p.state != unsafe { nil } {
		for mut t in p.state.topics {
			free_str_only(t.name)
			free_str_only(t.type_name)
		}
		if p.state.topics.cap > 0 {
			unsafe { p.state.topics.free() }
		}
		for i := 0; i < p.state.readers.len; i++ {
			mut q := p.state.readers[i]
			if q != unsafe { nil } {
				free_str_only(q.topic_name)
				free_str_only(q.type_name)
				for mut s in q.samples {
					s.destroy()
				}
				if q.samples.cap > 0 {
					unsafe { q.samples.free() }
				}
				unsafe { free(q) }
			}
		}
		if p.state.readers.cap > 0 {
			unsafe { p.state.readers.free() }
		}
		if p.state.mtx != unsafe { nil } {
			p.state.mtx.destroy()
			unsafe { free(p.state.mtx) }
			p.state.mtx = unsafe { nil }
		}
		unsafe { free(p.state) }
		p.state = unsafe { nil }
	}
	p = Participant{}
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
	if !w.initialized || w.state == unsafe { nil } || w.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dds data writer')
	}
	check_dds_ctx(ctx)!
	if u64(payload.len) > w.max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'dds payload exceeds topic limit')
	}
	now_mono := w.state.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'dds clock unavailable')
	}
	wall_ts := w.state.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'dds wall clock unavailable')
	}
	w.state.mtx.lock()
	defer {
		w.state.mtx.unlock()
	}
	if w.closed || w.state.closed {
		return errors.new_literal(err_closed, .closed, 'dds writer or participant is closed')
	}
	for q in w.state.readers {
		if q != unsafe { nil } && !q.closed && q.topic_name == w.topic_name
			&& q.type_name == w.type_name && q.schema_version == w.schema_version
			&& is_rxo_match_valid(w.qos, q.qos) {
			if u64(payload.len) > q.max_payload_bytes {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'dds payload exceeds reader limit')
			}
			if q.qos.history == .keep_all && q.samples.len >= q.qos.max_samples {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'dds keep_all reader queue full')
			}
		}
	}
	source_ns := wall_ts.unix_seconds() * 1_000_000_000 + i64(wall_ts.nanoseconds())
	w.state.next_seq++
	seq := w.state.next_seq
	for ri := 0; ri < w.state.readers.len; ri++ {
		mut q := w.state.readers[ri]
		if q != unsafe { nil } && !q.closed && q.topic_name == w.topic_name
			&& q.type_name == w.type_name && q.schema_version == w.schema_version
			&& is_rxo_match_valid(w.qos, q.qos) {
			if q.qos.history == .keep_last {
				for q.samples.len >= q.qos.history_depth || q.samples.len >= q.qos.max_samples {
					mut oldest := q.samples[0]
					oldest.destroy()
					for i := 1; i < q.samples.len; i++ {
						q.samples[i - 1] = q.samples[i]
					}
					unsafe { q.samples.trim(q.samples.len - 1) }
					q.lost++
				}
			}
			q.samples << Sample{
				sequence:            seq
				source_timestamp_ns: source_ns
				reception_mono_ns:   now_mono
				state:               .valid_data
				payload:             clone_bytes(payload)
				owned:               true
			}
			q.last_recv_mono_ns = now_mono
			q.has_recv = true
		}
	}
	return seq
}

// close marks w closed.
pub fn (mut w DataWriter) close() {
	if !w.initialized || w.state == unsafe { nil } || w.state.mtx == unsafe { nil } {
		w.closed = true
		return
	}
	w.state.mtx.lock()
	w.closed = true
	w.state.mtx.unlock()
}

// destroy releases DataWriter handle idempotently under -gc none.
pub fn (mut w DataWriter) destroy() {
	if !w.initialized {
		return
	}
	w.initialized = false
	free_str_only(w.topic_name)
	free_str_only(w.type_name)
	if w.state != unsafe { nil } && w.state.mtx != unsafe { nil } {
		w.state.mtx.lock()
		if w.state.active_children > 0 {
			w.state.active_children--
		}
		w.state.mtx.unlock()
	}
	w = DataWriter{}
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
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil }
		|| r.queue == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dds data reader')
	}
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.queue.closed || r.state.closed {
		return errors.new_literal(err_closed, .closed, 'dds reader or participant is closed')
	}
	if r.queue.samples.len == 0 {
		return Sample{}, false
	}
	out := r.queue.samples[0]
	for i := 1; i < r.queue.samples.len; i++ {
		r.queue.samples[i - 1] = r.queue.samples[i]
	}
	unsafe { r.queue.samples.trim(r.queue.samples.len - 1) }
	return out, true
}

// check_deadline compares current monotonic time against last reception and increments missed_deadlines if overdue.
pub fn (mut r DataReader) check_deadline() !bool {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil }
		|| r.queue == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dds data reader')
	}
	now_mono := r.state.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'dds clock unavailable')
	}
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.queue.closed || r.state.closed {
		return errors.new_literal(err_closed, .closed, 'dds reader or participant is closed')
	}
	if now_mono > r.queue.last_recv_mono_ns
		&& (now_mono - r.queue.last_recv_mono_ns) > r.queue.qos.deadline_ns {
		r.queue.missed_deadlines++
		r.queue.last_recv_mono_ns = now_mono
		return true
	}
	return false
}

// lost_samples returns cumulative samples evicted under .keep_last.
pub fn (mut r DataReader) lost_samples() u64 {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil }
		|| r.queue == unsafe { nil } {
		return 0
	}
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	return r.queue.lost
}

// missed_deadlines returns cumulative deadline misses recorded by check_deadline().
pub fn (mut r DataReader) missed_deadlines() u64 {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil }
		|| r.queue == unsafe { nil } {
		return 0
	}
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	return r.queue.missed_deadlines
}

// buffered returns the number of samples currently queued in r.
pub fn (mut r DataReader) buffered() int {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil }
		|| r.queue == unsafe { nil } {
		return 0
	}
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	return r.queue.samples.len
}

// close marks r closed.
pub fn (mut r DataReader) close() {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil }
		|| r.queue == unsafe { nil } {
		return
	}
	r.state.mtx.lock()
	r.queue.closed = true
	r.state.mtx.unlock()
}

// destroy releases DataReader handle idempotently under -gc none.
pub fn (mut r DataReader) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	if r.state != unsafe { nil } && r.state.mtx != unsafe { nil } {
		r.state.mtx.lock()
		if r.queue != unsafe { nil } {
			r.queue.closed = true
			for i := 0; i < r.state.readers.len; i++ {
				if voidptr(r.state.readers[i]) == voidptr(r.queue) {
					for j := i + 1; j < r.state.readers.len; j++ {
						r.state.readers[j - 1] = r.state.readers[j]
					}
					unsafe { r.state.readers.trim(r.state.readers.len - 1) }
					break
				}
			}
			free_str_only(r.queue.topic_name)
			free_str_only(r.queue.type_name)
			for mut s in r.queue.samples {
				s.destroy()
			}
			if r.queue.samples.cap > 0 {
				unsafe { r.queue.samples.free() }
			}
			unsafe { free(r.queue) }
			r.queue = unsafe { nil }
		}
		if r.state.active_children > 0 {
			r.state.active_children--
		}
		r.state.mtx.unlock()
	}
	r = DataReader{}
}
