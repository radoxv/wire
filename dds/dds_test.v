module dds

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import observe
import time
import wire.messaging

fn make_test_schema() !schema.Schema {
	fields := [
		schema.FieldSpec{
			id:          1
			name:        'value'
			kind:        .i64_t
			requirement: .required
		},
	]
	defer {
		unsafe { (&array(&fields)).free() }
	}
	return schema.new_schema('TelemetryPoint', schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}, fields, schema.SchemaLimits{
		max_fields:     8
		max_name_bytes: 32
	})
}

fn test_qos_and_rxo_and_durability_flags() ! {
	assert !is_durable()
	assert ReliabilityKind.unset.delivery_semantics() == messaging.DeliverySemantics.unset
	assert ReliabilityKind.best_effort.delivery_semantics() == messaging.DeliverySemantics.at_most_once
	assert ReliabilityKind.reliable.delivery_semantics() == messaging.DeliverySemantics.at_least_once

	// Zero-value Qos rejected
	if _ := (Qos{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// keep_last with history_depth > max_samples rejected
	bad_kl := Qos{
		reliability:   .reliable
		durability:    .volatile
		history:       .keep_last
		history_depth: 5
		deadline_ns:   1_000_000
		max_samples:   3
	}
	if _ := bad_kl.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	offered := Qos{
		reliability:   .reliable
		durability:    .transient_local
		history:       .keep_last
		history_depth: 2
		deadline_ns:   10_000_000
		max_samples:   4
	}
	requested := Qos{
		reliability:   .best_effort
		durability:    .volatile
		history:       .keep_last
		history_depth: 2
		deadline_ns:   20_000_000
		max_samples:   4
	}
	assert is_rxo_compatible(offered, requested)!
	assert !is_rxo_compatible(requested, offered)!
}

fn test_participant_topics_writers_readers_and_eviction() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	run_participant_errors_test(clk)
	run_participant_eviction_test(mut mc, clk)
}

fn run_participant_errors_test(clk observe.ClockRef) {
	mut p := new_participant(ParticipantConfig{
		domain_id:   0
		max_topics:  2
		max_readers: 3
		clock:       clk
	}) or {
		panic(err)
	}

	mut p_other := new_participant(ParticipantConfig{
		domain_id:   7
		max_topics:  2
		max_readers: 2
		clock:       clk
	}) or {
		panic(err)
	}

	mut sc := make_test_schema() or {
		panic(err)
	}

	// Persistent durability rejected on in-memory participant
	if mut bad_t := p.create_topic(TopicSpec{
		name:              'rt/bad'
		type_name:         'TelemetryPoint'
		qos:               Qos{
			reliability:   .reliable
			durability:    .persistent
			history:       .keep_last
			history_depth: 1
			deadline_ns:   1_000_000
			max_samples:   2
		}
		max_payload_bytes: 64
	}, &sc)
	{
		bad_t.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_durability
		errors.destroy_error(err)
	}

	topic_qos := Qos{
		reliability:   .reliable
		durability:    .transient_local
		history:       .keep_last
		history_depth: 2
		deadline_ns:   10_000_000
		max_samples:   2
	}
	mut topic := p.create_topic(TopicSpec{
		name:              'rt/chatter'
		type_name:         'TelemetryPoint'
		qos:               topic_qos
		max_payload_bytes: 32
	}, &sc) or {
		panic(err)
	}

	// Conflicting same-name topic rejected
	if mut dup_bad := p.create_topic(TopicSpec{
		name:              'rt/chatter'
		type_name:         'OtherType'
		qos:               topic_qos
		max_payload_bytes: 32
	}, &sc)
	{
		dup_bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_topic_conflict
		errors.destroy_error(err)
	}

	// Domain mismatch rejected
	if mut bad_w := p_other.open_writer(&topic, topic_qos) {
		bad_w.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_domain_mismatch
		errors.destroy_error(err)
	}

	// RxO incompatible reliability rejected
	if mut bad_w2 := p.open_writer(&topic, Qos{
		reliability:   .best_effort
		durability:    .transient_local
		history:       .keep_last
		history_depth: 2
		deadline_ns:   10_000_000
		max_samples:   2
	})
	{
		bad_w2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_qos_incompatible
		errors.destroy_error(err)
	}

	topic.destroy()
	sc.destroy()
	p_other.destroy()
	p.destroy()
}

fn run_participant_eviction_test(mut mc clock.ManualClock, clk observe.ClockRef) {
	mut p := new_participant(ParticipantConfig{
		domain_id:   0
		max_topics:  2
		max_readers: 3
		clock:       clk
	}) or {
		panic(err)
	}
	mut sc := make_test_schema() or {
		panic(err)
	}
	topic_qos := Qos{
		reliability:   .reliable
		durability:    .transient_local
		history:       .keep_last
		history_depth: 2
		deadline_ns:   10_000_000
		max_samples:   2
	}
	mut topic := p.create_topic(TopicSpec{
		name:              'rt/chatter'
		type_name:         'TelemetryPoint'
		qos:               topic_qos
		max_payload_bytes: 32
	}, &sc) or {
		panic(err)
	}

	mut w := p.open_writer(&topic, topic_qos) or {
		panic(err)
	}

	mut r_kl := p.open_reader(&topic, Qos{
		reliability:   .reliable
		durability:    .volatile
		history:       .keep_last
		history_depth: 2
		deadline_ns:   10_000_000
		max_samples:   2
	}) or {
		panic(err)
	}

	mut r_ka := p.open_reader(&topic, Qos{
		reliability: .reliable
		durability:  .volatile
		history:     .keep_all
		deadline_ns: 10_000_000
		max_samples: 2
	}) or {
		panic(err)
	}

	mut root := bctx.background()
	run_eviction_ops(mut mc, mut root, mut w, mut r_kl, mut r_ka)

	w.close()
	r_kl.close()
	r_ka.close()
	w.destroy()
	r_kl.destroy()
	r_ka.destroy()
	topic.destroy()
	sc.destroy()
	p.close()
	p.destroy()
	p.destroy()
}

fn run_eviction_ops(mut mc clock.ManualClock, mut root bctx.Context, mut w DataWriter, mut r_kl DataReader, mut r_ka DataReader) {
	mut p1 := [u8(1)]
	mut p2 := [u8(2)]
	mut p3 := [u8(3)]

	_ = w.write(mut root, p1) or {
		panic(err)
	}
	_ = w.write(mut root, p2) or {
		panic(err)
	}
	assert r_kl.buffered() == 2
	assert r_ka.buffered() == 2

	// 3rd write must fail atomically because r_ka is keep_all and full!
	// Neither r_kl nor r_ka should be mutated.
	if _ := w.write(mut root, p3) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert r_kl.buffered() == 2
	assert r_kl.lost_samples() == 0
	assert r_ka.buffered() == 2

	// Drain r_ka so subsequent write succeeds and triggers keep_last eviction on r_kl
	mut s_ka1, ok1 := r_ka.take() or {
		panic(err)
	}
	assert ok1 && s_ka1.sequence == 1
	s_ka1.destroy()
	mut s_ka2, ok2 := r_ka.take() or {
		panic(err)
	}
	assert ok2 && s_ka2.sequence == 2
	s_ka2.destroy()
	_, ok_empty := r_ka.take() or {
		panic(err)
	}
	assert !ok_empty

	_ = w.write(mut root, p3) or {
		panic(err)
	}
	assert r_kl.buffered() == 2
	assert r_kl.lost_samples() == 1

	mut s_kl1, ok_kl1 := r_kl.take() or {
		panic(err)
	}
	assert ok_kl1 && s_kl1.sequence == 2 && s_kl1.is_valid_data()
	s_kl1.destroy()
	mut s_kl2, ok_kl2 := r_kl.take() or {
		panic(err)
	}
	assert ok_kl2 && s_kl2.sequence == 3
	s_kl2.destroy()

	// Deadline tracking
	dl1 := r_kl.check_deadline() or {
		panic(err)
	}
	assert !dl1
	mc.advance(15 * time.millisecond) or {
		panic(err)
	}
	dl2 := r_kl.check_deadline() or {
		panic(err)
	}
	assert dl2
	assert r_kl.missed_deadlines() == 1
	// Immediate re-poll within the same period must not inflate missed_deadlines.
	dl3 := r_kl.check_deadline() or {
		panic(err)
	}
	assert !dl3
	assert r_kl.missed_deadlines() == 1

	unsafe {
		p1.free()
		p2.free()
		p3.free()
	}
}

fn test_dds_reader_churn_reclaims_slots() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	max_readers := 3
	mut p := new_participant(ParticipantConfig{
		domain_id:   0
		max_topics:  2
		max_readers: max_readers
		clock:       clk
	})!
	defer {
		p.destroy()
	}
	mut sc := make_test_schema()!
	defer {
		sc.destroy()
	}
	topic_qos := Qos{
		reliability:   .reliable
		durability:    .volatile
		history:       .keep_last
		history_depth: 2
		deadline_ns:   10_000_000
		max_samples:   2
	}
	mut topic := p.create_topic(TopicSpec{
		name:              'rt/churn'
		type_name:         'TelemetryPoint'
		qos:               topic_qos
		max_payload_bytes: 32
	}, &sc)!
	defer {
		topic.destroy()
	}

	mut w := p.open_writer(&topic, topic_qos)!
	defer {
		w.destroy()
	}
	mut root := bctx.background()
	mut payload := [u8(7)]
	defer {
		unsafe { payload.free() }
	}

	for i := 0; i < max_readers + 3; i++ {
		mut r := p.open_reader(&topic, topic_qos)!
		_ = w.write(mut root, payload)!
		mut s, ok := r.take()!
		assert ok
		s.destroy()
		r.destroy()
		r.destroy()
	}
}
