module messaging

import base.clock
import base.context as bctx
import base.errors
import observe
import time

fn make_msg_clock() !(clock.ManualClock, observe.ClockRef) {
	mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	clk := observe.manual_clock_ref(mc)!
	return mc, clk
}

fn make_broker_cfg(clk observe.ClockRef, max_queue int, max_inflight int, max_redeliv u32) BrokerConfig {
	return BrokerConfig{
		semantics:      .at_least_once
		ordering:       .per_key_fifo
		limits:         MessagingLimits{
			max_payload_bytes: 256
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      max_inflight
			max_queue_depth:   max_queue
			max_redeliveries:  max_redeliv
			max_dedup_entries: 4
		}
		ack_timeout_ns: 5_000_000
		clock:          clk
	}
}

fn test_messaging_honest_predicates_and_zero_values() {
	assert !guarantees_exactly_once_effects()
	assert !is_durable()
	assert !(DeliveryReceipt{}).is_valid()
	assert (DeliveryReceipt{
		sequence:         1
		delivery_attempt: 1
	}).is_valid()

	if _ := (MessagingLimits{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (BrokerConfig{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut b := new_broker(BrokerConfig{}) {
		b.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_messaging_publish_dedup_scope_and_queue_limit() {
	mut mc, clk := make_msg_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	mut b := new_broker(make_broker_cfg(clk, 2, 2, 2))!
	defer {
		b.destroy()
	}
	mut pub_orders := b.open_publisher('orders.')!
	defer {
		pub_orders.destroy()
	}
	mut sub := b.open_subscription('orders.created', 'c1', 2)!
	defer {
		sub.destroy()
	}
	mut root := bctx.background()

	// Topic scope denied
	if _ := pub_orders.publish(mut root, MessageInput{
		id:    'm0'
		topic: 'billing.paid'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_topic_scope_denied
		errors.destroy_error(err)
	}

	mut p1 := 'payload-1'.bytes()
	defer {
		unsafe { p1.free() }
	}
	seq1 := pub_orders.publish(mut root, MessageInput{
		id:              'm1'
		idempotency_key: 'idem-1'
		topic:           'orders.created'
		payload:         p1
	})!
	assert seq1 == 1

	// Deduplicated publish returns original seq and does not increment queued
	seq1_dup := pub_orders.publish(mut root, MessageInput{
		id:              'm1-dup'
		idempotency_key: 'idem-1'
		topic:           'orders.created'
		payload:         p1
	})!
	assert seq1_dup == seq1

	seq2 := pub_orders.publish(mut root, MessageInput{
		id:    'm2'
		topic: 'orders.created'
	})!
	assert seq2 == 2

	// Queue depth limit (max_queue_depth=2) enforced atomically
	if _ := pub_orders.publish(mut root, MessageInput{
		id:    'm3'
		topic: 'orders.created'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	st := b.stats()
	assert st.unique_published == 2
	assert st.deduplicated == 1
	assert st.queued == 2
	assert st.in_flight == 0

	// Empty receive on another topic returns (Message{}, false)
	mut sub_other := b.open_subscription('orders.other', 'c2', 1)!
	defer {
		sub_other.destroy()
	}
	mut m_empty, ok_empty := sub_other.try_receive(mut root)!
	assert !ok_empty
	m_empty.destroy()

	// Receive and ack both messages
	mut m1, ok1 := sub.try_receive(mut root)!
	assert ok1
	assert m1.id == 'm1'
	assert m1.payload == p1
	assert sub.in_flight() == 1
	sub.ack(m1.receipt)!
	m1.destroy()

	mut m2, ok2 := sub.try_receive(mut root)!
	assert ok2
	assert m2.id == 'm2'
	sub.ack(m2.receipt)!
	m2.destroy()

	st2 := b.stats()
	assert st2.unique_published == 2
	assert st2.queued == 0
	assert st2.in_flight == 0
	assert st2.acked == 2
	assert st2.dead_lettered == 0
}

fn test_messaging_prefetch_nack_expiry_and_stale_receipt() {
	mut mc, clk := make_msg_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	mut b := new_broker(make_broker_cfg(clk, 4, 4, 2))!
	defer {
		b.destroy()
	}
	mut p := b.open_publisher('jobs.')!
	defer {
		p.destroy()
	}
	mut sub := b.open_subscription('jobs.run', 'worker-1', 1)!
	defer {
		sub.destroy()
	}
	mut root := bctx.background()

	_ = p.publish(mut root, MessageInput{
		id:    'j1'
		topic: 'jobs.run'
	})!
	_ = p.publish(mut root, MessageInput{
		id:    'j2'
		topic: 'jobs.run'
	})!

	// Unknown receipt rejected
	if _ := sub.ack(DeliveryReceipt{
		sequence:         999
		delivery_attempt: 1
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_delivery
		errors.destroy_error(err)
	}

	mut msg1, ok1 := sub.try_receive(mut root)!
	assert ok1
	assert msg1.receipt.delivery_attempt == 1
	old_receipt := msg1.receipt
	msg1.destroy()

	// Prefetch=1 blocks second receive while j1 is in flight
	if mut extra, _ := sub.try_receive(mut root) {
		extra.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_inflight_full
		errors.destroy_error(err)
	}

	// Advance monotonic clock past ack_timeout_ns (5_000_000) -> expires j1 back to queued
	mc.advance(6_000_000)!
	expired := sub.redeliver_expired()!
	assert expired == 1
	assert sub.in_flight() == 0

	// Stale receipt from attempt 1 rejected even before redelivery
	if _ := sub.ack(old_receipt) {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_receipt
		errors.destroy_error(err)
	}

	// Receive j1 on attempt 2, then nack(.requeue) -> max_redeliveries=2 reached -> dead-letter!
	mut msg1_a2, ok2 := sub.try_receive(mut root)!
	assert ok2
	assert msg1_a2.id == 'j1'
	assert msg1_a2.receipt.delivery_attempt == 2
	// Stale receipt from attempt 1 must fail without disturbing attempt 2
	if _ := sub.ack(old_receipt) {
		msg1_a2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_stale_receipt
		errors.destroy_error(err)
	}
	assert sub.in_flight() == 1

	sub.nack(msg1_a2.receipt, .requeue)!
	msg1_a2.destroy()

	assert b.dead_letter_count() == 1
	mut dl0 := b.dead_letter_at(0)!
	assert dl0.id == 'j1'
	dl0.destroy()
	if mut bad_dl := b.dead_letter_at(1) {
		bad_dl.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}

	// j2: receive and close subscription -> released back to queued, then close broker
	mut msg2, ok3 := sub.try_receive(mut root)!
	assert ok3
	assert msg2.id == 'j2'
	msg2.destroy()
	sub.close()!
	st := b.stats()
	assert st.queued == 1
	assert st.in_flight == 0
	assert st.dead_lettered == 1

	b.close()
	if _ := p.publish(mut root, MessageInput{
		id:    'j3'
		topic: 'jobs.run'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	// Canceled context rejected before broker check
	mut cancel_ctx, mut cancel_fn := bctx.with_cancel(mut root, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		cancel_fn.close()
		cancel_ctx.destroy()
	}
	cancel_fn.cancel()
	if _ := p.publish(mut cancel_ctx, MessageInput{
		id:    'j4'
		topic: 'jobs.run'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
}

fn test_messaging_at_most_once_no_redelivery() {
	mut mc, clk := make_msg_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	mut b := new_broker(BrokerConfig{
		semantics:      .at_most_once
		ordering:       .none_ordered
		limits:         MessagingLimits{
			max_payload_bytes: 256
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      4
			max_queue_depth:   8
			max_redeliveries:  3
			max_dedup_entries: 4
		}
		ack_timeout_ns: 5_000_000
		clock:          clk
	})!
	defer {
		b.destroy()
	}
	mut p := b.open_publisher('amo.')!
	defer {
		p.destroy()
	}
	mut sub := b.open_subscription('amo.ev', 'c1', 4)!
	defer {
		sub.destroy()
	}
	mut root := bctx.background()
	p.publish(mut root, MessageInput{
		id:    'm1'
		topic: 'amo.ev'
	})!
	p.publish(mut root, MessageInput{
		id:    'm2'
		topic: 'amo.ev'
	})!
	p.publish(mut root, MessageInput{
		id:    'm3'
		topic: 'amo.ev'
	})!

	mut m1, ok1 := sub.try_receive(mut root)!
	assert ok1
	sub.nack(m1.receipt, .requeue)!
	m1.destroy()

	mut m2, ok2 := sub.try_receive(mut root)!
	assert ok2
	mc.advance(10_000_000)!
	expired := sub.redeliver_expired()!
	assert expired == 1
	m2.destroy()

	mut m3, ok3 := sub.try_receive(mut root)!
	assert ok3
	m3.destroy()
	sub.close()!

	// None of m1, m2, m3 should be requeued under .at_most_once
	st := b.stats()
	assert st.queued == 0
	assert st.in_flight == 0
	assert st.dead_lettered == 3
}

fn test_messaging_ordering_total_and_per_key_fifo() {
	mut mc, clk := make_msg_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	mut root := bctx.background()

	// .total_fifo
	mut b_tot := new_broker(BrokerConfig{
		semantics:      .at_least_once
		ordering:       .total_fifo
		limits:         MessagingLimits{
			max_payload_bytes: 256
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      4
			max_queue_depth:   4
			max_redeliveries:  2
			max_dedup_entries: 4
		}
		ack_timeout_ns: 5_000_000
		clock:          clk
	})!
	defer {
		b_tot.destroy()
	}
	mut pt := b_tot.open_publisher('t.')!
	defer {
		pt.destroy()
	}
	mut st_sub := b_tot.open_subscription('t.q', 'c1', 4)!
	defer {
		st_sub.destroy()
	}
	pt.publish(mut root, MessageInput{
		id:    't1'
		topic: 't.q'
	})!
	pt.publish(mut root, MessageInput{
		id:    't2'
		topic: 't.q'
	})!
	mut t1, ok_t1 := st_sub.try_receive(mut root)!
	assert ok_t1
	assert t1.id == 't1'
	_, ok_t2_blocked := st_sub.try_receive(mut root)!
	assert !ok_t2_blocked
	st_sub.ack(t1.receipt)!
	t1.destroy()
	mut t2, ok_t2 := st_sub.try_receive(mut root)!
	assert ok_t2
	assert t2.id == 't2'
	st_sub.ack(t2.receipt)!
	t2.destroy()

	// .per_key_fifo
	mut b_pk := new_broker(make_broker_cfg(clk, 4, 4, 2))!
	defer {
		b_pk.destroy()
	}
	mut pp := b_pk.open_publisher('pk.')!
	defer {
		pp.destroy()
	}
	mut sp := b_pk.open_subscription('pk.q', 'c1', 4)!
	defer {
		sp.destroy()
	}
	pp.publish(mut root, MessageInput{
		id:            'a1'
		topic:         'pk.q'
		partition_key: 'A'
	})!
	pp.publish(mut root, MessageInput{
		id:            'a2'
		topic:         'pk.q'
		partition_key: 'A'
	})!
	pp.publish(mut root, MessageInput{
		id:            'b1'
		topic:         'pk.q'
		partition_key: 'B'
	})!
	mut ma1, oka1 := sp.try_receive(mut root)!
	assert oka1 && ma1.id == 'a1'
	mut mb1, okb1 := sp.try_receive(mut root)!
	assert okb1 && mb1.id == 'b1'
	_, oka2_blocked := sp.try_receive(mut root)!
	assert !oka2_blocked
	sp.ack(ma1.receipt)!
	ma1.destroy()
	sp.ack(mb1.receipt)!
	mb1.destroy()
	mut ma2, oka2 := sp.try_receive(mut root)!
	assert oka2 && ma2.id == 'a2'
	sp.ack(ma2.receipt)!
	ma2.destroy()
}

fn test_messaging_acked_and_dead_letter_compaction() {
	mut mc, clk := make_msg_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	mut b := new_broker(make_broker_cfg(clk, 2, 2, 1))!
	defer {
		b.destroy()
	}
	mut p := b.open_publisher('c.')!
	defer {
		p.destroy()
	}
	mut sub := b.open_subscription('c.q', 'c1', 2)!
	defer {
		sub.destroy()
	}
	mut root := bctx.background()
	ack_ids := ['ack-0', 'ack-1', 'ack-2', 'ack-3', 'ack-4']
	defer {
		unsafe { (&array(&ack_ids)).free() }
	}
	for id in ack_ids {
		p.publish(mut root, MessageInput{
			id:    id
			topic: 'c.q'
		})!
		mut m, ok := sub.try_receive(mut root)!
		assert ok
		sub.ack(m.receipt)!
		m.destroy()
	}
	assert b.state.entries.len == 0
	assert b.stats().acked == 5

	dl_ids := ['dl-0', 'dl-1', 'dl-2', 'dl-3']
	defer {
		unsafe { (&array(&dl_ids)).free() }
	}
	for id in dl_ids {
		p.publish(mut root, MessageInput{
			id:    id
			topic: 'c.q'
		})!
		mut m, ok := sub.try_receive(mut root)!
		assert ok
		sub.nack(m.receipt, .dead_letter)!
		m.destroy()
	}
	assert b.dead_letter_count() == 4
	assert b.state.entries.len <= 2
}

struct MsgPubWorkerArgs {
mut:
	pub_ptr &Publisher = unsafe { nil }
	broker  &Broker    = unsafe { nil }
	iters   int
	ok      bool
}

fn msg_pub_worker(args &MsgPubWorkerArgs) {
	mut a := unsafe { args }
	mut root := bctx.background()
	mut payload := [u8(1), 2, 3]
	defer {
		unsafe { payload.free() }
	}
	for i := 0; i < a.iters; i++ {
		_ = a.pub_ptr.publish(mut root, MessageInput{
			id:      'm'
			topic:   'conc.ev'
			payload: payload
		}) or {
			errors.destroy_error(err)
			return
		}
		_ = a.broker.stats()
		_ = a.broker.dead_letter_count()
	}
	a.ok = true
}

struct MsgSubWorkerArgs {
mut:
	sub_ptr  &Subscription = unsafe { nil }
	expected int
	acked    int
	ok       bool
}

fn msg_sub_worker(args &MsgSubWorkerArgs) {
	mut a := unsafe { args }
	mut root := bctx.background()
	mut last_progress := time.sys_mono_now()
	for a.acked < a.expected {
		mut msg, has := a.sub_ptr.try_receive(mut root) or {
			errors.destroy_error(err)
			return
		}
		if has {
			a.sub_ptr.ack(msg.receipt) or {
				msg.destroy()
				errors.destroy_error(err)
				return
			}
			msg.destroy()
			a.acked++
			last_progress = time.sys_mono_now()
		} else {
			now := time.sys_mono_now()
			if now >= last_progress && (now - last_progress) >= u64(5_000_000_000) {
				return
			}
			time.sleep(100 * time.microsecond)
		}
	}
	a.ok = true
}

fn test_messaging_concurrent_publish_consume_and_stats_tsan() ! {
	mut mc, clk := make_msg_clock()!
	defer {
		mc.destroy()
	}
	mut broker := &Broker{}
	broker_val := new_broker(BrokerConfig{
		semantics:      .at_least_once
		ordering:       .per_key_fifo
		limits:         MessagingLimits{
			max_payload_bytes: 64
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      8
			max_queue_depth:   64
			max_redeliveries:  2
			max_dedup_entries: 8
		}
		ack_timeout_ns: 5_000_000
		clock:          clk
	}) or {
		unsafe { free(broker) }
		return err
	}
	unsafe {
		*broker = broker_val
	}
	defer {
		broker.destroy()
		unsafe { free(broker) }
	}
	mut p1 := &Publisher{}
	p1_val := broker.open_publisher('conc.') or {
		unsafe { free(p1) }
		return err
	}
	unsafe {
		*p1 = p1_val
	}
	defer {
		p1.destroy()
		unsafe { free(p1) }
	}
	mut p2 := &Publisher{}
	p2_val := broker.open_publisher('conc.') or {
		unsafe { free(p2) }
		return err
	}
	unsafe {
		*p2 = p2_val
	}
	defer {
		p2.destroy()
		unsafe { free(p2) }
	}
	mut sub := &Subscription{}
	sub_val := broker.open_subscription('conc.ev', 'c-conc', 8) or {
		unsafe { free(sub) }
		return err
	}
	unsafe {
		*sub = sub_val
	}
	defer {
		sub.destroy()
		unsafe { free(sub) }
	}

	mut pw1 := &MsgPubWorkerArgs{
		pub_ptr: p1
		broker:  broker
		iters:   16
	}
	mut pw2 := &MsgPubWorkerArgs{
		pub_ptr: p2
		broker:  broker
		iters:   16
	}
	mut sw := &MsgSubWorkerArgs{
		sub_ptr:  sub
		expected: 32
	}
	defer {
		unsafe {
			free(pw1)
			free(pw2)
			free(sw)
		}
	}
	tp1 := spawn msg_pub_worker(pw1)
	tp2 := spawn msg_pub_worker(pw2)
	ts := spawn msg_sub_worker(sw)
	tp1.wait()
	tp2.wait()
	ts.wait()

	assert pw1.ok && pw2.ok && sw.ok
	assert sw.acked == 32
	st := broker.stats()
	assert st.unique_published == 32
	assert st.acked == 32
	assert st.queued == 0
	assert st.in_flight == 0
}
