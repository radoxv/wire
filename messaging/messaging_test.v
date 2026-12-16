module messaging

import base.clock
import base.context as bctx
import base.errors
import observe
import sync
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

fn make_unit_router_cfg() RouterConfig {
	return RouterConfig{
		hash_version:      .siphash_2_4_v1
		max_nodes:         8
		max_node_id_bytes: 32
		max_key_bytes:     64
		max_inflight_keys: 16
	}
}

fn test_rendezvous_router_fail_closed_and_error_atomicity() ! {
	assert !(RouteTarget{}).is_valid()
	assert !(RouteLease{}).is_valid()
	assert (RouteTarget{
		node_index: 0
		epoch:      1
		weight:     1
	}).is_valid()
	assert (RouteLease{
		lease_id:   1
		node_index: 0
		epoch:      1
		weight:     1
	}).is_valid()
	assert !(RouteLease{
		lease_id:   0
		node_index: 0
		epoch:      1
		weight:     1
	}).is_valid()

	// Zero RouterConfig fails closed
	if _ := (RouterConfig{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	cfg := make_unit_router_cfg()

	// Empty topology fails closed
	empty_nodes := []RouterNode{}
	if mut r := new_rendezvous_router(cfg, empty_nodes) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_router_empty
		errors.destroy_error(err)
	}

	// Zero weight fails closed
	bad_weight := [RouterNode{
		id:     'c1'
		weight: 0
	}]
	defer {
		unsafe { (&array(&bad_weight)).free() }
	}
	if mut r := new_rendezvous_router(cfg, bad_weight) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Duplicate node ID fails closed
	dup_nodes := [
		RouterNode{
			id:     'c1'
			weight: 1
		},
		RouterNode{
			id:     'c1'
			weight: 2
		},
	]
	defer {
		unsafe { (&array(&dup_nodes)).free() }
	}
	if mut r := new_rendezvous_router(cfg, dup_nodes) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_node
		errors.destroy_error(err)
	}

	// Control byte in node ID fails closed
	ctrl_nodes := [RouterNode{
		id:     'bad\nid'
		weight: 1
	}]
	defer {
		unsafe { (&array(&ctrl_nodes)).free() }
	}
	if mut r := new_rendezvous_router(cfg, ctrl_nodes) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Valid single-node router
	one_node := [RouterNode{
		id:     'worker-alpha'
		weight: 5
	}]
	defer {
		unsafe { (&array(&one_node)).free() }
	}
	mut r := new_rendezvous_router(cfg, one_node)!
	defer {
		r.destroy()
	}
	assert r.node_weight('worker-alpha')! == u64(5)
	if _ := r.node_weight('missing') {
		assert false
	} else {
		assert errors.code_of(err) == err_node_not_found
		errors.destroy_error(err)
	}

	// Removing last remaining node fails closed with err_router_empty
	if _ := r.remove_node('worker-alpha') {
		assert false
	} else {
		assert errors.code_of(err) == err_router_empty
		errors.destroy_error(err)
	}

	// route_into with undersized buffer fails closed and preserves every byte of dst
	mut small_dst := []u8{len: 4, init: u8(0xaa)}
	defer {
		unsafe { small_dst.free() }
	}
	if _ := r.route_into('k1', mut small_dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small_dst {
		assert b == u8(0xaa)
	}

	// node_id_into epoch check, out-of-bounds, and small-buffer error atomicity
	if _ := r.node_id_into(99, 0, mut small_dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_receipt
		errors.destroy_error(err)
	}
	if _ := r.node_id_into(1, 1, mut small_dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	if _ := r.node_id_into(1, 0, mut small_dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small_dst {
		assert b == u8(0xaa)
	}

	// Valid route_into and node_id_into succeed
	mut ok_dst := []u8{len: 32}
	defer {
		unsafe { ok_dst.free() }
	}
	n := r.route_into('k1', mut ok_dst)!
	assert n == 'worker-alpha'.len
	n_id := r.node_id_into(1, 0, mut ok_dst)!
	assert n_id == 'worker-alpha'.len

	// Idempotent destroy and fail-closed post-destroy
	r.destroy()
	r.destroy()
	if _ := r.route('k1') {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn make_test_key(i int) string {
	return 'key-${i}'
}

fn find_key_for_node(mut r RendezvousRouter, target_idx int, start int) !string {
	for i := start; i < start + 10000; i++ {
		k := make_test_key(i)
		t := r.route(k)!
		if t.node_index == target_idx {
			return k
		}
		unsafe { k.free() }
	}
	return errors.new_literal(err_node_not_found, .not_found, 'no key found for target')
}

fn test_rendezvous_router_epoch_drain_fifo_fence() ! {
	cfg := make_unit_router_cfg()
	nodes0 := [
		RouterNode{
			id:     'c0'
			weight: 1
		},
		RouterNode{
			id:     'c1'
			weight: 2
		},
		RouterNode{
			id:     'c2'
			weight: 4
		},
	]
	defer {
		unsafe { (&array(&nodes0)).free() }
	}
	mut r := new_rendezvous_router(cfg, nodes0)!
	defer {
		r.destroy()
	}

	// Pick k_mig owned by c2 and k_stay owned by c1 at epoch 1
	k_mig := find_key_for_node(mut r, 2, 0)!
	defer {
		unsafe { k_mig.free() }
	}
	k_stay := find_key_for_node(mut r, 1, 0)!
	defer {
		unsafe { k_stay.free() }
	}

	// Wrong owner rejected with err_route_mismatch
	if _ := r.acquire_key(k_mig, 'c0') {
		assert false
	} else {
		assert errors.code_of(err) == err_route_mismatch
		errors.destroy_error(err)
	}

	// ABA protection: acquire #1 -> release #1 -> re-acquire #2 in same epoch 1 -> rebalance;
	// a delayed duplicate release of lease #1 MUST be rejected with err_stale_receipt!
	lease_aba1 := r.acquire_key(k_mig, 'c2')!
	assert lease_aba1.epoch == 1 && lease_aba1.lease_id == 1
	r.release_key(k_mig, 'c2', lease_aba1)!

	lease_mig := r.acquire_key(k_mig, 'c2')!
	assert lease_mig.epoch == 1 && lease_mig.lease_id == 2
	lease_stay := r.acquire_key(k_stay, 'c1')!
	assert lease_stay.epoch == 1 && lease_stay.lease_id == 3
	assert r.inflight_count() == 2

	// Same owner concurrent second acquire on same key rejected by per-key FIFO fence
	if _ := r.acquire_key(k_mig, 'c2') {
		assert false
	} else {
		assert errors.code_of(err) == err_inflight_full
		errors.destroy_error(err)
	}

	// Remove c2 -> epoch 2 enters .draining (k_mig migrated to c0 or c1; k_stay stays on c1!)
	st := r.remove_node('c2')!
	assert st.epoch == 2
	assert st.prev_epoch == 1
	assert st.phase == .draining
	assert st.draining_inflight == 1

	// Stale epoch on node_id_into rejected after rebalance
	mut new_owner_buf := []u8{len: 32}
	defer {
		unsafe { new_owner_buf.free() }
	}
	if _ := r.node_id_into(1, 0, mut new_owner_buf) {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_receipt
		errors.destroy_error(err)
	}
	nlen := r.route_into(k_mig, mut new_owner_buf)!
	new_owner := new_owner_buf[..nlen].bytestr()
	defer {
		unsafe { new_owner.free() }
	}
	assert new_owner != 'c2'

	// Delayed ABA release of lease_aba1 (same key, same consumer, same epoch=1, older lease_id!)
	// MUST fail closed with err_stale_receipt and keep lease_mig intact!
	if _ := r.release_key(k_mig, 'c2', lease_aba1) {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_receipt
		errors.destroy_error(err)
	}
	assert r.status().phase == .draining && r.status().draining_inflight == 1

	// Old owner c2 is immediately fenced from new acquires of k_mig
	if _ := r.acquire_key(k_mig, 'c2') {
		assert false
	} else {
		assert errors.code_of(err) == err_route_mismatch
		errors.destroy_error(err)
	}

	// New owner is strictly fenced by err_key_draining while c2 still holds k_mig
	if _ := r.acquire_key(k_mig, new_owner) {
		assert false
	} else {
		assert errors.code_of(err) == err_key_draining
		errors.destroy_error(err)
	}

	// Overlapping rebalance rejected while draining (state untouched)
	if _ := r.set_weight('c0', 3) {
		assert false
	} else {
		assert errors.code_of(err) == err_rebalance_in_progress
		errors.destroy_error(err)
	}
	assert r.status().epoch == 2

	// Stale/wrong release rejected without dropping c2's lease
	bad_epoch_lease := RouteLease{
		lease_id:   lease_mig.lease_id
		node_index: lease_mig.node_index
		epoch:      2
		weight:     lease_mig.weight
	}
	if _ := r.release_key(k_mig, 'c2', bad_epoch_lease) {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_receipt
		errors.destroy_error(err)
	}
	if _ := r.release_key(k_mig, new_owner, lease_mig) {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_receipt
		errors.destroy_error(err)
	}

	// Old owner releases exact lease_mig -> transition completes cleanly to .stable!
	r.release_key(k_mig, 'c2', lease_mig)!
	st2 := r.status()
	assert st2.epoch == 2 && st2.prev_epoch == 0 && st2.phase == .stable
		&& st2.draining_inflight == 0

	// New owner can now acquire k_mig at epoch 2!
	lease_mig2 := r.acquire_key(k_mig, new_owner)!
	assert lease_mig2.epoch == 2
	r.release_key(k_mig, new_owner, lease_mig2)!

	// Multi-epoch uninterrupted lease + dead-consumer revocation recovery:
	// k_stay is STILL held by c1 from epoch 1; remove c1 at epoch 3 -> .draining;
	// revoke_consumer_leases('c1') recovers cleanly from a dead node and unblocks c0!
	st3 := r.remove_node('c1')!
	assert st3.epoch == 3 && st3.phase == .draining && st3.draining_inflight == 1
	if _ := r.acquire_key(k_stay, 'c0') {
		assert false
	} else {
		assert errors.code_of(err) == err_key_draining
		errors.destroy_error(err)
	}
	revoked := r.revoke_consumer_leases('c1')!
	assert revoked == 1
	assert r.status().phase == .stable && r.status().draining_inflight == 0
	// Resurrected c1 attempting stale release fails closed
	if _ := r.release_key(k_stay, 'c1', lease_stay) {
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_delivery
		errors.destroy_error(err)
	}
	lease_stay3 := r.acquire_key(k_stay, 'c0')!
	assert lease_stay3.epoch == 3
	r.release_key(k_stay, 'c0', lease_stay3)!
	assert r.inflight_count() == 0
}

fn test_broker_routed_rebalance_ack_nack_expiry_close() ! {
	mut mc, clk := make_msg_clock()!
	defer {
		mc.destroy()
	}
	mut b := new_broker(make_broker_cfg(clk, 16, 8, 3))!
	defer {
		b.destroy()
	}
	rcfg := make_unit_router_cfg()
	topo_ab := [
		RouterNode{
			id:     'cA'
			weight: 2
		},
		RouterNode{
			id:     'cB'
			weight: 2
		},
	]
	topo_b_only := [
		RouterNode{
			id:     'cB'
			weight: 4
		},
	]
	topo_a_only := [
		RouterNode{
			id:     'cA'
			weight: 4
		},
	]
	defer {
		unsafe {
			(&array(&topo_ab)).free()
			(&array(&topo_b_only)).free()
			(&array(&topo_a_only)).free()
		}
	}

	assert !b.routing_status().enabled
	// Reject router config allowing node IDs exceeding broker max_id_bytes
	bad_node_cap := RouterConfig{
		hash_version:      .siphash_2_4_v1
		max_nodes:         8
		max_node_id_bytes: 128
		max_key_bytes:     64
		max_inflight_keys: 16
	}
	if _ := b.enable_rendezvous_routing(bad_node_cap, topo_a_only) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	st0 := b.enable_rendezvous_routing(rcfg, topo_a_only)!
	assert st0.enabled && st0.epoch == 1 && st0.phase == .stable

	// Double enable rejected
	if _ := b.enable_rendezvous_routing(rcfg, topo_a_only) {
		assert false
	} else {
		assert errors.code_of(err) == err_rebalance_in_progress
		errors.destroy_error(err)
	}

	// route_key_into error atomicity
	mut tiny := []u8{len: 1, init: u8(0x55)}
	defer {
		unsafe { tiny.free() }
	}
	if _ := b.route_key_into('order-1', mut tiny) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	assert tiny[0] == u8(0x55)

	mut p := b.open_publisher('routed.')!
	defer {
		p.destroy()
	}
	mut sub_a := b.open_subscription('routed.ev', 'cA', 4)!
	defer {
		sub_a.destroy()
	}
	mut sub_b := b.open_subscription('routed.ev', 'cB', 4)!
	defer {
		sub_b.destroy()
	}
	mut root := bctx.background()

	// Path 1: Rebalance while m1 in flight on cA; drain via NACK(.requeue) -> cB gets m1 BEFORE m2!
	_ = p.publish(mut root, MessageInput{
		id:            'm1'
		topic:         'routed.ev'
		partition_key: 'K1'
	})!
	_ = p.publish(mut root, MessageInput{
		id:            'm2'
		topic:         'routed.ev'
		partition_key: 'K1'
	})!
	mut m1_a, got1 := sub_a.try_receive(mut root)!
	assert got1 && m1_a.id == 'm1'

	st_dr := b.rebalance_routing(topo_b_only)!
	assert st_dr.epoch == 2 && st_dr.phase == .draining && st_dr.draining_inflight == 1

	// Neither cA nor cB may receive m2 while m1 is draining on cA!
	_, got_a_blocked := sub_a.try_receive(mut root)!
	assert !got_a_blocked
	_, got_b_blocked := sub_b.try_receive(mut root)!
	assert !got_b_blocked

	// cA NACKs m1 -> requeued and drain completes -> cB receives m1 (attempt 2) BEFORE m2!
	sub_a.nack(m1_a.receipt, .requeue)!
	m1_a.destroy()
	assert b.routing_status().phase == .stable

	mut m1_b, got_m1b := sub_b.try_receive(mut root)!
	assert got_m1b && m1_b.id == 'm1' && m1_b.receipt.delivery_attempt == 2
	// While cB holds m1, m2 stays blocked under per_key_fifo
	_, got_m2_wait := sub_b.try_receive(mut root)!
	assert !got_m2_wait
	sub_b.ack(m1_b.receipt)!
	m1_b.destroy()
	mut m2_b, got_m2b := sub_b.try_receive(mut root)!
	assert got_m2b && m2_b.id == 'm2'
	sub_b.ack(m2_b.receipt)!
	m2_b.destroy()

	// Path 2: Drain via monotonic expiry (redeliver_expired)
	_ = p.publish(mut root, MessageInput{
		id:            'm3'
		topic:         'routed.ev'
		partition_key: 'K2'
	})!
	_ = p.publish(mut root, MessageInput{
		id:            'm4'
		topic:         'routed.ev'
		partition_key: 'K2'
	})!
	mut m3_b, got3 := sub_b.try_receive(mut root)!
	assert got3 && m3_b.id == 'm3'
	m3_b.destroy()

	st_exp := b.rebalance_routing(topo_a_only)!
	assert st_exp.epoch == 3 && st_exp.phase == .draining && st_exp.draining_inflight == 1
	_, got_a_wait := sub_a.try_receive(mut root)!
	assert !got_a_wait

	mc.advance(6_000_000)!
	assert sub_b.redeliver_expired()! == 1
	assert b.routing_status().phase == .stable

	mut m3_a, got3a := sub_a.try_receive(mut root)!
	assert got3a && m3_a.id == 'm3' && m3_a.receipt.delivery_attempt == 2
	sub_a.ack(m3_a.receipt)!
	m3_a.destroy()
	mut m4_a, got4a := sub_a.try_receive(mut root)!
	assert got4a && m4_a.id == 'm4'
	sub_a.ack(m4_a.receipt)!
	m4_a.destroy()

	// Path 3: Drain via subscription close() + empty partition_key fallback to message id
	_ = p.publish(mut root, MessageInput{
		id:    'm5-noid'
		topic: 'routed.ev'
	})!
	mut m5_a, got5 := sub_a.try_receive(mut root)!
	assert got5 && m5_a.id == 'm5-noid'
	m5_a.destroy()
	st_cls := b.rebalance_routing(topo_b_only)!
	assert st_cls.epoch == 4 && st_cls.phase == .draining && st_cls.draining_inflight == 1
	sub_a.close()!
	assert b.routing_status().phase == .stable
	mut m5_b, got5b := sub_b.try_receive(mut root)!
	assert got5b && m5_b.id == 'm5-noid' && m5_b.receipt.delivery_attempt == 2
	sub_b.ack(m5_b.receipt)!
	m5_b.destroy()

	// Path 4: Same-owner per_key_fifo blocks empty-partition_key id colliding with explicit partition_key
	_ = p.publish(mut root, MessageInput{
		id:    'collide-k'
		topic: 'routed.ev'
	})!
	_ = p.publish(mut root, MessageInput{
		id:            'm7'
		topic:         'routed.ev'
		partition_key: 'collide-k'
	})!
	mut mc1, got_mc1 := sub_b.try_receive(mut root)!
	assert got_mc1 && mc1.id == 'collide-k'
	_, got_mc2_blk := sub_b.try_receive(mut root)!
	assert !got_mc2_blk
	sub_b.ack(mc1.receipt)!
	mc1.destroy()
	mut mc2, got_mc2 := sub_b.try_receive(mut root)!
	assert got_mc2 && mc2.id == 'm7'
	sub_b.ack(mc2.receipt)!
	mc2.destroy()

	// Final conservation check
	bs := b.stats()
	assert bs.unique_published == 7 && bs.acked == 7 && bs.queued == 0 && bs.in_flight == 0
}

fn test_broker_routed_total_fifo_and_none_ordered_migration_fence() ! {
	mut mc, clk := make_msg_clock()!
	defer {
		mc.destroy()
	}
	mut root := bctx.background()
	rcfg := make_unit_router_cfg()

	// 1. Routed .total_fifo MUST NOT skip past the head queued message assigned to another consumer!
	mut b_tot := new_broker(BrokerConfig{
		semantics:      .at_least_once
		ordering:       .total_fifo
		limits:         MessagingLimits{
			max_payload_bytes: 64
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      8
			max_queue_depth:   8
			max_redeliveries:  2
			max_dedup_entries: 8
		}
		ack_timeout_ns: 5_000_000
		clock:          clk
	})!
	defer {
		b_tot.destroy()
	}
	nodes_4 := [
		RouterNode{
			id:     'c0'
			weight: 1
		},
		RouterNode{
			id:     'c1'
			weight: 2
		},
		RouterNode{
			id:     'c2'
			weight: 4
		},
		RouterNode{
			id:     'c3'
			weight: 8
		},
	]
	defer {
		unsafe { (&array(&nodes_4)).free() }
	}
	_ = b_tot.enable_rendezvous_routing(rcfg, nodes_4)!
	mut pt := b_tot.open_publisher('tot.')!
	defer {
		pt.destroy()
	}
	// KAT: 'order-42' -> c1, 'order-0' -> c3
	mut sub_c1 := b_tot.open_subscription('tot.q', 'c1', 4)!
	defer {
		sub_c1.destroy()
	}
	mut sub_c3 := b_tot.open_subscription('tot.q', 'c3', 4)!
	defer {
		sub_c3.destroy()
	}
	_ = pt.publish(mut root, MessageInput{
		id:            'seq1'
		topic:         'tot.q'
		partition_key: 'order-42'
	})!
	_ = pt.publish(mut root, MessageInput{
		id:            'seq2'
		topic:         'tot.q'
		partition_key: 'order-0'
	})!
	// c3 MUST NOT receive seq2 while seq1 (routed to c1) is still queued at topic head!
	_, c3_skipped := sub_c3.try_receive(mut root)!
	assert !c3_skipped
	mut m_t1, got_t1 := sub_c1.try_receive(mut root)!
	assert got_t1 && m_t1.id == 'seq1'
	_, c3_while_inflight := sub_c3.try_receive(mut root)!
	assert !c3_while_inflight
	sub_c1.ack(m_t1.receipt)!
	m_t1.destroy()
	mut m_t2, got_t2 := sub_c3.try_receive(mut root)!
	assert got_t2 && m_t2.id == 'seq2'
	sub_c3.ack(m_t2.receipt)!
	m_t2.destroy()

	// 2. Routed .none_ordered STILL enforces the dual-owner migration fence across rebalance!
	mut b_no := new_broker(BrokerConfig{
		semantics:      .at_least_once
		ordering:       .none_ordered
		limits:         MessagingLimits{
			max_payload_bytes: 64
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      8
			max_queue_depth:   8
			max_redeliveries:  2
			max_dedup_entries: 8
		}
		ack_timeout_ns: 5_000_000
		clock:          clk
	})!
	defer {
		b_no.destroy()
	}
	t_a := [RouterNode{
		id:     'cA'
		weight: 2
	}]
	t_b := [RouterNode{
		id:     'cB'
		weight: 2
	}]
	defer {
		unsafe {
			(&array(&t_a)).free()
			(&array(&t_b)).free()
		}
	}
	_ = b_no.enable_rendezvous_routing(rcfg, t_a)!
	mut pn := b_no.open_publisher('no.')!
	defer {
		pn.destroy()
	}
	mut sa := b_no.open_subscription('no.q', 'cA', 4)!
	defer {
		sa.destroy()
	}
	mut sb := b_no.open_subscription('no.q', 'cB', 4)!
	defer {
		sb.destroy()
	}
	_ = pn.publish(mut root, MessageInput{
		id:            'n1'
		topic:         'no.q'
		partition_key: 'K'
	})!
	_ = pn.publish(mut root, MessageInput{
		id:            'n2'
		topic:         'no.q'
		partition_key: 'K'
	})!
	mut mn1, got_n1 := sa.try_receive(mut root)!
	assert got_n1
	st_no := b_no.rebalance_routing(t_b)!
	assert st_no.phase == .draining && st_no.draining_inflight == 1
	// Even under .none_ordered, cB is strictly fenced from K while cA holds n1 in flight!
	_, sb_dual := sb.try_receive(mut root)!
	assert !sb_dual
	sa.ack(mn1.receipt)!
	mn1.destroy()
	assert b_no.routing_status().phase == .stable
	mut mn2, got_n2 := sb.try_receive(mut root)!
	assert got_n2 && mn2.id == 'n2'
	sb.ack(mn2.receipt)!
	mn2.destroy()
}

struct RoutedTsanShared {
mut:
	mtx                &sync.Mutex = unsafe { nil }
	active_owner       []int
	last_acked_seq     []u64
	total_acked        int
	target_total       int
	in_flight_active   int
	rebal_ready        bool
	holding_overlap    bool
	overlap_rebal_done bool
	aborted            bool
	dual_owner_err     bool
	fifo_order_err     bool
}

struct RoutedPubArgs {
mut:
	pub_ptr &Publisher = unsafe { nil }
	count   int
	ok      bool
}

struct RoutedSubArgs {
mut:
	sub_ptr     &Subscription = unsafe { nil }
	consumer_no int
	shared_st   &RoutedTsanShared = unsafe { nil }
	ok          bool
}

struct RoutedRebalArgs {
mut:
	broker        &Broker           = unsafe { nil }
	shared_st     &RoutedTsanShared = unsafe { nil }
	rebal_ok      int
	live_rebal_ok int
	ok            bool
}

fn routed_tsan_key_idx(k string) int {
	if k == 'k0' {
		return 0
	}
	if k == 'k1' {
		return 1
	}
	if k == 'k2' {
		return 2
	}
	if k == 'k3' {
		return 3
	}
	if k == 'k4' {
		return 4
	}
	return 5
}

fn routed_pub_worker(args &RoutedPubArgs) {
	mut a := unsafe { args }
	mut root := bctx.background()
	keys := ['k0', 'k1', 'k2', 'k3', 'k4', 'k5']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	for i := 0; i < a.count; i++ {
		mut published := false
		start := time.sys_mono_now()
		for !published {
			if _ := a.pub_ptr.publish(mut root, MessageInput{
				id:            'rm'
				topic:         'rconc.ev'
				partition_key: keys[i % 6]
			})
			{
				published = true
			} else {
				code := errors.code_of(err)
				errors.destroy_error(err)
				if code != err_limit_exceeded {
					return
				}
				now := time.sys_mono_now()
				if now >= start && (now - start) >= u64(5_000_000_000) {
					return
				}
				time.sleep(100 * time.microsecond)
			}
		}
	}
	a.ok = true
}

fn routed_sub_worker(args &RoutedSubArgs) {
	mut a := unsafe { args }
	mut root := bctx.background()
	mut last_progress := time.sys_mono_now()
	for {
		a.shared_st.mtx.lock()
		done := a.shared_st.aborted || a.shared_st.total_acked >= a.shared_st.target_total
		a.shared_st.mtx.unlock()
		if done {
			break
		}
		mut msg, has := a.sub_ptr.try_receive(mut root) or {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_inflight_full {
				time.sleep(100 * time.microsecond)
				continue
			}
			a.shared_st.mtx.lock()
			a.shared_st.aborted = true
			a.shared_st.mtx.unlock()
			return
		}
		if has {
			ki := routed_tsan_key_idx(msg.partition_key)
			seq := msg.receipt.sequence
			mut held_overlap := false
			a.shared_st.mtx.lock()
			if a.shared_st.active_owner[ki] != -1 {
				a.shared_st.dual_owner_err = true
			}
			if seq <= a.shared_st.last_acked_seq[ki] {
				a.shared_st.fifo_order_err = true
			}
			a.shared_st.active_owner[ki] = a.consumer_no
			a.shared_st.in_flight_active++
			if !a.shared_st.overlap_rebal_done && !a.shared_st.holding_overlap {
				a.shared_st.holding_overlap = true
				held_overlap = true
			}
			a.shared_st.mtx.unlock()

			// Deterministically overlap the first in-flight delivery with a live rebalance,
			// then simulate brief work while holding keys in flight during subsequent rebalances.
			if held_overlap {
				hold_start := time.sys_mono_now()
				for {
					a.shared_st.mtx.lock()
					ov_done := a.shared_st.overlap_rebal_done || a.shared_st.aborted
					a.shared_st.mtx.unlock()
					if ov_done {
						break
					}
					now_h := time.sys_mono_now()
					if now_h >= hold_start && (now_h - hold_start) >= u64(5_000_000_000) {
						a.shared_st.mtx.lock()
						a.shared_st.active_owner[ki] = -1
						a.shared_st.in_flight_active--
						a.shared_st.aborted = true
						a.shared_st.mtx.unlock()
						msg.destroy()
						return
					}
					time.sleep(100 * time.microsecond)
				}
			} else {
				time.sleep(50 * time.microsecond)
			}

			a.shared_st.mtx.lock()
			a.shared_st.active_owner[ki] = -1
			a.shared_st.in_flight_active--
			a.shared_st.last_acked_seq[ki] = seq
			a.shared_st.total_acked++
			a.shared_st.mtx.unlock()

			a.sub_ptr.ack(msg.receipt) or {
				msg.destroy()
				errors.destroy_error(err)
				a.shared_st.mtx.lock()
				a.shared_st.aborted = true
				a.shared_st.mtx.unlock()
				return
			}
			msg.destroy()
			last_progress = time.sys_mono_now()
		} else {
			now := time.sys_mono_now()
			if now >= last_progress && (now - last_progress) >= u64(5_000_000_000) {
				a.shared_st.mtx.lock()
				a.shared_st.aborted = true
				a.shared_st.mtx.unlock()
				return
			}
			time.sleep(100 * time.microsecond)
		}
	}
	a.ok = true
}

fn routed_rebal_worker(args &RoutedRebalArgs) {
	mut a := unsafe { args }
	t0 := [
		RouterNode{
			id:     'rc0'
			weight: 1
		},
		RouterNode{
			id:     'rc1'
			weight: 2
		},
		RouterNode{
			id:     'rc2'
			weight: 4
		},
	]
	t1 := [
		RouterNode{
			id:     'rc0'
			weight: 4
		},
		RouterNode{
			id:     'rc1'
			weight: 1
		},
	]
	t2 := [
		RouterNode{
			id:     'rc1'
			weight: 3
		},
		RouterNode{
			id:     'rc2'
			weight: 5
		},
	]
	defer {
		unsafe {
			(&array(&t0)).free()
			(&array(&t1)).free()
			(&array(&t2)).free()
		}
	}
	mut round := 0
	a.shared_st.mtx.lock()
	a.shared_st.rebal_ready = true
	a.shared_st.mtx.unlock()

	// Phase 1: deterministically wait until at least one delivery is held in flight so the
	// first rebalance is guaranteed to overlap active broker deliveries under any scheduling.
	wait_start := time.sys_mono_now()
	for {
		a.shared_st.mtx.lock()
		aborted := a.shared_st.aborted
		inflight := a.shared_st.in_flight_active
		a.shared_st.mtx.unlock()
		if aborted {
			a.ok = true
			return
		}
		if inflight > 0 {
			break
		}
		now_w := time.sys_mono_now()
		if now_w >= wait_start && (now_w - wait_start) >= u64(5_000_000_000) {
			a.shared_st.mtx.lock()
			a.shared_st.aborted = true
			a.shared_st.mtx.unlock()
			return
		}
		time.sleep(100 * time.microsecond)
	}
	round++
	if _ := a.broker.rebalance_routing(t1) {
		a.rebal_ok++
		a.live_rebal_ok++
		a.shared_st.mtx.lock()
		a.shared_st.overlap_rebal_done = true
		a.shared_st.mtx.unlock()
	} else {
		errors.destroy_error(err)
		a.shared_st.mtx.lock()
		a.shared_st.aborted = true
		a.shared_st.mtx.unlock()
		return
	}

	// Phase 2: continue concurrent rebalances until all deliveries complete, with an
	// independent delivery-progress watchdog tracking acked progress only.
	mut last_delivery_progress := time.sys_mono_now()
	mut last_acked := 0
	for {
		a.shared_st.mtx.lock()
		aborted := a.shared_st.aborted
		acked := a.shared_st.total_acked
		target := a.shared_st.target_total
		a.shared_st.mtx.unlock()
		if aborted || acked >= target {
			break
		}
		now_r := time.sys_mono_now()
		if acked != last_acked {
			last_acked = acked
			last_delivery_progress = now_r
		} else if now_r >= last_delivery_progress
			&& (now_r - last_delivery_progress) >= u64(5_000_000_000) {
			a.shared_st.mtx.lock()
			a.shared_st.aborted = true
			a.shared_st.mtx.unlock()
			return
		}
		round++
		next_t := if round % 3 == 0 {
			t0
		} else if round % 3 == 1 {
			t1
		} else {
			t2
		}
		if _ := a.broker.rebalance_routing(next_t) {
			a.rebal_ok++
			a.shared_st.mtx.lock()
			if a.shared_st.in_flight_active > 0 {
				a.live_rebal_ok++
			}
			a.shared_st.mtx.unlock()
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code != err_rebalance_in_progress {
				a.shared_st.mtx.lock()
				a.shared_st.aborted = true
				a.shared_st.mtx.unlock()
				return
			}
		}
		_ = a.broker.routing_status()
		time.sleep(200 * time.microsecond)
	}
	a.ok = true
}

fn wait_routed_rebal_ready(mut shared_st RoutedTsanShared) bool {
	start := time.sys_mono_now()
	for {
		shared_st.mtx.lock()
		ready := shared_st.rebal_ready
		shared_st.mtx.unlock()
		if ready {
			return true
		}
		now := time.sys_mono_now()
		if now >= start && (now - start) >= u64(5_000_000_000) {
			return false
		}
		time.sleep(100 * time.microsecond)
	}
	return false
}

fn test_messaging_concurrent_routed_rebalance_fifo_tsan() ! {
	mut mc, clk := make_msg_clock()!
	defer {
		mc.destroy()
	}
	mut broker := &Broker{}
	b_val := new_broker(BrokerConfig{
		semantics:      .at_least_once
		ordering:       .per_key_fifo
		limits:         MessagingLimits{
			max_payload_bytes: 64
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      12
			max_queue_depth:   32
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
		*broker = b_val
	}
	defer {
		broker.destroy()
		unsafe { free(broker) }
	}
	init_nodes := [
		RouterNode{
			id:     'rc0'
			weight: 1
		},
		RouterNode{
			id:     'rc1'
			weight: 2
		},
		RouterNode{
			id:     'rc2'
			weight: 4
		},
	]
	defer {
		unsafe { (&array(&init_nodes)).free() }
	}
	_ = broker.enable_rendezvous_routing(make_unit_router_cfg(), init_nodes)!

	mut p := &Publisher{}
	p_val := broker.open_publisher('rconc.') or {
		unsafe { free(p) }
		return err
	}
	unsafe {
		*p = p_val
	}
	defer {
		p.destroy()
		unsafe { free(p) }
	}
	mut s0 := &Subscription{}
	s0_val := broker.open_subscription('rconc.ev', 'rc0', 4) or {
		unsafe { free(s0) }
		return err
	}
	unsafe {
		*s0 = s0_val
	}
	defer {
		s0.destroy()
		unsafe { free(s0) }
	}
	mut s1 := &Subscription{}
	s1_val := broker.open_subscription('rconc.ev', 'rc1', 4) or {
		unsafe { free(s1) }
		return err
	}
	unsafe {
		*s1 = s1_val
	}
	defer {
		s1.destroy()
		unsafe { free(s1) }
	}
	mut s2 := &Subscription{}
	s2_val := broker.open_subscription('rconc.ev', 'rc2', 4) or {
		unsafe { free(s2) }
		return err
	}
	unsafe {
		*s2 = s2_val
	}
	defer {
		s2.destroy()
		unsafe { free(s2) }
	}

	mut smtx := &sync.Mutex{}
	smtx.init()
	mut act := []int{len: 6, init: -1}
	mut lseq := []u64{len: 6, init: u64(0)}
	unsafe {
		act.flags.set(.noslices)
		lseq.flags.set(.noslices)
	}
	mut shared_st := &RoutedTsanShared{
		mtx:            smtx
		active_owner:   act
		last_acked_seq: lseq
		target_total:   72
	}
	defer {
		smtx.destroy()
		unsafe {
			shared_st.active_owner.free()
			shared_st.last_acked_seq.free()
			free(smtx)
			free(shared_st)
		}
	}

	mut pa := &RoutedPubArgs{
		pub_ptr: p
		count:   72
	}
	mut sa0 := &RoutedSubArgs{
		sub_ptr:     s0
		consumer_no: 0
		shared_st:   shared_st
	}
	mut sa1 := &RoutedSubArgs{
		sub_ptr:     s1
		consumer_no: 1
		shared_st:   shared_st
	}
	mut sa2 := &RoutedSubArgs{
		sub_ptr:     s2
		consumer_no: 2
		shared_st:   shared_st
	}
	mut ra := &RoutedRebalArgs{
		broker:    broker
		shared_st: shared_st
	}
	defer {
		unsafe {
			free(pa)
			free(sa0)
			free(sa1)
			free(sa2)
			free(ra)
		}
	}

	tr := spawn routed_rebal_worker(ra)
	rebal_ready_ok := wait_routed_rebal_ready(mut shared_st)
	if rebal_ready_ok {
		tp := spawn routed_pub_worker(pa)
		ts0 := spawn routed_sub_worker(sa0)
		ts1 := spawn routed_sub_worker(sa1)
		ts2 := spawn routed_sub_worker(sa2)
		tp.wait()
		ts0.wait()
		ts1.wait()
		ts2.wait()
		tr.wait()
	} else {
		shared_st.mtx.lock()
		shared_st.aborted = true
		shared_st.mtx.unlock()
		tr.wait()
	}

	assert rebal_ready_ok
	assert pa.ok && sa0.ok && sa1.ok && sa2.ok && ra.ok
	assert ra.rebal_ok > 0 && ra.live_rebal_ok > 0
	assert !shared_st.dual_owner_err
	assert !shared_st.fifo_order_err
	assert shared_st.total_acked == 72
	bs := broker.stats()
	assert bs.unique_published == 72 && bs.acked == 72 && bs.queued == 0 && bs.in_flight == 0
	assert broker.routing_status().phase == .stable
}

struct RouterTsanWorkerArgs {
mut:
	router &RendezvousRouter = unsafe { nil }
	id     string
	iters  int
	ok     bool
}

fn router_tsan_worker(args &RouterTsanWorkerArgs) {
	mut a := unsafe { args }
	keys := ['tk0', 'tk1', 'tk2', 'tk3']
	mut dst := []u8{len: 32}
	defer {
		unsafe {
			(&array(&keys)).free()
			dst.free()
		}
	}
	for i := 0; i < a.iters; i++ {
		k := keys[i % 4]
		_ = a.router.route(k) or {
			errors.destroy_error(err)
			return
		}
		_ = a.router.route_into(k, mut dst) or {
			errors.destroy_error(err)
			return
		}
		if lease := a.router.acquire_key(k, a.id) {
			a.router.release_key(k, a.id, lease) or {
				errors.destroy_error(err)
				return
			}
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code != err_route_mismatch && code != err_key_draining && code != err_inflight_full {
				return
			}
		}
		_ = a.router.status()
	}
	a.ok = true
}

struct RouterTsanRebalArgs {
mut:
	router &RendezvousRouter = unsafe { nil }
	iters  int
	ok     bool
}

fn router_tsan_rebal_worker(args &RouterTsanRebalArgs) {
	mut a := unsafe { args }
	for i := 0; i < a.iters; i++ {
		w := u32(1 + (i % 5))
		if _ := a.router.set_weight('w0', w) {
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code != err_rebalance_in_progress {
				return
			}
		}
		time.sleep(50 * time.microsecond)
	}
	a.ok = true
}

fn test_rendezvous_router_concurrent_leases_and_rebalance_tsan() ! {
	mut r := &RendezvousRouter{}
	init_nodes := [
		RouterNode{
			id:     'w0'
			weight: 1
		},
		RouterNode{
			id:     'w1'
			weight: 2
		},
		RouterNode{
			id:     'w2'
			weight: 4
		},
	]
	defer {
		unsafe { (&array(&init_nodes)).free() }
	}
	r_val := new_rendezvous_router(make_unit_router_cfg(), init_nodes) or {
		unsafe { free(r) }
		return err
	}
	unsafe {
		*r = r_val
	}
	defer {
		r.destroy()
		unsafe { free(r) }
	}

	mut wa0 := &RouterTsanWorkerArgs{
		router: r
		id:     'w0'
		iters:  40
	}
	mut wa1 := &RouterTsanWorkerArgs{
		router: r
		id:     'w1'
		iters:  40
	}
	mut wa2 := &RouterTsanWorkerArgs{
		router: r
		id:     'w2'
		iters:  40
	}
	mut rba := &RouterTsanRebalArgs{
		router: r
		iters:  20
	}
	defer {
		unsafe {
			free(wa0)
			free(wa1)
			free(wa2)
			free(rba)
		}
	}
	t0 := spawn router_tsan_worker(wa0)
	t1 := spawn router_tsan_worker(wa1)
	t2 := spawn router_tsan_worker(wa2)
	tr := spawn router_tsan_rebal_worker(rba)
	t0.wait()
	t1.wait()
	t2.wait()
	tr.wait()

	assert wa0.ok && wa1.ok && wa2.ok && rba.ok
	assert r.inflight_count() == 0
	assert r.status().phase == .stable
}
