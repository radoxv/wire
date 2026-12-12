module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import time
import wire.messaging
import x.json2

fn make_drift_broker_cfg(clk observe.ClockRef, max_q int, max_inf int, max_redeliv u32) messaging.BrokerConfig {
	return messaging.BrokerConfig{
		semantics:      .at_least_once
		ordering:       .per_key_fifo
		limits:         messaging.MessagingLimits{
			max_payload_bytes: 256
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      max_inf
			max_queue_depth:   max_q
			max_redeliveries:  max_redeliv
			max_dedup_entries: 8
		}
		ack_timeout_ns: 5_000_000
		clock:          clk
	}
}

fn run_messaging_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut root := bctx.background()

	match op {
		'msg_publish_receive_ack' {
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 4, 4, 2))!
			defer {
				b.destroy()
			}
			mut p := b.open_publisher('orders.')!
			defer {
				p.destroy()
			}
			mut sub := b.open_subscription('orders.created', 'c1', 2)!
			defer {
				sub.destroy()
			}
			_ = p.publish(mut root, messaging.MessageInput{
				id:    'm1'
				topic: 'orders.created'
			})!
			mut m, got := sub.try_receive(mut root)!
			assert got
			sub.ack(m.receipt)!
			m.destroy()
			st := b.stats()
			int_out = i64(st.acked)
			int_sec = i64(st.queued + st.in_flight)
			bool_out = messaging.guarantees_exactly_once_effects()
		}
		'msg_idempotency_dedup' {
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 4, 4, 2))!
			defer {
				b.destroy()
			}
			mut p := b.open_publisher('orders.')!
			defer {
				p.destroy()
			}
			s1 := p.publish(mut root, messaging.MessageInput{
				id:              'm1'
				idempotency_key: 'idem-1'
				topic:           'orders.created'
			})!
			s2 := p.publish(mut root, messaging.MessageInput{
				id:              'm1-dup'
				idempotency_key: 'idem-1'
				topic:           'orders.created'
			})!
			assert s1 == s2
			st := b.stats()
			int_out = i64(st.unique_published)
			int_sec = i64(st.deduplicated)
		}
		'msg_prefetch_limit' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 4, 4, 2))!
			defer {
				b.destroy()
			}
			mut p := b.open_publisher('orders.')!
			defer {
				p.destroy()
			}
			mut sub := b.open_subscription('orders.created', 'c1', lim)!
			defer {
				sub.destroy()
			}
			_ = p.publish(mut root, messaging.MessageInput{
				id:    'm1'
				topic: 'orders.created'
			})!
			_ = p.publish(mut root, messaging.MessageInput{
				id:    'm2'
				topic: 'orders.created'
			})!
			mut m1, _ := sub.try_receive(mut root)!
			m1.destroy()
			if mut m2, _ := sub.try_receive(mut root) {
				m2.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(sub.in_flight())
		}
		'msg_nack_to_dead_letter' {
			lim := u32(ctx.when_int(case_id, 'int_limit')!)
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 4, 4, lim))!
			defer {
				b.destroy()
			}
			mut p := b.open_publisher('jobs.')!
			defer {
				p.destroy()
			}
			mut sub := b.open_subscription('jobs.run', 'w1', 2)!
			defer {
				sub.destroy()
			}
			_ = p.publish(mut root, messaging.MessageInput{
				id:    'j1'
				topic: 'jobs.run'
			})!
			mut m1, _ := sub.try_receive(mut root)!
			sub.nack(m1.receipt, .requeue)!
			m1.destroy()
			mut m2, _ := sub.try_receive(mut root)!
			int_sec = i64(m2.receipt.delivery_attempt)
			sub.nack(m2.receipt, .requeue)!
			m2.destroy()
			int_out = i64(b.dead_letter_count())
		}
		'msg_ack_timeout_redelivery' {
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 4, 4, 2))!
			defer {
				b.destroy()
			}
			mut p := b.open_publisher('jobs.')!
			defer {
				p.destroy()
			}
			mut sub := b.open_subscription('jobs.run', 'w1', 2)!
			defer {
				sub.destroy()
			}
			_ = p.publish(mut root, messaging.MessageInput{
				id:    'j1'
				topic: 'jobs.run'
			})!
			mut m1, _ := sub.try_receive(mut root)!
			m1.destroy()
			mc.advance(6_000_000)!
			int_out = i64(sub.redeliver_expired()!)
			mut m2, _ := sub.try_receive(mut root)!
			int_sec = i64(m2.receipt.delivery_attempt)
			m2.destroy()
		}
		'msg_topic_prefix_denied' {
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 4, 4, 2))!
			defer {
				b.destroy()
			}
			mut p := b.open_publisher('orders.')!
			defer {
				p.destroy()
			}
			if _ := p.publish(mut root, messaging.MessageInput{
				id:    'm1'
				topic: 'billing.paid'
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'msg_queue_full_atomic' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, lim, 4, 2))!
			defer {
				b.destroy()
			}
			mut p := b.open_publisher('orders.')!
			defer {
				p.destroy()
			}
			_ = p.publish(mut root, messaging.MessageInput{
				id:    'm1'
				topic: 'orders.a'
			})!
			_ = p.publish(mut root, messaging.MessageInput{
				id:    'm2'
				topic: 'orders.a'
			})!
			if _ := p.publish(mut root, messaging.MessageInput{
				id:    'm3'
				topic: 'orders.a'
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(b.stats().queued)
		}
		'msg_unknown_ack_rejected' {
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 4, 4, 2))!
			defer {
				b.destroy()
			}
			mut sub := b.open_subscription('orders.a', 'c1', 2)!
			defer {
				sub.destroy()
			}
			if _ := sub.ack(messaging.DeliveryReceipt{
				sequence:         999
				delivery_attempt: 1
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'msg_stale_receipt_rejected' {
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 4, 4, 3))!
			defer {
				b.destroy()
			}
			mut p := b.open_publisher('jobs.')!
			defer {
				p.destroy()
			}
			mut sub := b.open_subscription('jobs.run', 'w1', 2)!
			defer {
				sub.destroy()
			}
			_ = p.publish(mut root, messaging.MessageInput{
				id:    'j1'
				topic: 'jobs.run'
			})!
			mut m1, _ := sub.try_receive(mut root)!
			old_rec := m1.receipt
			m1.destroy()
			mc.advance(6_000_000)!
			_ = sub.redeliver_expired()!
			mut m2, _ := sub.try_receive(mut root)!
			m2.destroy()
			if _ := sub.ack(old_rec) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(sub.in_flight())
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_messaging_contract() ! {
	cases := [
		'publish-receive-ack-conservation',
		'idempotency-key-deduplicates-publish',
		'prefetch-bounds-inflight-deliveries',
		'nack-requeue-until-dead-letter',
		'expired-inflight-redelivered-by-monotonic-clock',
		'publisher-enforces-topic-prefix-scope',
		'queue-depth-limit-atomic',
		'unknown-ack-sequence-rejected',
		'stale-receipt-after-redelivery-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-messaging'
		test:     'tools.drift.tests.wire_messaging_drift_test#test_wire_messaging_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_messaging_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
