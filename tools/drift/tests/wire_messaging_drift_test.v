module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import math
import observe
import time
import wire.messaging
import x.json2

fn make_drift_router_cfg() messaging.RouterConfig {
	return messaging.RouterConfig{
		hash_version:      .siphash_2_4_v1
		max_nodes:         8
		max_node_id_bytes: 32
		max_key_bytes:     64
		max_inflight_keys: 16
	}
}

fn drift_hrw_key(prefix string, idx int) string {
	return '${prefix}${idx}'
}

fn drift_modulo_hash(s string) u64 {
	mut h := u64(14695981039346656037)
	for i := 0; i < s.len; i++ {
		h ^= u64(s[i])
		h *= u64(1099511628211)
	}
	return h
}

fn phase_str(p messaging.RebalancePhase) string {
	return match p {
		.stable { 'stable' }
		.draining { 'draining' }
		.unset { 'unset' }
	}
}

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
	mut status := ''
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
		'hrw_weighted_balance' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			rcfg := make_drift_router_cfg()
			all_nodes := [
				messaging.RouterNode{
					id:     'c0'
					weight: 1
				},
				messaging.RouterNode{
					id:     'c1'
					weight: 2
				},
				messaging.RouterNode{
					id:     'c2'
					weight: 4
				},
				messaging.RouterNode{
					id:     'c3'
					weight: 8
				},
			]
			mut nodes_a := []messaging.RouterNode{cap: lim}
			mut nodes_b := []messaging.RouterNode{cap: lim}
			unsafe {
				nodes_a.flags.set(.noslices)
				nodes_b.flags.set(.noslices)
			}
			for i := 0; i < lim && i < all_nodes.len; i++ {
				nodes_a << all_nodes[i]
				nodes_b << all_nodes[lim - 1 - i]
			}
			defer {
				unsafe {
					(&array(&all_nodes)).free()
					nodes_a.free()
					nodes_b.free()
				}
			}
			mut ra := messaging.new_rendezvous_router(rcfg, nodes_a)!
			defer {
				ra.destroy()
			}
			mut rb := messaging.new_rendezvous_router(rcfg, nodes_b)!
			defer {
				rb.destroy()
			}
			mut counts := []int{len: lim}
			unsafe { counts.flags.set(.noslices) }
			defer {
				unsafe { counts.free() }
			}
			mut ba := []u8{len: 16}
			mut bb := []u8{len: 16}
			defer {
				unsafe {
					ba.free()
					bb.free()
				}
			}
			n_keys := 12000
			mut perm_mismatch := 0
			for i := 0; i < n_keys; i++ {
				k := drift_hrw_key('drift-k-', i)
				t := ra.route(k)!
				counts[t.node_index]++
				if i < 500 {
					na := ra.route_into(k, mut ba)!
					nb := rb.route_into(k, mut bb)!
					if na != nb {
						perm_mismatch++
					} else {
						for j := 0; j < na; j++ {
							if ba[j] != bb[j] {
								perm_mismatch++
								break
							}
						}
					}
				}
				unsafe { k.free() }
			}
			tot_w := f64(ra.status().total_weight)
			mut chi2 := 0.0
			mut max_rel := 0.0
			for i := 0; i < lim; i++ {
				exp := f64(n_keys) * f64(nodes_a[i].weight) / tot_w
				diff := f64(counts[i]) - exp
				chi2 += (diff * diff) / exp
				rel := math.abs(diff) / exp
				if rel > max_rel {
					max_rel = rel
				}
			}
			int_out = i64(ra.status().total_weight)
			int_sec = i64(perm_mismatch)
			bool_out = chi2 < 16.266 && max_rel < 0.05 && ra.route('order-20')!.node_index == 0
				&& ra.route('order-42')!.node_index == 1 && ra.route('order-4')!.node_index == 2
				&& ra.route('order-0')!.node_index == 3
		}
		'hrw_remove_minimal' {
			rcfg := make_drift_router_cfg()
			nodes := [
				messaging.RouterNode{
					id:     'c0'
					weight: 1
				},
				messaging.RouterNode{
					id:     'c1'
					weight: 2
				},
				messaging.RouterNode{
					id:     'c2'
					weight: 4
				},
				messaging.RouterNode{
					id:     'c3'
					weight: 8
				},
			]
			defer {
				unsafe { (&array(&nodes)).free() }
			}
			mut r := messaging.new_rendezvous_router(rcfg, nodes)!
			defer {
				r.destroy()
			}
			n_keys := 10000
			mut old_w := []int{cap: n_keys}
			unsafe { old_w.flags.set(.noslices) }
			defer {
				unsafe { old_w.free() }
			}
			for i := 0; i < n_keys; i++ {
				k := drift_hrw_key('rem-k-', i)
				old_w << r.route(k)!.node_index
				unsafe { k.free() }
			}
			st := r.remove_node('c2')!
			mut buf := []u8{len: 16}
			defer {
				unsafe { buf.free() }
			}
			mut surv_viol := 0
			mut moved := 0
			mut mod_moved := 0
			for i := 0; i < n_keys; i++ {
				k := drift_hrw_key('rem-k-', i)
				old_id := nodes[old_w[i]].id
				nlen := r.route_into(k, mut buf)!
				mut same := nlen == old_id.len
				if same {
					for p := 0; p < nlen; p++ {
						if buf[p] != old_id[p] {
							same = false
							break
						}
					}
				}
				if !same {
					moved++
					if old_w[i] != 2 {
						surv_viol++
					}
				}
				mh := drift_modulo_hash(k)
				if (mh % 4) != (mh % 3) {
					mod_moved++
				}
				unsafe { k.free() }
			}
			frac := f64(moved) / f64(n_keys)
			mod_frac := f64(mod_moved) / f64(n_keys)
			int_out = i64(surv_viol)
			int_sec = i64(st.epoch)
			bool_out = math.abs(frac - (4.0 / 15.0)) < 0.03 && frac < mod_frac * 0.5
		}
		'hrw_add_minimal' {
			rcfg := make_drift_router_cfg()
			nodes := [
				messaging.RouterNode{
					id:     'c0'
					weight: 1
				},
				messaging.RouterNode{
					id:     'c1'
					weight: 2
				},
				messaging.RouterNode{
					id:     'c2'
					weight: 4
				},
				messaging.RouterNode{
					id:     'c3'
					weight: 8
				},
			]
			defer {
				unsafe { (&array(&nodes)).free() }
			}
			mut r := messaging.new_rendezvous_router(rcfg, nodes)!
			defer {
				r.destroy()
			}
			n_keys := 10000
			mut old_w := []int{cap: n_keys}
			unsafe { old_w.flags.set(.noslices) }
			defer {
				unsafe { old_w.free() }
			}
			for i := 0; i < n_keys; i++ {
				k := drift_hrw_key('add-k-', i)
				old_w << r.route(k)!.node_index
				unsafe { k.free() }
			}
			st := r.add_node(messaging.RouterNode{
				id:     'c4'
				weight: 3
			})!
			mut non_new_viol := 0
			mut moved := 0
			mut mod_moved := 0
			for i := 0; i < n_keys; i++ {
				k := drift_hrw_key('add-k-', i)
				t := r.route(k)!
				if t.node_index != old_w[i] {
					moved++
					if t.node_index != 4 {
						non_new_viol++
					}
				}
				mh := drift_modulo_hash(k)
				if (mh % 4) != (mh % 5) {
					mod_moved++
				}
				unsafe { k.free() }
			}
			frac := f64(moved) / f64(n_keys)
			mod_frac := f64(mod_moved) / f64(n_keys)
			int_out = i64(non_new_viol)
			int_sec = i64(st.epoch)
			bool_out = math.abs(frac - (3.0 / 18.0)) < 0.03 && frac < mod_frac * 0.5
		}
		'hrw_zero_weight_rejected' {
			rcfg := make_drift_router_cfg()
			bad := [messaging.RouterNode{
				id:     'c0'
				weight: 0
			}]
			defer {
				unsafe { (&array(&bad)).free() }
			}
			if mut r := messaging.new_rendezvous_router(rcfg, bad) {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'hrw_route_into_small_buf' {
			rcfg := make_drift_router_cfg()
			nodes := [messaging.RouterNode{
				id:     'consumer-alpha'
				weight: 2
			}]
			defer {
				unsafe { (&array(&nodes)).free() }
			}
			mut r := messaging.new_rendezvous_router(rcfg, nodes)!
			defer {
				r.destroy()
			}
			mut dst := []u8{len: 3, init: u8(0xcc)}
			defer {
				unsafe { dst.free() }
			}
			if _ := r.route_into('order-1', mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = dst[0] == u8(0xcc) && dst[1] == u8(0xcc) && dst[2] == u8(0xcc)
		}
		'hrw_draining_blocks_new_owner' {
			rcfg := make_drift_router_cfg()
			nodes := [
				messaging.RouterNode{
					id:     'cA'
					weight: 2
				},
			]
			next_nodes := [
				messaging.RouterNode{
					id:     'cB'
					weight: 2
				},
			]
			defer {
				unsafe {
					(&array(&nodes)).free()
					(&array(&next_nodes)).free()
				}
			}
			mut r := messaging.new_rendezvous_router(rcfg, nodes)!
			defer {
				r.destroy()
			}
			_ = r.acquire_key('key-x', 'cA')!
			st := r.begin_rebalance(next_nodes)!
			status = phase_str(st.phase)
			int_out = i64(st.draining_inflight)
			if _ := r.acquire_key('key-x', 'cB') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'hrw_rebalance_overlap_rejected' {
			rcfg := make_drift_router_cfg()
			nodes := [
				messaging.RouterNode{
					id:     'cA'
					weight: 2
				},
			]
			next1 := [
				messaging.RouterNode{
					id:     'cB'
					weight: 2
				},
			]
			next2 := [
				messaging.RouterNode{
					id:     'cC'
					weight: 2
				},
			]
			defer {
				unsafe {
					(&array(&nodes)).free()
					(&array(&next1)).free()
					(&array(&next2)).free()
				}
			}
			mut r := messaging.new_rendezvous_router(rcfg, nodes)!
			defer {
				r.destroy()
			}
			_ = r.acquire_key('key-x', 'cA')!
			_ = r.begin_rebalance(next1)!
			if _ := r.begin_rebalance(next2) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(r.status().epoch)
		}
		'broker_routed_fifo_rebalance' {
			mut b := messaging.new_broker(make_drift_broker_cfg(clk, 8, 8, 3))!
			defer {
				b.destroy()
			}
			rcfg := make_drift_router_cfg()
			t_a := [messaging.RouterNode{
				id:     'cA'
				weight: 2
			}]
			t_b := [messaging.RouterNode{
				id:     'cB'
				weight: 2
			}]
			defer {
				unsafe {
					(&array(&t_a)).free()
					(&array(&t_b)).free()
				}
			}
			_ = b.enable_rendezvous_routing(rcfg, t_a)!
			mut p := b.open_publisher('orders.')!
			defer {
				p.destroy()
			}
			mut sa := b.open_subscription('orders.ev', 'cA', 4)!
			defer {
				sa.destroy()
			}
			mut sb := b.open_subscription('orders.ev', 'cB', 4)!
			defer {
				sb.destroy()
			}
			_ = p.publish(mut root, messaging.MessageInput{
				id:            'm1'
				topic:         'orders.ev'
				partition_key: 'K'
			})!
			_ = p.publish(mut root, messaging.MessageInput{
				id:            'm2'
				topic:         'orders.ev'
				partition_key: 'K'
			})!
			mut m1_a, got1 := sa.try_receive(mut root)!
			assert got1
			st_dr := b.rebalance_routing(t_b)!
			_, blk_a := sa.try_receive(mut root)!
			_, blk_b := sb.try_receive(mut root)!
			fenced := st_dr.phase == .draining && st_dr.draining_inflight == 1 && !blk_a && !blk_b

			sa.nack(m1_a.receipt, .requeue)!
			m1_a.destroy()

			mut m_first, got_f := sb.try_receive(mut root)!
			assert got_f
			int_out = i64(m_first.receipt.sequence)
			sb.ack(m_first.receipt)!
			m_first.destroy()

			mut m_second, got_s := sb.try_receive(mut root)!
			assert got_s
			int_sec = i64(m_second.receipt.sequence)
			sb.ack(m_second.receipt)!
			m_second.destroy()

			status = phase_str(b.routing_status().phase)
			bs := b.stats()

			// Also verify migration fence independently under .none_ordered so ordinary .per_key_fifo cannot mask it.
			mut b_no := messaging.new_broker(messaging.BrokerConfig{
				semantics:      .at_least_once
				ordering:       .none_ordered
				limits:         messaging.MessagingLimits{
					max_payload_bytes: 256
					max_topic_bytes:   64
					max_id_bytes:      64
					max_inflight:      8
					max_queue_depth:   8
					max_redeliveries:  3
					max_dedup_entries: 8
				}
				ack_timeout_ns: 5_000_000
				clock:          clk
			})!
			defer {
				b_no.destroy()
			}
			_ = b_no.enable_rendezvous_routing(rcfg, t_a)!
			mut pn := b_no.open_publisher('orders.')!
			defer {
				pn.destroy()
			}
			mut sna := b_no.open_subscription('orders.no', 'cA', 4)!
			defer {
				sna.destroy()
			}
			mut snb := b_no.open_subscription('orders.no', 'cB', 4)!
			defer {
				snb.destroy()
			}
			_ = pn.publish(mut root, messaging.MessageInput{
				id:            'n1'
				topic:         'orders.no'
				partition_key: 'K'
			})!
			_ = pn.publish(mut root, messaging.MessageInput{
				id:            'n2'
				topic:         'orders.no'
				partition_key: 'K'
			})!
			mut mn1, _ := sna.try_receive(mut root)!
			_ = b_no.rebalance_routing(t_b)!
			_, blk_no_b := snb.try_receive(mut root)!
			sna.ack(mn1.receipt)!
			mn1.destroy()
			mut mn2, got_n2 := snb.try_receive(mut root)!
			snb.ack(mn2.receipt)!
			mn2.destroy()
			bool_out = fenced && !blk_no_b && got_n2 && bs.acked == 2 && bs.queued == 0
				&& bs.in_flight == 0
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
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
		'hrw-weighted-balance-and-order-invariance',
		'hrw-remove-node-minimal-disruption',
		'hrw-add-node-minimal-disruption',
		'hrw-zero-weight-rejected-fail-closed',
		'hrw-route-into-small-buffer-atomic',
		'hrw-draining-fence-blocks-new-owner',
		'hrw-rebalance-overlap-rejected-while-draining',
		'broker-routed-rebalance-preserves-per-key-fifo',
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
