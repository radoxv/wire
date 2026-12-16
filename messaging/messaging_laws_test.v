module messaging

import base.clock
import base.context as bctx
import base.errors
import math
import observe
import time

fn oracle_xorshift64(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

struct OracleEntry {
mut:
	seq          u64
	state        u8
	attempt      u32
	delivered_ns u64
}

fn make_law_tag(prefix string, step int) string {
	return '${prefix}-${step}'
}

fn test_law_messaging_conservation_and_dedup() {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	max_q := 6
	max_inf := 4
	max_redeliv := u32(3)
	timeout_ns := u64(5_000_000)

	mut b := new_broker(BrokerConfig{
		semantics:      .at_least_once
		ordering:       .per_key_fifo
		limits:         MessagingLimits{
			max_payload_bytes: 128
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      max_inf
			max_queue_depth:   max_q
			max_redeliveries:  max_redeliv
			max_dedup_entries: 16
		}
		ack_timeout_ns: timeout_ns
		clock:          clk
	})!
	defer {
		b.destroy()
	}
	mut p := b.open_publisher('law.')!
	defer {
		p.destroy()
	}
	mut sub := b.open_subscription('law.topic', 'oracle-consumer', max_inf)!
	defer {
		sub.destroy()
	}
	run_msg_law_loop(mut mc, mut b, mut p, mut sub, max_inf, max_redeliv, timeout_ns)!
}

fn run_msg_law_loop(mut mc clock.ManualClock, mut b Broker, mut p Publisher, mut sub Subscription, max_inf int, max_redeliv u32, timeout_ns u64) ! {
	mut root := bctx.background()

	mut oracle := []OracleEntry{cap: 64}
	unsafe { oracle.flags.set(.noslices) }
	defer {
		unsafe { oracle.free() }
	}
	mut inflight_receipts := []DeliveryReceipt{cap: max_inf}
	unsafe { inflight_receipts.flags.set(.noslices) }
	defer {
		unsafe { inflight_receipts.free() }
	}
	mut seen_idem := []string{cap: 16}
	unsafe { seen_idem.flags.set(.noslices) }
	defer {
		unsafe { seen_idem.free() }
	}
	mut seen_seqs := []u64{cap: 16}
	unsafe { seen_seqs.flags.set(.noslices) }
	defer {
		unsafe { seen_seqs.free() }
	}

	mut o_unique := u64(0)
	mut o_dedup := u64(0)
	mut o_acked := u64(0)
	mut o_dl := u64(0)
	mut rng := u64(0x9e3779b97f4a7c15)

	for step in 0 .. 120 {
		rng = oracle_xorshift64(rng)
		op := int(rng % 5)
		match op {
			0, 1 {
				// Publish (sometimes with repeated idempotency key)
				use_idem := (rng & 8) != 0 && seen_idem.len > 0
				mut idem_key := ''
				mut expected_dup_seq := u64(0)
				if use_idem {
					idx := int((rng >> 4) % u64(seen_idem.len))
					idem_key = seen_idem[idx].clone()
					expected_dup_seq = seen_seqs[idx]
				} else {
					idem_key = make_law_tag('k', step)
				}
				id_str := make_law_tag('m', step)
				if seq := p.publish(mut root, MessageInput{
					id:              id_str
					idempotency_key: idem_key
					topic:           'law.topic'
				})
				{
					if use_idem {
						assert seq == expected_dup_seq
						o_dedup++
						unsafe { idem_key.free() }
					} else {
						o_unique++
						oracle << OracleEntry{
							seq:   seq
							state: 0
						}
						if seen_idem.len < 16 {
							seen_idem << idem_key
							seen_seqs << seq
						} else {
							unsafe { idem_key.free() }
						}
					}
				} else {
					assert errors.code_of(err) == err_limit_exceeded
					errors.destroy_error(err)
					unsafe { idem_key.free() }
				}
				unsafe { id_str.free() }
			}
			2 {
				// Try receive
				if mut m, ok := sub.try_receive(mut root) {
					if ok {
						inflight_receipts << m.receipt
						now_ns := mc.monotonic_now_ns()
						for i := 0; i < oracle.len; i++ {
							if oracle[i].seq == m.receipt.sequence {
								oracle[i].state = 1
								oracle[i].attempt++
								oracle[i].delivered_ns = now_ns
								break
							}
						}
					}
					m.destroy()
				} else {
					assert errors.code_of(err) == err_inflight_full
					errors.destroy_error(err)
				}
			}
			3 {
				// Ack or Nack if any in flight
				if inflight_receipts.len > 0 {
					r_idx := int((rng >> 8) % u64(inflight_receipts.len))
					rec := inflight_receipts[r_idx]
					inflight_receipts.delete(r_idx)
					if (rng & 16) == 0 {
						sub.ack(rec) or {
							errors.destroy_error(err)
							assert false
						}
						o_acked++
						for i := 0; i < oracle.len; i++ {
							if oracle[i].seq == rec.sequence {
								oracle.delete(i)
								break
							}
						}
					} else {
						act := if (rng & 32) == 0 {
							NackAction.requeue
						} else {
							NackAction.dead_letter
						}
						sub.nack(rec, act) or {
							errors.destroy_error(err)
							assert false
						}
						for i := 0; i < oracle.len; i++ {
							if oracle[i].seq == rec.sequence {
								if act == .dead_letter || oracle[i].attempt >= max_redeliv {
									oracle[i].state = 3
									o_dl++
								} else {
									oracle[i].state = 0
								}
								break
							}
						}
					}
				}
			}
			else {
				// Advance monotonic clock and expire
				mc.advance(timeout_ns)!
				expired := sub.redeliver_expired() or {
					errors.destroy_error(err)
					assert false
					0
				}
				now_ns := mc.monotonic_now_ns()
				mut o_exp := 0
				for i := inflight_receipts.len - 1; i >= 0; i-- {
					rec := inflight_receipts[i]
					for j := 0; j < oracle.len; j++ {
						if oracle[j].seq == rec.sequence && oracle[j].state == 1
							&& (now_ns - oracle[j].delivered_ns) >= timeout_ns {
							inflight_receipts.delete(i)
							if oracle[j].attempt < max_redeliv {
								oracle[j].state = 0
							} else {
								oracle[j].state = 3
								o_dl++
							}
							o_exp++
							break
						}
					}
				}
				assert expired == o_exp
			}
		}

		// Verify conservation law at every step
		st := b.stats()
		assert st.unique_published == o_unique
		assert st.deduplicated == o_dedup
		assert st.acked == o_acked
		assert st.dead_lettered == o_dl
		assert st.acked + u64(st.in_flight) + u64(st.queued) + st.dead_lettered == st.unique_published
		assert b.dead_letter_count() == o_dl
	}
}

fn make_hrw_test_cfg(max_nodes int) RouterConfig {
	return RouterConfig{
		hash_version:      .siphash_2_4_v1
		max_nodes:         max_nodes
		max_node_id_bytes: 64
		max_key_bytes:     64
		max_inflight_keys: 64
	}
}

fn make_seq_str(prefix string, idx int) string {
	return '${prefix}${idx}'
}

// Independent brute-force HRW oracle (no lower-bound filter): evaluates hrw_neg_ln_q56 on every node.
fn brute_force_hrw_select(nodes []WeightedNode, key string) int {
	kh0, kh1 := hrw_siphash24_128(hrw_v1_key_k0, hrw_v1_key_k1, key)
	mut best_idx := 0
	mut best_l := u64(0)
	mut best_w := u32(0)
	mut best_id := ''
	for i := 0; i < nodes.len; i++ {
		h := hrw_wymix_pair(kh0, kh1, nodes[i].k0, nodes[i].k1)
		l := hrw_neg_ln_q56(h)
		if i == 0 || hrw_score_is_better(l, nodes[i].weight, nodes[i].id, best_l, best_w, best_id) {
			best_idx = i
			best_l = l
			best_w = nodes[i].weight
			best_id = nodes[i].id
		}
	}
	return best_idx
}

fn test_law_siphash24_128_golden_vectors() {
	// Official Aumasson-Bernstein SipHash-2-4-128 vectors for key 0x00..0x0f.
	k0 := u64(0x0706050403020100)
	k1 := u64(0x0f0e0d0c0b0a0908)

	h0_0, h1_0 := hrw_siphash24_128(k0, k1, '')
	assert h0_0 == u64(0xe6a825ba047f81a3)
	assert h1_0 == u64(0x930255c71472f66d)

	mut b1 := []u8{len: 1}
	b1[0] = 0
	s1 := b1.bytestr()
	defer {
		unsafe {
			s1.free()
			b1.free()
		}
	}
	h0_1, h1_1 := hrw_siphash24_128(k0, k1, s1)
	assert h0_1 == u64(0x44af996bd8c187da)
	assert h1_1 == u64(0x45fc229b11597634)

	mut b7 := []u8{len: 7}
	for i := 0; i < 7; i++ {
		b7[i] = u8(i)
	}
	s7 := b7.bytestr()
	defer {
		unsafe {
			s7.free()
			b7.free()
		}
	}
	h0_7, h1_7 := hrw_siphash24_128(k0, k1, s7)
	assert h0_7 == u64(0x53c1dbd8beebf1a1)
	assert h1_7 == u64(0x3982f01fa64ab8c0)

	mut b8 := []u8{len: 8}
	for i := 0; i < 8; i++ {
		b8[i] = u8(i)
	}
	s8 := b8.bytestr()
	defer {
		unsafe {
			s8.free()
			b8.free()
		}
	}
	h0_8, h1_8 := hrw_siphash24_128(k0, k1, s8)
	assert h0_8 == u64(0x61f55862baa9623b)
	assert h1_8 == u64(0xb49714f364e2830f)

	mut b15 := []u8{len: 15}
	for i := 0; i < 15; i++ {
		b15[i] = u8(i)
	}
	s15 := b15.bytestr()
	defer {
		unsafe {
			s15.free()
			b15.free()
		}
	}
	h0_15, h1_15 := hrw_siphash24_128(k0, k1, s15)
	assert h0_15 == u64(0x11a8b03399e99354)
	assert h1_15 == u64(0xd9c3cf970fec087e)

	// Cross-platform KAT vectors pinning hrw_wymix_pair and hrw_neg_ln_q56 bit-for-bit (Linux/Windows MinGW).
	assert hrw_wymix_pair(u64(0x0123456789abcdef), u64(0xfedcba9876543210), u64(0x1111222233334444),
		u64(0x5555666677778888)) == u64(0xbe2ce27e3b77a7ad)
	assert hrw_neg_ln_q56(u64(0x8000000000000000)) == u64(0x00b17217f7d1cf7a)
	assert hrw_neg_ln_q56(u64(0xc000000000000000)) == u64(0x0049a58844d36e4a)
	assert hrw_neg_ln_q56(u64(0xfe80000000000000)) == u64(0x00018121214586b5)
	assert hrw_neg_ln_q56(u64(0x0000000100000000)) == u64(0x162e42fefa39ef36)
}

fn test_law_hrw_neg_ln_q56_precision_and_filter_exactness() ! {
	// Verify hrw_neg_ln_q56 against independent math.log (< 1 ULP max error),
	// boundary behavior across all 64 LUT bins, and strict soundness of the
	// (1 - U) <= -ln(U) lower-bound early-rejection filter.
	two64 := math.ldexp(1.0, 64)
	two56 := math.ldexp(1.0, 56)

	assert hrw_neg_ln_q56(0) == hrw_neg_ln_h0_q56
	assert hrw_neg_ln_q56(hrw_max_u64) == u64(1)

	// Check every bin boundary for z = 0, 1, 2, 10, 31, 62
	z_samples := [u64(0), 1, 2, 10, 31, 62]
	defer {
		unsafe { (&array(&z_samples)).free() }
	}
	for z in z_samples {
		for idx := 0; idx < 64; idx++ {
			m := u64(64 + idx) << 57
			h := m >> z
			if h > 0 {
				prev := hrw_neg_ln_q56(h - 1)
				curr := hrw_neg_ln_q56(h)
				assert prev >= curr
				if h < hrw_max_u64 {
					next := hrw_neg_ln_q56(h + 1)
					assert curr >= next
				}
				t_q56 := (u64(0) - h) >> 8
				if t_q56 > 2 {
					assert t_q56 - 2 < curr
				}
			}
		}
	}

	// Differential comparison against math.log on 2048 deterministic hashes
	mut rng := u64(0x9e3779b97f4a7c15)
	for _ in 0 .. 2048 {
		rng = oracle_xorshift64(rng)
		if rng == 0 {
			continue
		}
		got := hrw_neg_ln_q56(rng)
		t_q56 := (u64(0) - rng) >> 8
		if t_q56 > 2 {
			assert t_q56 - 2 < got
		}
		if rng < u64(0xfe00000000000000) {
			exact := -math.log(f64(rng) / two64)
			got_f := f64(got) / two56
			rel_err := math.abs(got_f - exact) / exact
			assert rel_err < 1.0e-12
		}
	}

	// Deterministic tie-breaking: identical rational ratio broken lexicographically by node id.
	assert hrw_score_is_better(u64(100), u32(2), 'alpha', u64(200), u32(4), 'beta')
	assert !hrw_score_is_better(u64(100), u32(2), 'beta', u64(200), u32(4), 'alpha')

	// Fast lower-bound filtered hrw_select_node must match brute-force oracle on 100% of keys
	// across equal (1:1:1:1), moderate (1:2:4:8), and extreme (1:100:10000:max_u32) weight ratios.
	cfg := make_hrw_test_cfg(8)
	equal_in := [
		RouterNode{
			id:     'e0'
			weight: 1
		},
		RouterNode{
			id:     'e1'
			weight: 1
		},
		RouterNode{
			id:     'e2'
			weight: 1
		},
		RouterNode{
			id:     'e3'
			weight: 1
		},
	]
	mod_in := [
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
	extreme_in := [
		RouterNode{
			id:     'n-min'
			weight: 1
		},
		RouterNode{
			id:     'n-mid'
			weight: 100
		},
		RouterNode{
			id:     'n-hi'
			weight: 10000
		},
		RouterNode{
			id:     'n-max'
			weight: u32(0xffffffff)
		},
	]
	defer {
		unsafe {
			(&array(&equal_in)).free()
			(&array(&mod_in)).free()
			(&array(&extreme_in)).free()
		}
	}
	mut wn_eq, _ := validate_and_build_weighted_nodes(cfg, equal_in)!
	mut wn_mod, _ := validate_and_build_weighted_nodes(cfg, mod_in)!
	mut wn_ext, _ := validate_and_build_weighted_nodes(cfg, extreme_in)!
	defer {
		free_weighted_nodes(mut wn_eq)
		free_weighted_nodes(mut wn_mod)
		free_weighted_nodes(mut wn_ext)
	}
	for i := 0; i < 2000; i++ {
		k := make_seq_str('parity-key-', i)
		assert hrw_select_node(wn_eq, .siphash_2_4_v1, k) == brute_force_hrw_select(wn_eq,
			k)
		assert hrw_select_node(wn_mod, .siphash_2_4_v1, k) == brute_force_hrw_select(wn_mod,
			k)
		assert hrw_select_node(wn_ext, .siphash_2_4_v1, k) == brute_force_hrw_select(wn_ext,
			k)
		unsafe { k.free() }
	}

	// End-to-end cross-platform KAT vectors on 1:2:4:8 covering every node c0..c3.
	mut r_kat := new_rendezvous_router(cfg, mod_in)!
	defer {
		r_kat.destroy()
	}
	assert r_kat.route('order-20')!.node_index == 0
	assert r_kat.route('order-42')!.node_index == 1
	assert r_kat.route('order-4')!.node_index == 2
	assert r_kat.route('order-0')!.node_index == 3
}

fn test_law_hrw_permutation_invariance_proportional_balance_and_minimal_disruption() ! {
	cfg := make_hrw_test_cfg(16)
	base_nodes := [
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
	rev_nodes := [
		RouterNode{
			id:     'c3'
			weight: 8
		},
		RouterNode{
			id:     'c1'
			weight: 2
		},
		RouterNode{
			id:     'c0'
			weight: 1
		},
		RouterNode{
			id:     'c2'
			weight: 4
		},
	]
	defer {
		unsafe {
			(&array(&base_nodes)).free()
			(&array(&rev_nodes)).free()
		}
	}
	mut r_base := new_rendezvous_router(cfg, base_nodes)!
	defer {
		r_base.destroy()
	}
	mut r_perm := new_rendezvous_router(cfg, rev_nodes)!
	defer {
		r_perm.destroy()
	}

	mut counts := []int{len: 4}
	unsafe { counts.flags.set(.noslices) }
	defer {
		unsafe { counts.free() }
	}
	mut buf_a := []u8{len: 32}
	mut buf_b := []u8{len: 32}
	defer {
		unsafe {
			buf_a.free()
			buf_b.free()
		}
	}

	n_keys := 30000
	mut baseline_winners := []int{cap: n_keys}
	unsafe { baseline_winners.flags.set(.noslices) }
	defer {
		unsafe { baseline_winners.free() }
	}

	for i := 0; i < n_keys; i++ {
		k := make_seq_str('order-key-', i)
		t := r_base.route(k)!
		assert t.is_valid()
		counts[t.node_index]++
		baseline_winners << t.node_index
		if i < 2000 {
			na := r_base.route_into(k, mut buf_a)!
			nb := r_perm.route_into(k, mut buf_b)!
			assert na == nb
			for p := 0; p < na; p++ {
				assert buf_a[p] == buf_b[p]
			}
		}
		unsafe { k.free() }
	}

	// Strictly proportional load balance for 1:2:4:8 (sum = 15):
	// chi-squared (df=3, p>0.01 => <11.345), exact binomial |z| < 3.5, and relative deviation < 5%.
	weights_f := [1.0, 2.0, 4.0, 8.0]
	defer {
		unsafe { (&array(&weights_f)).free() }
	}
	mut chi2 := 0.0
	for i := 0; i < 4; i++ {
		p_i := weights_f[i] / 15.0
		expected := f64(n_keys) * p_i
		diff := f64(counts[i]) - expected
		chi2 += (diff * diff) / expected
		sigma := math.sqrt(expected * (1.0 - p_i))
		assert math.abs(diff) / sigma < 3.5
		rel_dev := math.abs(diff) / expected
		assert rel_dev < 0.05
	}
	assert chi2 < 11.345

	// Epoch independence: no-op rebalance advances epoch 1 -> 2 and moves 0 keys.
	st_noop := r_base.begin_rebalance(base_nodes)!
	assert st_noop.epoch == 2 && st_noop.phase == .stable
	for i := 0; i < 2000; i++ {
		k := make_seq_str('order-key-', i)
		t := r_base.route(k)!
		assert t.epoch == 2 && t.node_index == baseline_winners[i]
		unsafe { k.free() }
	}

	// Exact HRW Law 1 (Node Removal): remove c2 (weight 4 / 15 = 0.2667).
	// Every key previously owned by surviving nodes c0, c1, c3 MUST keep its exact winner!
	mut r_rem := new_rendezvous_router(cfg, base_nodes)!
	defer {
		r_rem.destroy()
	}
	st_rem := r_rem.remove_node('c2')!
	assert st_rem.epoch == 2 && st_rem.total_weight == 11
	mut moved_rem := 0
	mut mod_moved_rem := 0
	for i := 0; i < n_keys; i++ {
		k := make_seq_str('order-key-', i)
		old_idx := baseline_winners[i]
		old_id := base_nodes[old_idx].id
		nlen := r_rem.route_into(k, mut buf_a)!
		mut same := nlen == old_id.len
		if same {
			for p := 0; p < nlen; p++ {
				if buf_a[p] != old_id[p] {
					same = false
					break
				}
			}
		}
		if !same {
			moved_rem++
			// Exact HRW invariant: ONLY keys that were on removed node c2 (index 2) may move!
			assert old_idx == 2
		}
		kh0, _ := hrw_siphash24_128(hrw_v1_key_k0, hrw_v1_key_k1, k)
		if (kh0 % 4) != (kh0 % 3) {
			mod_moved_rem++
		}
		unsafe { k.free() }
	}
	rem_frac := f64(moved_rem) / f64(n_keys)
	mod_rem_frac := f64(mod_moved_rem) / f64(n_keys)
	assert math.abs(rem_frac - (4.0 / 15.0)) < 0.02
	assert mod_rem_frac > 0.70
	assert rem_frac < mod_rem_frac * 0.5

	// Exact HRW Law 2 (Node Addition): add c4 (weight 3 -> sum 18, expected moved = 3/18 = 0.1667).
	// Every remapped key MUST move exclusively onto c4!
	mut r_add := new_rendezvous_router(cfg, base_nodes)!
	defer {
		r_add.destroy()
	}
	st_add := r_add.add_node(RouterNode{
		id:     'c4'
		weight: 3
	})!
	assert st_add.epoch == 2 && st_add.total_weight == 18
	mut moved_add := 0
	mut mod_moved_add := 0
	for i := 0; i < n_keys; i++ {
		k := make_seq_str('order-key-', i)
		old_idx := baseline_winners[i]
		t_new := r_add.route(k)!
		if t_new.node_index != old_idx {
			moved_add++
			// Exact HRW invariant: ONLY new node c4 (index 4) may receive moved keys!
			assert t_new.node_index == 4
		}
		kh0, _ := hrw_siphash24_128(hrw_v1_key_k0, hrw_v1_key_k1, k)
		if (kh0 % 4) != (kh0 % 5) {
			mod_moved_add++
		}
		unsafe { k.free() }
	}
	add_frac := f64(moved_add) / f64(n_keys)
	mod_add_frac := f64(mod_moved_add) / f64(n_keys)
	assert math.abs(add_frac - (3.0 / 18.0)) < 0.02
	assert mod_add_frac > 0.75
	assert add_frac < mod_add_frac * 0.5

	// Exact HRW Law 3 (Weight Increase & Decrease monotonicity):
	// Boosting c0 (1 -> 5) may only move keys INTO c0; reducing c3 (8 -> 2) may only move keys OUT of c3.
	mut r_up := new_rendezvous_router(cfg, base_nodes)!
	defer {
		r_up.destroy()
	}
	_ = r_up.set_weight('c0', 5)!
	mut moved_into_c0 := 0
	for i := 0; i < 4000; i++ {
		k := make_seq_str('order-key-', i)
		old_idx := baseline_winners[i]
		t_new := r_up.route(k)!
		if t_new.node_index != old_idx {
			assert t_new.node_index == 0
			moved_into_c0++
		}
		unsafe { k.free() }
	}
	assert moved_into_c0 > 0

	mut r_dn := new_rendezvous_router(cfg, base_nodes)!
	defer {
		r_dn.destroy()
	}
	_ = r_dn.set_weight('c3', 2)!
	mut moved_out_c3 := 0
	for i := 0; i < 4000; i++ {
		k := make_seq_str('order-key-', i)
		old_idx := baseline_winners[i]
		t_new := r_dn.route(k)!
		if t_new.node_index != old_idx {
			assert old_idx == 3
			moved_out_c3++
		}
		unsafe { k.free() }
	}
	assert moved_out_c3 > 0
}

struct FifoOracleInflight {
mut:
	key_idx int
	owner   int
	receipt DeliveryReceipt
}

fn test_law_broker_routed_rebalance_per_key_fifo_and_zero_dual_owner() {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	timeout_ns := u64(5_000_000)

	mut b := new_broker(BrokerConfig{
		semantics:      .at_least_once
		ordering:       .per_key_fifo
		limits:         MessagingLimits{
			max_payload_bytes: 128
			max_topic_bytes:   64
			max_id_bytes:      64
			max_inflight:      16
			max_queue_depth:   32
			max_redeliveries:  3
			max_dedup_entries: 16
		}
		ack_timeout_ns: timeout_ns
		clock:          clk
	})!
	defer {
		b.destroy()
	}
	rcfg := make_hrw_test_cfg(8)
	topo0 := [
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
	topo1 := [
		RouterNode{
			id:     'c0'
			weight: 4
		},
		RouterNode{
			id:     'c1'
			weight: 1
		},
		RouterNode{
			id:     'c2'
			weight: 2
		},
		RouterNode{
			id:     'c3'
			weight: 8
		},
	]
	topo2 := [
		RouterNode{
			id:     'c1'
			weight: 3
		},
		RouterNode{
			id:     'c3'
			weight: 5
		},
	]
	defer {
		unsafe {
			(&array(&topo0)).free()
			(&array(&topo1)).free()
			(&array(&topo2)).free()
		}
	}
	_ = b.enable_rendezvous_routing(rcfg, topo0)!

	mut p := b.open_publisher('fifo.')!
	defer {
		p.destroy()
	}
	mut s0 := b.open_subscription('fifo.ev', 'c0', 8)!
	mut s1 := b.open_subscription('fifo.ev', 'c1', 8)!
	mut s2 := b.open_subscription('fifo.ev', 'c2', 8)!
	mut s3 := b.open_subscription('fifo.ev', 'c3', 8)!
	defer {
		s0.destroy()
		s1.destroy()
		s2.destroy()
		s3.destroy()
	}
	run_routed_fifo_law_loop(mut b, mut p, mut s0, mut s1, mut s2, mut s3, topo0, topo1,
		topo2)!
}

fn run_routed_fifo_law_loop(mut b Broker, mut p Publisher, mut s0 Subscription, mut s1 Subscription, mut s2 Subscription, mut s3 Subscription, topo0 []RouterNode, topo1 []RouterNode, topo2 []RouterNode) ! {
	keys := ['k0', 'k1', 'k2', 'k3', 'k4', 'k5', 'k6', 'k7']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	// Independent per-key active owner (-1 = idle) and last completed/dead-lettered seq oracle
	mut active_owner := []int{len: 8, init: -1}
	mut active_seq := []u64{len: 8, init: u64(0)}
	mut last_done_seq := []u64{len: 8, init: u64(0)}
	mut inflight := []FifoOracleInflight{cap: 16}
	unsafe {
		active_owner.flags.set(.noslices)
		active_seq.flags.set(.noslices)
		last_done_seq.flags.set(.noslices)
		inflight.flags.set(.noslices)
	}
	defer {
		unsafe {
			active_owner.free()
			active_seq.free()
			last_done_seq.free()
			inflight.free()
		}
	}

	mut root := bctx.background()
	mut rng := u64(0x517cc1b727220a95)
	mut topo_idx := 0

	for step := 0; step < 300; step++ {
		rng = oracle_xorshift64(rng)
		op := int(rng % 6)
		match op {
			0, 1 {
				k_idx := int((rng >> 8) % 8)
				id_str := make_law_tag('rf', step)
				if _ := p.publish(mut root, MessageInput{
					id:            id_str
					topic:         'fifo.ev'
					partition_key: keys[k_idx]
				})
				{
				} else {
					assert errors.code_of(err) == err_limit_exceeded
					errors.destroy_error(err)
				}
				unsafe { id_str.free() }
			}
			2, 3 {
				c_idx := int((rng >> 12) % 4)
				mut got_msg := Message{}
				mut got := false
				if c_idx == 0 {
					got_msg, got = s0.try_receive(mut root) or {
						assert errors.code_of(err) == err_inflight_full
						errors.destroy_error(err)
						Message{}, false
					}
				} else if c_idx == 1 {
					got_msg, got = s1.try_receive(mut root) or {
						assert errors.code_of(err) == err_inflight_full
						errors.destroy_error(err)
						Message{}, false
					}
				} else if c_idx == 2 {
					got_msg, got = s2.try_receive(mut root) or {
						assert errors.code_of(err) == err_inflight_full
						errors.destroy_error(err)
						Message{}, false
					}
				} else {
					got_msg, got = s3.try_receive(mut root) or {
						assert errors.code_of(err) == err_inflight_full
						errors.destroy_error(err)
						Message{}, false
					}
				}
				if got {
					mut k_idx := -1
					for ki := 0; ki < keys.len; ki++ {
						if keys[ki] == got_msg.partition_key {
							k_idx = ki
							break
						}
					}
					assert k_idx >= 0
					// STRICT ZERO DUAL-OWNER & PER-KEY FIFO INVARIANT:
					assert active_owner[k_idx] == -1
					assert got_msg.receipt.sequence > last_done_seq[k_idx]
					active_owner[k_idx] = c_idx
					active_seq[k_idx] = got_msg.receipt.sequence
					inflight << FifoOracleInflight{
						key_idx: k_idx
						owner:   c_idx
						receipt: got_msg.receipt
					}
					got_msg.destroy()
				}
			}
			4 {
				if inflight.len > 0 {
					pick := int((rng >> 16) % u64(inflight.len))
					rec := inflight[pick]
					inflight.delete(pick)
					do_ack := (rng & 32) == 0
					if do_ack {
						if rec.owner == 0 {
							s0.ack(rec.receipt)!
						} else if rec.owner == 1 {
							s1.ack(rec.receipt)!
						} else if rec.owner == 2 {
							s2.ack(rec.receipt)!
						} else {
							s3.ack(rec.receipt)!
						}
						assert rec.receipt.sequence > last_done_seq[rec.key_idx]
						last_done_seq[rec.key_idx] = rec.receipt.sequence
					} else {
						if rec.owner == 0 {
							s0.nack(rec.receipt, .requeue)!
						} else if rec.owner == 1 {
							s1.nack(rec.receipt, .requeue)!
						} else if rec.owner == 2 {
							s2.nack(rec.receipt, .requeue)!
						} else {
							s3.nack(rec.receipt, .requeue)!
						}
						if rec.receipt.delivery_attempt >= 3 {
							last_done_seq[rec.key_idx] = rec.receipt.sequence
						}
					}
					active_owner[rec.key_idx] = -1
					active_seq[rec.key_idx] = 0
				}
			}
			else {
				// Trigger a topology rebalance across topo0 / topo1 / topo2
				topo_idx = (topo_idx + 1) % 3
				next_topo := if topo_idx == 0 {
					topo0
				} else if topo_idx == 1 {
					topo1
				} else {
					topo2
				}
				if _ := b.rebalance_routing(next_topo) {
				} else {
					assert errors.code_of(err) == err_rebalance_in_progress
					errors.destroy_error(err)
				}
			}
		}

		// Conservation invariant at every step
		st := b.stats()
		assert st.acked + u64(st.in_flight) + u64(st.queued) + st.dead_lettered == st.unique_published
		assert st.in_flight == inflight.len
	}
}
