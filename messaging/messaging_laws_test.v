module messaging

import base.clock
import base.context as bctx
import base.errors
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
