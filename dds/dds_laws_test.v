module dds

import base.clock
import base.context as bctx
import codec.schema
import observe
import time

fn law_xorshift64(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

fn oracle_rxo(offered Qos, requested Qos) bool {
	return int(offered.reliability) >= int(requested.reliability)
		&& int(offered.durability) >= int(requested.durability)
		&& offered.deadline_ns <= requested.deadline_ns
}

fn test_law_rxo_partial_order() ! {
	rels := [ReliabilityKind.best_effort, .reliable]
	durs := [DurabilityKind.volatile, .transient_local]
	deadlines := [u64(1_000), 5_000, 10_000]
	defer {
		unsafe {
			(&array(&rels)).free()
			(&array(&durs)).free()
			(&array(&deadlines)).free()
		}
	}

	mut grid := []Qos{cap: 16}
	unsafe { grid.flags.set(.noslices) }
	defer {
		unsafe { grid.free() }
	}
	for r in rels {
		for d in durs {
			for dl in deadlines {
				grid << Qos{
					reliability:   r
					durability:    d
					history:       .keep_last
					history_depth: 1
					deadline_ns:   dl
					max_samples:   2
				}
			}
		}
	}

	for a in grid {
		// Reflexive
		assert is_rxo_compatible(a, a)!
		for b in grid {
			ab := is_rxo_compatible(a, b)!
			assert ab == oracle_rxo(a, b)
			for c in grid {
				bc := is_rxo_compatible(b, c)!
				ac := is_rxo_compatible(a, c)!
				// Transitive
				if ab && bc {
					assert ac
				}
			}
		}
	}
}

fn test_law_keep_last_sample_conservation() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	run_dds_law_inner(clk)
}

fn run_dds_law_inner(clk observe.ClockRef) {
	mut p := new_participant(ParticipantConfig{
		domain_id:   0
		max_topics:  2
		max_readers: 2
		clock:       clk
	}) or {
		panic(err)
	}

	fields := [
		schema.FieldSpec{
			id:          1
			name:        'seq'
			kind:        .u64_t
			requirement: .required
		},
	]
	mut sc := schema.new_schema('LawMsg', schema.SchemaVersion{
		major: 1
	}, fields, schema.SchemaLimits{
		max_fields:     4
		max_name_bytes: 32
	}) or {
		panic(err)
	}
	unsafe { (&array(&fields)).free() }

	depth := 3
	qos := Qos{
		reliability:   .reliable
		durability:    .volatile
		history:       .keep_last
		history_depth: depth
		deadline_ns:   10_000_000
		max_samples:   4
	}
	mut topic := p.create_topic(TopicSpec{
		name:              'law/topic'
		type_name:         'LawMsg'
		qos:               qos
		max_payload_bytes: 16
	}, &sc) or {
		panic(err)
	}
	mut w := p.open_writer(&topic, qos) or {
		panic(err)
	}
	mut r := p.open_reader(&topic, qos) or {
		panic(err)
	}

	run_dds_law_loop(mut w, mut r, depth) or {
		panic(err)
	}

	r.destroy()
	w.destroy()
	topic.destroy()
	sc.destroy()
	p.destroy()
}

fn run_dds_law_loop(mut w DataWriter, mut r DataReader, depth int) ! {
	mut root := bctx.background()
	mut oracle_q := []u64{cap: depth}
	unsafe { oracle_q.flags.set(.noslices) }
	defer {
		unsafe { oracle_q.free() }
	}

	mut total_written := u64(0)
	mut taken := u64(0)
	mut rng := u64(0x9e3779b97f4a7c15)

	mut payload := [u8(0)]
	defer {
		unsafe { payload.free() }
	}
	for step in 0 .. 100 {
		rng = law_xorshift64(rng)
		if (rng % 3) != 0 {
			payload[0] = u8(step & 0xff)
			seq := w.write(mut root, payload)!
			total_written++
			if oracle_q.len >= depth {
				for i := 1; i < oracle_q.len; i++ {
					oracle_q[i - 1] = oracle_q[i]
				}
				unsafe { oracle_q.trim(oracle_q.len - 1) }
			}
			oracle_q << seq
		} else {
			mut s, ok := r.take()!
			if ok {
				assert oracle_q.len > 0
				assert s.sequence == oracle_q[0]
				s.destroy()
				for i := 1; i < oracle_q.len; i++ {
					oracle_q[i - 1] = oracle_q[i]
				}
				unsafe { oracle_q.trim(oracle_q.len - 1) }
				taken++
			} else {
				assert oracle_q.len == 0
			}
		}
		assert r.buffered() == oracle_q.len
		assert taken + u64(r.buffered()) + r.lost_samples() == total_written
	}
}
