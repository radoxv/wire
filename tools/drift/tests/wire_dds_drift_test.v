module main

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import drift_v
import observe
import time
import wire.dds
import x.json2

fn make_drift_dds_schema() !schema.Schema {
	fields := [
		schema.FieldSpec{
			id:          1
			name:        'v'
			kind:        .i64_t
			requirement: .required
		},
	]
	defer {
		unsafe { (&array(&fields)).free() }
	}
	return schema.new_schema('DriftDdsMsg', schema.SchemaVersion{
		major: 1
	}, fields, schema.SchemaLimits{
		max_fields:     4
		max_name_bytes: 32
	})
}

fn run_dds_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	mut sc := make_drift_dds_schema()!
	defer {
		sc.destroy()
	}

	match op {
		'dds_rxo_compatible' {
			offered := dds.Qos{
				reliability:   .reliable
				durability:    .transient_local
				history:       .keep_last
				history_depth: 1
				deadline_ns:   5_000_000
				max_samples:   2
			}
			requested := dds.Qos{
				reliability:   .best_effort
				durability:    .volatile
				history:       .keep_last
				history_depth: 1
				deadline_ns:   10_000_000
				max_samples:   2
			}
			bool_out = dds.is_rxo_compatible(offered, requested)!
		}
		'dds_rxo_reliability_incompatible' {
			mut p := dds.new_participant(dds.ParticipantConfig{
				domain_id:   0
				max_topics:  2
				max_readers: 2
				clock:       clk
			})!
			defer {
				p.destroy()
			}
			topic_qos := dds.Qos{
				reliability:   .reliable
				durability:    .volatile
				history:       .keep_last
				history_depth: 1
				deadline_ns:   10_000_000
				max_samples:   2
			}
			mut topic := p.create_topic(dds.TopicSpec{
				name:              'rt/rel'
				type_name:         'DriftDdsMsg'
				qos:               topic_qos
				max_payload_bytes: 32
			}, &sc)!
			defer {
				topic.destroy()
			}
			if mut w := p.open_writer(&topic, dds.Qos{
				reliability:   .best_effort
				durability:    .volatile
				history:       .keep_last
				history_depth: 1
				deadline_ns:   10_000_000
				max_samples:   2
			})
			{
				w.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'dds_rxo_deadline_incompatible' {
			offered := dds.Qos{
				reliability:   .reliable
				durability:    .volatile
				history:       .keep_last
				history_depth: 1
				deadline_ns:   20_000_000
				max_samples:   2
			}
			requested := dds.Qos{
				reliability:   .reliable
				durability:    .volatile
				history:       .keep_last
				history_depth: 1
				deadline_ns:   10_000_000
				max_samples:   2
			}
			bool_out = dds.is_rxo_compatible(offered, requested)!
		}
		'dds_keep_last_lost_samples' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut p := dds.new_participant(dds.ParticipantConfig{
				domain_id:   0
				max_topics:  2
				max_readers: 2
				clock:       clk
			})!
			defer {
				p.destroy()
			}
			qos := dds.Qos{
				reliability:   .reliable
				durability:    .volatile
				history:       .keep_last
				history_depth: lim
				deadline_ns:   10_000_000
				max_samples:   lim
			}
			mut topic := p.create_topic(dds.TopicSpec{
				name:              'rt/kl'
				type_name:         'DriftDdsMsg'
				qos:               qos
				max_payload_bytes: 32
			}, &sc)!
			defer {
				topic.destroy()
			}
			mut w := p.open_writer(&topic, qos)!
			defer {
				w.destroy()
			}
			mut r := p.open_reader(&topic, qos)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			mut payload := [u8(1), 2]
			defer {
				unsafe { payload.free() }
			}
			for _ in 0 .. lim + 1 {
				_ = w.write(mut root, payload)!
			}
			int_out = i64(r.buffered())
			int_sec = i64(r.lost_samples())
		}
		'dds_keep_all_full_atomic' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut p := dds.new_participant(dds.ParticipantConfig{
				domain_id:   0
				max_topics:  2
				max_readers: 2
				clock:       clk
			})!
			defer {
				p.destroy()
			}
			qos := dds.Qos{
				reliability: .reliable
				durability:  .volatile
				history:     .keep_all
				deadline_ns: 10_000_000
				max_samples: lim
			}
			mut topic := p.create_topic(dds.TopicSpec{
				name:              'rt/ka'
				type_name:         'DriftDdsMsg'
				qos:               qos
				max_payload_bytes: 32
			}, &sc)!
			defer {
				topic.destroy()
			}
			mut w := p.open_writer(&topic, qos)!
			defer {
				w.destroy()
			}
			mut r := p.open_reader(&topic, qos)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			mut payload := [u8(1)]
			defer {
				unsafe { payload.free() }
			}
			for _ in 0 .. lim {
				_ = w.write(mut root, payload)!
			}
			if _ := w.write(mut root, payload) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(r.buffered())
		}
		'dds_domain_mismatch' {
			mut p0 := dds.new_participant(dds.ParticipantConfig{
				domain_id:   0
				max_topics:  2
				max_readers: 2
				clock:       clk
			})!
			defer {
				p0.destroy()
			}
			mut p1 := dds.new_participant(dds.ParticipantConfig{
				domain_id:   1
				max_topics:  2
				max_readers: 2
				clock:       clk
			})!
			defer {
				p1.destroy()
			}
			qos := dds.Qos{
				reliability:   .reliable
				durability:    .volatile
				history:       .keep_last
				history_depth: 1
				deadline_ns:   10_000_000
				max_samples:   2
			}
			mut topic := p0.create_topic(dds.TopicSpec{
				name:              'rt/dom'
				type_name:         'DriftDdsMsg'
				qos:               qos
				max_payload_bytes: 32
			}, &sc)!
			defer {
				topic.destroy()
			}
			if mut w := p1.open_writer(&topic, qos) {
				w.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'dds_missed_deadline_counted' {
			mut p := dds.new_participant(dds.ParticipantConfig{
				domain_id:   0
				max_topics:  2
				max_readers: 2
				clock:       clk
			})!
			defer {
				p.destroy()
			}
			qos := dds.Qos{
				reliability:   .reliable
				durability:    .volatile
				history:       .keep_last
				history_depth: 1
				deadline_ns:   5_000_000
				max_samples:   2
			}
			mut topic := p.create_topic(dds.TopicSpec{
				name:              'rt/dl'
				type_name:         'DriftDdsMsg'
				qos:               qos
				max_payload_bytes: 32
			}, &sc)!
			defer {
				topic.destroy()
			}
			mut r := p.open_reader(&topic, qos)!
			defer {
				r.destroy()
			}
			mc.advance(10 * time.millisecond)!
			bool_out = r.check_deadline()!
			int_out = i64(r.missed_deadlines())
		}
		'dds_qos_unset_rejected' {
			if _ := (dds.Qos{}).validate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'dds_persistent_durability_rejected' {
			bool_out = dds.is_durable()
			mut p := dds.new_participant(dds.ParticipantConfig{
				domain_id:   0
				max_topics:  2
				max_readers: 2
				clock:       clk
			})!
			defer {
				p.destroy()
			}
			if mut topic := p.create_topic(dds.TopicSpec{
				name:              'rt/persist'
				type_name:         'DriftDdsMsg'
				qos:               dds.Qos{
					reliability:   .reliable
					durability:    .persistent
					history:       .keep_last
					history_depth: 1
					deadline_ns:   10_000_000
					max_samples:   2
				}
				max_payload_bytes: 32
			}, &sc)
			{
				topic.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		else {
			return error('unsupported dds drift op: ${op}')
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

fn test_wire_dds_contract() ! {
	cases := [
		'rxo-compatible-when-offered-exceeds-requested',
		'rxo-incompatible-reliability-rejected',
		'rxo-incompatible-deadline-rejected',
		'keep-last-eviction-counts-lost-samples',
		'keep-all-full-fails-closed-atomic',
		'domain-mismatch-rejected',
		'reader-detects-missed-deadline',
		'qos-unset-rejected',
		'unsupported-persistent-durability-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-dds'
		test:     'tools.drift.tests.wire_dds_drift_test#test_wire_dds_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_dds_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
