module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import inspect
import observe
import time
import wire.threadmesh
import x.json2

struct DriftThreadProvider {
mut:
	info threadmesh.NodeInfo
}

fn drift_thread_attach(self voidptr, mut ctx bctx.Context, ds &threadmesh.DatasetRef) ! {
	_ = self
	_ = ctx
	_ = ds
}

fn drift_thread_status(self voidptr, mut ctx bctx.Context) !threadmesh.NodeInfo {
	_ = ctx
	p := unsafe { &DriftThreadProvider(self) }
	return p.info
}

fn drift_thread_detach(self voidptr) ! {
	_ = self
}

fn make_nonzero_digest() inspect.Digest {
	seed := [u8(0x12), 0x34]
	defer {
		unsafe { seed.free() }
	}
	return inspect.sha256_bytes(seed)
}

fn net_state_str(s threadmesh.NetworkState) string {
	return match s {
		.unset { 'unset' }
		.uncommissioned { 'uncommissioned' }
		.commissioned_offline { 'commissioned_offline' }
		.attached { 'attached' }
		.partitioned { 'partitioned' }
	}
}

fn run_threadmesh_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut hex_out := ''
	observed_writes := []string{}

	match op {
		'thread_dataset_valid' {
			ch := u8(ctx.when_int(case_id, 'int_input')!)
			mut ds := threadmesh.new_dataset_ref('ot-ds', ch, 0x1234, 'MeshNet', 1, make_nonzero_digest())!
			defer {
				ds.destroy()
			}
			bool_out = ds.exposes_raw_key_material()
			bool_sec = threadmesh.implements_mesh_routing()
		}
		'thread_dataset_bad_channel' {
			ch := u8(ctx.when_int(case_id, 'int_input')!)
			if _ := threadmesh.new_dataset_ref('ot-ds', ch, 0x1234, 'MeshNet', 1, make_nonzero_digest()) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'thread_dataset_zero_digest' {
			if _ := threadmesh.new_dataset_ref('ot-ds', 15, 0x1234, 'MeshNet', 1, inspect.Digest{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'thread_uncertified_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 10_000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftThreadProvider{}
			if _ := threadmesh.new_network(threadmesh.NetworkConfig{
				certification_policy: .require_certified
				max_status_age_ns:    1000
				clock:                clk_ref
			}, threadmesh.ThreadProviderRef{
				self:               &mock
				attach_fn:          drift_thread_attach
				status_fn:          drift_thread_status
				detach_fn:          drift_thread_detach
				is_certified_stack: false
				stack_name:         'uncert'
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
		'thread_attach_and_status' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 10_000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftThreadProvider{
				info: threadmesh.NodeInfo{
					rloc16:           0x0400
					role:             .leader
					partition_id:     1
					observed_mono_ns: 9_500
				}
			}
			mut net := threadmesh.new_network(threadmesh.NetworkConfig{
				certification_policy: .require_certified
				max_status_age_ns:    2_000
				clock:                clk_ref
			}, threadmesh.ThreadProviderRef{
				self:               &mock
				attach_fn:          drift_thread_attach
				status_fn:          drift_thread_status
				detach_fn:          drift_thread_detach
				is_certified_stack: true
				stack_name:         'cert-ot'
			})!
			defer {
				net.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			mut ds := threadmesh.new_dataset_ref('ot-ds', 15, 0x1234, 'MeshNet', 1, make_nonzero_digest())!
			defer {
				ds.destroy()
			}
			net.attach(mut bctx_val, &ds)!
			info := net.status(mut bctx_val)!
			status = net_state_str(net.state())
			bool_out = info.is_fresh(10_000, 2_000)
		}
		'thread_stale_status_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 10_000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftThreadProvider{
				info: threadmesh.NodeInfo{
					rloc16:           0x0400
					role:             .router
					partition_id:     1
					observed_mono_ns: 1_000
				}
			}
			mut net := threadmesh.new_network(threadmesh.NetworkConfig{
				certification_policy: .require_certified
				max_status_age_ns:    2_000
				clock:                clk_ref
			}, threadmesh.ThreadProviderRef{
				self:               &mock
				attach_fn:          drift_thread_attach
				status_fn:          drift_thread_status
				detach_fn:          drift_thread_detach
				is_certified_stack: true
				stack_name:         'cert-ot'
			})!
			defer {
				net.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			mut ds := threadmesh.new_dataset_ref('ot-ds', 15, 0x1234, 'MeshNet', 1, make_nonzero_digest())!
			defer {
				ds.destroy()
			}
			net.attach(mut bctx_val, &ds)!
			if _ := net.status(mut bctx_val) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'thread_detach_ok' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 10_000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftThreadProvider{}
			mut net := threadmesh.new_network(threadmesh.NetworkConfig{
				certification_policy: .require_certified
				max_status_age_ns:    2_000
				clock:                clk_ref
			}, threadmesh.ThreadProviderRef{
				self:               &mock
				attach_fn:          drift_thread_attach
				status_fn:          drift_thread_status
				detach_fn:          drift_thread_detach
				is_certified_stack: true
				stack_name:         'cert-ot'
			})!
			defer {
				net.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			mut ds := threadmesh.new_dataset_ref('ot-ds', 15, 0x1234, 'MeshNet', 1, make_nonzero_digest())!
			defer {
				ds.destroy()
			}
			net.attach(mut bctx_val, &ds)!
			net.detach()!
			status = net_state_str(net.state())
		}
		'thread_status_unattached_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 10_000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftThreadProvider{}
			mut net := threadmesh.new_network(threadmesh.NetworkConfig{
				certification_policy: .require_certified
				max_status_age_ns:    2_000
				clock:                clk_ref
			}, threadmesh.ThreadProviderRef{
				self:               &mock
				attach_fn:          drift_thread_attach
				status_fn:          drift_thread_status
				detach_fn:          drift_thread_detach
				is_certified_stack: true
				stack_name:         'cert-ot'
			})!
			defer {
				net.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			if _ := net.status(mut bctx_val) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'thread_dataset_all_zero_bytes_digest' {
			zero_d := inspect.digest_from_hex('0000000000000000000000000000000000000000000000000000000000000000')!
			if _ := threadmesh.new_dataset_ref('ot-ds', 15, 0x1234, 'MeshNet', 1, zero_d) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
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
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['hex_output'] = json2.Any(hex_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_threadmesh_contract() ! {
	cases := [
		'dataset-ref-valid-and-no-raw-keys',
		'dataset-ref-rejects-channel-out-of-range',
		'dataset-ref-rejects-zero-pan-or-digest',
		'network-rejects-uncertified-stack-when-required',
		'network-attach-and-fresh-status',
		'network-rejects-stale-node-info',
		'network-detach-transitions-state',
		'network-status-before-attach-rejected',
		'dataset-rejects-all-zero-initialized-digest',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-threadmesh'
		test:     'tools.drift.tests.wire_threadmesh_drift_test#test_wire_threadmesh_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_threadmesh_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
