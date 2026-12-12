module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import time
import wire.discovery
import x.json2

struct DriftDiscProvider {
mut:
	calls       int
	mode        int
	partial     bool
	prov_errors int
	ttl_sec     u32
}

fn drift_disc_query(self voidptr, mut ctx bctx.Context, service_type string, max_entries int) !discovery.DiscoveryResult {
	_ = ctx
	_ = max_entries
	mut p := unsafe { &DriftDiscProvider(self) }
	p.calls++
	if p.mode == 1 {
		s0 := discovery.Service{
			service_type:  service_type
			instance_name: 'bad-zero'
			domain:        'local'
			host:          'bad.local'
			port:          0
			ttl_sec:       30
			trust:         .unverified_hint
		}
		svcs := [s0]
		defer {
			unsafe { (&array(&svcs)).free() }
		}
		return discovery.new_discovery_result(svcs, false, 0, false)
	}
	if p.mode == 2 {
		s0 := discovery.Service{
			service_type:  service_type
			instance_name: 's1'
			domain:        'local'
			host:          's1.local'
			port:          1883
			ttl_sec:       p.ttl_sec
			trust:         .unverified_hint
		}
		s1 := discovery.Service{
			service_type:  service_type
			instance_name: 's2'
			domain:        'local'
			host:          's2.local'
			port:          1884
			ttl_sec:       p.ttl_sec
			trust:         .unverified_hint
		}
		s2 := discovery.Service{
			service_type:  service_type
			instance_name: 's3'
			domain:        'local'
			host:          's3.local'
			port:          1885
			ttl_sec:       p.ttl_sec
			trust:         .unverified_hint
		}
		svcs := [s0, s1, s2]
		defer {
			unsafe { (&array(&svcs)).free() }
		}
		return discovery.new_discovery_result(svcs, p.partial, p.prov_errors, false)
	}
	s0 := discovery.Service{
		service_type:  service_type
		instance_name: 'sensor1'
		domain:        'local'
		host:          'sensor1.local'
		port:          8883
		ttl_sec:       p.ttl_sec
		trust:         .unverified_hint
	}
	svcs := [s0]
	defer {
		unsafe { (&array(&svcs)).free() }
	}
	return discovery.new_discovery_result(svcs, p.partial, p.prov_errors, false)
}

fn run_discovery_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	observed_writes := []string{}

	match op {
		'disc_service_type_validation' {
			arg1 := ctx.when_str(case_id, 'text_arg')!
			arg2 := ctx.when_str(case_id, 'text_secondary')!
			bool_out = discovery.is_valid_service_type(arg1)
			bool_sec = discovery.is_valid_service_type(arg2)
		}
		'disc_find_unverified_hint' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftDiscProvider{
				ttl_sec: 60
			}
			prov := discovery.DiscoveryProviderRef{
				self:     &st
				query_fn: drift_disc_query
				name:     'drift-mdns'
			}
			mut r := discovery.new_resolver(discovery.CacheConfig{
				max_entries:    4
				max_ttl_sec:    60
				max_name_bytes: 64
				clock:          clk
			}, prov)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			mut res := r.fetch(mut root, '_mqtt._tcp')!
			defer {
				res.destroy()
			}
			status = if res.services[0].trust == .unverified_hint {
				'unverified_hint'
			} else {
				'unset'
			}
			bool_out = r.authenticates_identity()
		}
		'disc_find_invalid_type' {
			arg := ctx.when_str(case_id, 'text_arg')!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftDiscProvider{
				ttl_sec: 60
			}
			prov := discovery.DiscoveryProviderRef{
				self:     &st
				query_fn: drift_disc_query
				name:     'drift-mdns'
			}
			mut r := discovery.new_resolver(discovery.CacheConfig{
				max_entries:    4
				max_ttl_sec:    60
				max_name_bytes: 64
				clock:          clk
			}, prov)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			if mut res := r.fetch(mut root, arg) {
				res.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'disc_ttl_clamp_and_evict' {
			lim := u32(ctx.when_int(case_id, 'int_limit')!)
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftDiscProvider{
				ttl_sec: 120
			}
			prov := discovery.DiscoveryProviderRef{
				self:     &st
				query_fn: drift_disc_query
				name:     'drift-mdns'
			}
			mut r := discovery.new_resolver(discovery.CacheConfig{
				max_entries:    4
				max_ttl_sec:    lim
				max_name_bytes: 64
				clock:          clk
			}, prov)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			mut res := r.fetch(mut root, '_mqtt._tcp')!
			int_out = i64(res.services[0].ttl_sec)
			res.destroy()
			mc.advance(u64(lim) * u64(1_000_000_000))!
			int_sec = i64(r.evict_expired())
		}
		'disc_cache_bounded_truncated' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftDiscProvider{
				mode:    2
				ttl_sec: 60
			}
			prov := discovery.DiscoveryProviderRef{
				self:     &st
				query_fn: drift_disc_query
				name:     'drift-mdns'
			}
			mut r := discovery.new_resolver(discovery.CacheConfig{
				max_entries:    lim
				max_ttl_sec:    60
				max_name_bytes: 64
				clock:          clk
			}, prov)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			mut res := r.fetch(mut root, '_mqtt._tcp')!
			defer {
				res.destroy()
			}
			int_out = i64(res.services.len)
			bool_out = res.truncated
		}
		'disc_partial_result_preserved' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftDiscProvider{
				ttl_sec:     60
				partial:     true
				prov_errors: 1
			}
			prov := discovery.DiscoveryProviderRef{
				self:     &st
				query_fn: drift_disc_query
				name:     'drift-mdns'
			}
			mut r := discovery.new_resolver(discovery.CacheConfig{
				max_entries:    4
				max_ttl_sec:    60
				max_name_bytes: 64
				clock:          clk
			}, prov)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			mut res := r.fetch(mut root, '_mqtt._tcp')!
			defer {
				res.destroy()
			}
			bool_out = res.partial
			int_out = i64(res.provider_errors)
		}
		'disc_zero_port_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftDiscProvider{
				mode:    1
				ttl_sec: 60
			}
			prov := discovery.DiscoveryProviderRef{
				self:     &st
				query_fn: drift_disc_query
				name:     'drift-mdns'
			}
			mut r := discovery.new_resolver(discovery.CacheConfig{
				max_entries:    4
				max_ttl_sec:    60
				max_name_bytes: 64
				clock:          clk
			}, prov)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			if mut res := r.fetch(mut root, '_mqtt._tcp') {
				res.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'disc_to_endpoint' {
			mut svc := discovery.new_service('_mqtt._tcp', 'sensor1', 'local', 'sensor1.local',
				8883, 60, 1000)!
			defer {
				svc.destroy()
			}
			mut ep := discovery.service_to_untrusted_endpoint(&svc, 'mqtts')!
			defer {
				ep.destroy()
			}
			mut dst := []u8{len: 128}
			defer {
				unsafe { dst.free() }
			}
			n := ep.format_into(mut dst)!
			text_out = dst[..n].bytestr()
		}
		'disc_cache_partial_and_withdraw' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftDiscProvider{
				ttl_sec:     60
				partial:     true
				prov_errors: 1
			}
			prov := discovery.DiscoveryProviderRef{
				self:     &st
				query_fn: drift_disc_query
				name:     'drift-mdns'
			}
			mut r := discovery.new_resolver(discovery.CacheConfig{
				max_entries:    4
				max_ttl_sec:    60
				max_name_bytes: 64
				clock:          clk
			}, prov)!
			defer {
				r.destroy()
			}
			mut root := bctx.background()
			mut res1 := r.fetch(mut root, '_mqtt._tcp')!
			res1.destroy()
			mut res2 := r.fetch(mut root, '_mqtt._tcp')!
			bool_out = res2.partial
			int_out = i64(res2.provider_errors)
			res2.destroy()
			_ = r.withdraw('_mqtt._tcp', 'sensor1')
			int_sec = i64(r.cached_len())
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
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_discovery_contract() ! {
	cases := [
		'service-type-rfc6763-valid-and-invalid',
		'find-tags-unverified-hint-and-authenticates-false',
		'find-rejects-invalid-service-type',
		'cache-clamps-ttl-and-evicts-monotonically',
		'cache-respects-max-entries-and-sets-truncated',
		'partial-result-preserves-error-count',
		'record-with-zero-port-rejected',
		'service-to-untrusted-endpoint-roundtrip',
		'cache-hit-preserves-partial-metadata-and-withdraw',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-discovery'
		test:     'tools.drift.tests.wire_discovery_drift_test#test_wire_discovery_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_discovery_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
