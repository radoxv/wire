module main

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import drift_v
import inspect
import observe
import time
import wire
import wire.opcua
import x.json2

struct DriftOpcuaProvider {
	cert_digest inspect.Digest
	status_code u32
	source_ns   i64
	server_ns   i64
}

fn drift_opcua_connect(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, policy &opcua.TrustPolicy) !inspect.Digest {
	_ = ctx
	_ = ep
	_ = policy
	st := unsafe { &DriftOpcuaProvider(self) }
	return st.cert_digest
}

fn drift_opcua_read(self voidptr, mut ctx bctx.Context, node &opcua.NodeRef, max_bytes int) !opcua.DataValue {
	_ = ctx
	_ = node
	_ = max_bytes
	st := unsafe { &DriftOpcuaProvider(self) }
	mut payload := [u8(0x01), 0x02]
	defer {
		unsafe { payload.free() }
	}
	return opcua.new_data_value(st.status_code, st.source_ns, st.server_ns, payload, schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	})
}

fn drift_opcua_subscribe(self voidptr, mut ctx bctx.Context, cfg opcua.SubscriptionConfig) !opcua.RevisedSubscription {
	_ = self
	_ = ctx
	return opcua.RevisedSubscription{
		subscription_id:                1
		revised_publishing_interval_ms: cfg.publishing_interval_ms
		revised_max_keep_alive_count:   cfg.max_keep_alive_count
		revised_lifetime_count:         cfg.lifetime_count
	}
}

fn drift_opcua_unsubscribe(self voidptr, mut ctx bctx.Context, sub_id u32) ! {
	_ = self
	_ = ctx
	_ = sub_id
}

fn drift_opcua_close(self voidptr) ! {
	_ = self
}

fn make_drift_digest(seed u8) inspect.Digest {
	mut data := []u8{len: 4, init: seed}
	defer {
		unsafe { data.free() }
	}
	return inspect.sha256_bytes(data)
}

fn make_drift_opcua_endpoint() !wire.Endpoint {
	mut schemes := ['opc.tcp']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	return wire.parse_endpoint('opc.tcp://plc.local:4840/UA', schemes, 128)
}

fn run_opcua_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
		'opcua_insecure_none_rejected' {
			tp := opcua.TrustPolicy{
				security_mode:     .sign_and_encrypt
				security_policy:   .basic256sha256
				cert_verification: .none_insecure
			}
			if _ := tp.validate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'opcua_cert_pin_mismatch' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut ep := make_drift_opcua_endpoint()!
			defer {
				ep.destroy()
			}
			d_expected := make_drift_digest(1)
			d_live := make_drift_digest(2)
			prov := DriftOpcuaProvider{
				cert_digest: d_live
			}
			mut client := opcua.new_client(opcua.ClientConfig{
				endpoint:          ep
				trust:             opcua.TrustPolicy{
					security_mode:      .sign_and_encrypt
					security_policy:    .basic256sha256
					cert_verification:  .pinned_sha256
					server_cert_sha256: d_expected
				}
				reconnect:         wire.ReconnectPolicy{
					mode: .never
				}
				max_payload_bytes: 64
				clock:             clk_ref
			}, opcua.OpcuaProviderRef{
				self:           &prov
				connect_fn:     drift_opcua_connect
				read_fn:        drift_opcua_read
				subscribe_fn:   drift_opcua_subscribe
				unsubscribe_fn: drift_opcua_unsubscribe
				close_fn:       drift_opcua_close
				name:           'drift-opcua'
			})!
			defer {
				client.destroy()
			}
			mut bctx_bg := bctx.background()
			if _ := client.connect(mut bctx_bg) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = client.is_connected()
		}
		'opcua_noderef_format' {
			nref := opcua.NodeRef{
				namespace_uri:   'urn:plant:sensors'
				namespace_index: 2
				kind:            .string_id
				string_id:       'Temperature'
			}
			mut small := []u8{len: 8, init: u8(0x5a)}
			mut dst := []u8{len: 32}
			defer {
				unsafe {
					small.free()
					dst.free()
				}
			}
			mut untouched := false
			if _ := nref.format_into(mut small) {
				untouched = false
			} else {
				errors.destroy_error(err)
				untouched = true
				for b in small {
					if b != u8(0x5a) {
						untouched = false
						break
					}
				}
			}
			n := nref.format_into(mut dst)!
			text_out = dst[..n].bytestr()
			bool_out = untouched
		}
		'opcua_status_severity_partition' {
			mut empty := []u8{}
			sv := schema.SchemaVersion{
				major: 1
			}
			mut dv_good := opcua.new_data_value(u32(0x00000000), 1, 2, empty, sv)!
			defer {
				dv_good.destroy()
			}
			mut dv_bad := opcua.new_data_value(u32(0x80000000), 1, 2, empty, sv)!
			defer {
				dv_bad.destroy()
			}
			bool_out = dv_good.is_good() && opcua.status_severity(u32(0x40000000)) == .uncertain
			bool_sec = dv_bad.is_good()
		}
		'opcua_subscription_sequence_tracking' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut ep := make_drift_opcua_endpoint()!
			defer {
				ep.destroy()
			}
			d1 := make_drift_digest(1)
			prov := DriftOpcuaProvider{
				cert_digest: d1
			}
			mut client := opcua.new_client(opcua.ClientConfig{
				endpoint:          ep
				trust:             opcua.TrustPolicy{
					security_mode:      .sign_and_encrypt
					security_policy:    .basic256sha256
					cert_verification:  .pinned_sha256
					server_cert_sha256: d1
				}
				reconnect:         wire.ReconnectPolicy{
					mode: .never
				}
				max_payload_bytes: 64
				clock:             clk_ref
			}, opcua.OpcuaProviderRef{
				self:           &prov
				connect_fn:     drift_opcua_connect
				read_fn:        drift_opcua_read
				subscribe_fn:   drift_opcua_subscribe
				unsubscribe_fn: drift_opcua_unsubscribe
				close_fn:       drift_opcua_close
				name:           'drift-opcua'
			})!
			defer {
				client.destroy()
			}
			mut bctx_bg := bctx.background()
			client.connect(mut bctx_bg)!
			mut sub := client.subscribe(mut bctx_bg, opcua.SubscriptionConfig{
				publishing_interval_ms: 250
				max_keep_alive_count:   3
				lifetime_count:         9
			})!
			defer {
				sub.destroy()
			}
			_ = sub.record_notification(1)!
			_ = sub.record_notification(1)!
			order := sub.record_notification(4)!
			int_out = i64(sub.missed_count())
			status = match order {
				.gap_detected { 'gap_detected' }
				.in_order { 'in_order' }
				.duplicate_or_stale { 'duplicate_or_stale' }
				.unset { 'unset' }
			}
		}
		'opcua_subscription_zero_seq_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut ep := make_drift_opcua_endpoint()!
			defer {
				ep.destroy()
			}
			d1 := make_drift_digest(1)
			prov := DriftOpcuaProvider{
				cert_digest: d1
			}
			mut client := opcua.new_client(opcua.ClientConfig{
				endpoint:          ep
				trust:             opcua.TrustPolicy{
					security_mode:      .sign_and_encrypt
					security_policy:    .basic256sha256
					cert_verification:  .pinned_sha256
					server_cert_sha256: d1
				}
				reconnect:         wire.ReconnectPolicy{
					mode: .never
				}
				max_payload_bytes: 64
				clock:             clk_ref
			}, opcua.OpcuaProviderRef{
				self:           &prov
				connect_fn:     drift_opcua_connect
				read_fn:        drift_opcua_read
				subscribe_fn:   drift_opcua_subscribe
				unsubscribe_fn: drift_opcua_unsubscribe
				close_fn:       drift_opcua_close
				name:           'drift-opcua'
			})!
			defer {
				client.destroy()
			}
			mut bctx_bg := bctx.background()
			client.connect(mut bctx_bg)!
			mut sub := client.subscribe(mut bctx_bg, opcua.SubscriptionConfig{
				publishing_interval_ms: 250
				max_keep_alive_count:   3
				lifetime_count:         9
			})!
			defer {
				sub.destroy()
			}
			if _ := sub.record_notification(0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'opcua_sub_lifetime_rule' {
			cfg := opcua.SubscriptionConfig{
				publishing_interval_ms: 100
				max_keep_alive_count:   5
				lifetime_count:         14
			}
			if _ := cfg.validate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'opcua_client_read_ok' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut ep := make_drift_opcua_endpoint()!
			defer {
				ep.destroy()
			}
			d1 := make_drift_digest(1)
			prov := DriftOpcuaProvider{
				cert_digest: d1
				status_code: 0
				source_ns:   1700000000000000000
				server_ns:   1700000000000001000
			}
			mut client := opcua.new_client(opcua.ClientConfig{
				endpoint:          ep
				trust:             opcua.TrustPolicy{
					security_mode:      .sign_and_encrypt
					security_policy:    .basic256sha256
					cert_verification:  .pinned_sha256
					server_cert_sha256: d1
				}
				reconnect:         wire.ReconnectPolicy{
					mode: .never
				}
				max_payload_bytes: 64
				clock:             clk_ref
			}, opcua.OpcuaProviderRef{
				self:           &prov
				connect_fn:     drift_opcua_connect
				read_fn:        drift_opcua_read
				subscribe_fn:   drift_opcua_subscribe
				unsubscribe_fn: drift_opcua_unsubscribe
				close_fn:       drift_opcua_close
				name:           'drift-opcua'
			})!
			defer {
				client.destroy()
			}
			mut bctx_bg := bctx.background()
			client.connect(mut bctx_bg)!
			node := opcua.NodeRef{
				namespace_uri:   'urn:plant:sensors'
				namespace_index: 2
				kind:            .numeric
				numeric_id:      1001
			}
			mut dv := client.read(mut bctx_bg, &node)!
			defer {
				dv.destroy()
			}
			bool_out = dv.is_good()
			int_out = dv.source_unix_ns / 1000000000
			text_out = '${dv.source_unix_ns}'
		}
		'opcua_subscription_u32_wrap' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut ep := make_drift_opcua_endpoint()!
			defer {
				ep.destroy()
			}
			d1 := make_drift_digest(1)
			prov := DriftOpcuaProvider{
				cert_digest: d1
			}
			mut client := opcua.new_client(opcua.ClientConfig{
				endpoint:          ep
				trust:             opcua.TrustPolicy{
					security_mode:      .sign_and_encrypt
					security_policy:    .basic256sha256
					cert_verification:  .pinned_sha256
					server_cert_sha256: d1
				}
				reconnect:         wire.ReconnectPolicy{
					mode: .never
				}
				max_payload_bytes: 64
				clock:             clk_ref
			}, opcua.OpcuaProviderRef{
				self:           &prov
				connect_fn:     drift_opcua_connect
				read_fn:        drift_opcua_read
				subscribe_fn:   drift_opcua_subscribe
				unsubscribe_fn: drift_opcua_unsubscribe
				close_fn:       drift_opcua_close
				name:           'drift-opcua'
			})!
			defer {
				client.destroy()
			}
			mut bctx_bg := bctx.background()
			client.connect(mut bctx_bg)!
			mut sub := client.subscribe(mut bctx_bg, opcua.SubscriptionConfig{
				publishing_interval_ms: 250
				max_keep_alive_count:   3
				lifetime_count:         9
			})!
			defer {
				sub.destroy()
			}
			_ = sub.record_notification(u32(0xffffffff))!
			order := sub.record_notification(1)!
			int_out = i64(sub.missed_count())
			status = match order {
				.in_order { 'in_order' }
				.duplicate_or_stale { 'duplicate_or_stale' }
				.gap_detected { 'gap_detected' }
				.unset { 'unset' }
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

fn test_wire_opcua_contract() ! {
	cases := [
		'trust-policy-rejects-none-insecure-by-default',
		'client-rejects-mismatched-server-cert-pin',
		'node-ref-format-into-and-too-small-atomic',
		'status-code-severity-partition',
		'subscription-detects-gap-and-duplicate',
		'subscription-rejects-zero-sequence',
		'subscription-config-enforces-lifetime-3x-keepalive',
		'client-read-preserves-status-and-timestamps',
		'subscription-handles-u32-wraparound-0xffffffff-to-1',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-opcua'
		test:     'tools.drift.tests.wire_opcua_drift_test#test_wire_opcua_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_opcua_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
