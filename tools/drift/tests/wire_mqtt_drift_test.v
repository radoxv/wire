module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import security.identity
import security.primitives
import time
import wire
import wire.messaging
import wire.mqtt
import x.json2

struct DriftMqttProvider {
mut:
	connect_calls int
}

fn drift_mqtt_connect(self voidptr, mut ctx bctx.Context, cfg &mqtt.ClientConfig, id &identity.Identity) ! {
	_ = ctx
	_ = cfg
	_ = id
	mut st := unsafe { &DriftMqttProvider(self) }
	st.connect_calls++
}

fn drift_mqtt_subscribe(self voidptr, mut ctx bctx.Context, filter string, qos mqtt.Qos) !mqtt.Qos {
	_ = self
	_ = ctx
	_ = filter
	return qos
}

fn drift_mqtt_unsubscribe(self voidptr, mut ctx bctx.Context, filter string) ! {
	_ = self
	_ = ctx
	_ = filter
}

fn drift_mqtt_publish(self voidptr, mut ctx bctx.Context, msg &mqtt.Message) !u16 {
	_ = self
	_ = ctx
	_ = msg
	return 1
}

fn drift_mqtt_receive(self voidptr, mut ctx bctx.Context, limits mqtt.MqttLimits) !mqtt.Message {
	_ = self
	_ = ctx
	_ = limits
	mut p := [u8(1)]
	defer {
		unsafe { p.free() }
	}
	return mqtt.new_message('sensors/t', p, .at_most_once_0, false, false, 0, '')
}

fn drift_mqtt_disconnect(self voidptr) ! {
	_ = self
}

fn drift_mqtt_identity(clk observe.ClockRef) !identity.Identity {
	raw := []u8{len: 32, init: u8(0x42 + index)}
	defer {
		unsafe { raw.free() }
	}
	mut key := primitives.new_key(primitives.KeyConfig{
		key_id:      'kid-drift-mqtt'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, raw)!
	defer {
		key.destroy()
	}
	issuers := ['https://idp.acme.test']
	algs := [identity.TokenAlg.hs256]
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&algs)).free()
		}
	}
	mut v := identity.new_token_verifier(identity.VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'mqtt.acme.test'
		allowed_algs:       algs
		max_clock_skew_sec: 10
		max_token_bytes:    4096
		require_nonce:      true
		require_jti:        true
		clock:              clk
	})!
	defer {
		v.destroy()
	}
	roles := ['device']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'kid-drift-mqtt'
		sub:      'dev-01'
		iss:      'https://idp.acme.test'
		aud:      'mqtt.acme.test'
		tenant:   'acme'
		jti:      'jti-drift-mqtt'
		nonce:    'n-drift-mqtt'
		exp_unix: 1700000100
		has_nbf:  true
		nbf_unix: 1699999990
		has_iat:  true
		iat_unix: 1700000000
		roles:    roles
	}, &key, 4096)!
	defer {
		unsafe { tok.free() }
	}
	mut claims := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'n-drift-mqtt')!
	defer {
		claims.destroy()
	}
	return claims.to_identity()
}

fn run_mqtt_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['mqtts', 'mqtt']
	defer {
		unsafe { (&array(&schemes)).free() }
	}

	match op {
		'mqtt_vbi_roundtrip' {
			val := u32(ctx.when_int(case_id, 'int_input')!)
			mut buf := []u8{len: 4}
			defer {
				unsafe { buf.free() }
			}
			n := mqtt.encode_vbi_into(val, mut buf)!
			dec, consumed := mqtt.decode_vbi(buf[..n])!
			int_out = i64(dec)
			int_sec = i64(consumed)
		}
		'mqtt_vbi_non_canonical_rejected' {
			overlong := [u8(0x80), 0x00]
			defer {
				unsafe { (&array(&overlong)).free() }
			}
			if _, _ := mqtt.decode_vbi(overlong) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'mqtt_topic_match_dollar_isolation' {
			bool_out = mqtt.topic_matches('sensors/+/temp', 'sensors/room1/temp')!
			bool_sec = mqtt.topic_matches('#', r'$SYS/broker/clients')!
		}
		'mqtt_filter_invalid_hash' {
			f := ctx.when_str(case_id, 'text_arg')!
			if _ := mqtt.validate_topic_filter(f, 128) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'mqtt_topic_name_wildcard_rejected' {
			t := ctx.when_str(case_id, 'text_arg')!
			if _ := mqtt.validate_topic_name(t, 128) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'mqtt_plaintext_rejected' {
			mut ep := wire.parse_endpoint('mqtt://broker.acme.test:1883/v1', schemes, 256)!
			defer {
				ep.destroy()
			}
			mut prov_st := DriftMqttProvider{}
			prov := mqtt.MqttProviderRef{
				self:           &prov_st
				connect_fn:     drift_mqtt_connect
				subscribe_fn:   drift_mqtt_subscribe
				unsubscribe_fn: drift_mqtt_unsubscribe
				publish_fn:     drift_mqtt_publish
				receive_fn:     drift_mqtt_receive
				disconnect_fn:  drift_mqtt_disconnect
				supports_tls:   true
				name:           'drift-mqtt'
			}
			if mut c := mqtt.new_client(mqtt.ClientConfig{
				client_id:       'c1'
				endpoint:        ep
				tls:             wire.TlsPolicy{
					mode: .disabled_plaintext_only
				}
				reconnect:       wire.ReconnectPolicy{
					mode: .never
				}
				keep_alive_mode: .seconds
				keep_alive_sec:  30
				clean_start:     true
				limits:          mqtt.MqttLimits{
					max_remaining_bytes: 1024
					max_topic_bytes:     128
					max_inflight:        4
					max_subscriptions:   4
				}
				plaintext:       .forbid_plaintext
				clock:           clk
			}, prov)
			{
				c.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'mqtt_connect_subscribe_limit' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut prov_st := DriftMqttProvider{}
			prov := mqtt.MqttProviderRef{
				self:           &prov_st
				connect_fn:     drift_mqtt_connect
				subscribe_fn:   drift_mqtt_subscribe
				unsubscribe_fn: drift_mqtt_unsubscribe
				publish_fn:     drift_mqtt_publish
				receive_fn:     drift_mqtt_receive
				disconnect_fn:  drift_mqtt_disconnect
				supports_tls:   true
				name:           'drift-mqtt'
			}
			mut client := mqtt.new_client(mqtt.ClientConfig{
				client_id:       'c1'
				endpoint:        ep
				tls:             wire.TlsPolicy{
					mode:            .verify_strict
					min_version:     .tls_1_3
					verify_hostname: true
					trust_store_id:  'roots'
				}
				reconnect:       wire.ReconnectPolicy{
					mode: .never
				}
				keep_alive_mode: .seconds
				keep_alive_sec:  30
				clean_start:     true
				limits:          mqtt.MqttLimits{
					max_remaining_bytes: 1024
					max_topic_bytes:     128
					max_inflight:        4
					max_subscriptions:   lim
				}
				plaintext:       .forbid_plaintext
				clock:           clk
			}, prov)!
			defer {
				client.destroy()
			}
			mut id := drift_mqtt_identity(clk)!
			defer {
				id.destroy()
			}
			mut bg := bctx.background()
			client.connect(mut bg, &id)!
			for i := 0; i < lim; i++ {
				mut sub := client.subscribe(mut bg, 'sensors/+/temp', .at_least_once_1)!
				sub.destroy()
			}
			if mut extra := client.subscribe(mut bg, 'alerts/#', .at_most_once_0) {
				extra.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(client.subscription_count())
		}
		'mqtt_qos2_predicate' {
			bool_out = mqtt.qos_2_guarantees_exactly_once_effects()
			sem := mqtt.Qos.exactly_once_protocol_2.delivery_semantics()
			status = if sem == messaging.DeliverySemantics.at_least_once {
				'at_least_once'
			} else {
				'other'
			}
		}
		'mqtt_invalid_identity_rejected' {
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut prov_st := DriftMqttProvider{}
			prov := mqtt.MqttProviderRef{
				self:           &prov_st
				connect_fn:     drift_mqtt_connect
				subscribe_fn:   drift_mqtt_subscribe
				unsubscribe_fn: drift_mqtt_unsubscribe
				publish_fn:     drift_mqtt_publish
				receive_fn:     drift_mqtt_receive
				disconnect_fn:  drift_mqtt_disconnect
				supports_tls:   true
				name:           'drift-mqtt'
			}
			mut client := mqtt.new_client(mqtt.ClientConfig{
				client_id:       'c1'
				endpoint:        ep
				tls:             wire.TlsPolicy{
					mode:            .verify_strict
					min_version:     .tls_1_3
					verify_hostname: true
					trust_store_id:  'roots'
				}
				reconnect:       wire.ReconnectPolicy{
					mode: .never
				}
				keep_alive_mode: .seconds
				keep_alive_sec:  30
				clean_start:     true
				limits:          mqtt.MqttLimits{
					max_remaining_bytes: 1024
					max_topic_bytes:     128
					max_inflight:        4
					max_subscriptions:   4
				}
				plaintext:       .forbid_plaintext
				clock:           clk
			}, prov)!
			defer {
				client.destroy()
			}
			empty_id := identity.Identity{}
			mut bg := bctx.background()
			if _ := client.connect(mut bg, &empty_id) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(prov_st.connect_calls)
		}
		else {
			return error('unsupported mqtt drift operation: ${op}')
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

fn test_wire_mqtt_contract() ! {
	cases := [
		'vbi-roundtrip-boundary-values',
		'vbi-rejects-non-canonical-overlong',
		'topic-wildcard-and-dollar-isolation',
		'topic-filter-rejects-mid-hash',
		'topic-name-rejects-wildcards',
		'client-rejects-plaintext-without-opt-in',
		'client-requires-valid-identity-and-bounds-subs',
		'qos2-honest-exactly-once-predicate',
		'client-rejects-uninitialized-identity-zero-connects',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-mqtt'
		test:     'tools.drift.tests.wire_mqtt_drift_test#test_wire_mqtt_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_mqtt_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
