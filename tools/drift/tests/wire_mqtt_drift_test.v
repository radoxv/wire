module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import security.identity
import security.primitives
import sync
import time
import wire
import wire.messaging
import wire.mqtt
import x.json2

struct DriftMqttProvider {
mut:
	mtx            &sync.Mutex = unsafe { nil }
	connect_calls  int
	connect_error  int
	sub_calls      int
	checked_writes int
	last_size      mqtt.PublishSize
	body_allocs    int
	receive_mode   int
	hold_ack       bool
	in_cb          bool
	release_ack    bool
	next_pid       u16 = 1
}

fn drift_mqtt_connect(self voidptr, mut ctx bctx.Context, cfg &mqtt.ClientConfig, id &identity.Identity) ! {
	_ = ctx
	_ = cfg
	_ = id
	mut st := unsafe { &DriftMqttProvider(self) }
	st.connect_calls++
	if st.connect_error != 0 {
		return errors.new_literal(st.connect_error, .invalid_input, 'mock trust store failure')
	}
}

fn drift_mqtt_subscribe(self voidptr, mut ctx bctx.Context, filter string, qos mqtt.Qos) !mqtt.Qos {
	_ = ctx
	_ = filter
	mut st := unsafe { &DriftMqttProvider(self) }
	st.sub_calls++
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

fn drift_mqtt_publish_checked(self voidptr, mut ctx bctx.Context, msg &mqtt.Message, props &mqtt.PublishProperties, size mqtt.PublishSize) !u16 {
	_ = ctx
	_ = props
	mut st := unsafe { &DriftMqttProvider(self) }
	if st.mtx != unsafe { nil } {
		st.mtx.lock()
		st.checked_writes++
		st.last_size = size
		hold := st.hold_ack && msg.qos != .at_most_once_0
		if hold {
			st.in_cb = true
		}
		st.mtx.unlock()
		if hold {
			start := time.sys_mono_now()
			for {
				st.mtx.lock()
				rel := st.release_ack
				st.mtx.unlock()
				if rel {
					break
				}
				now := time.sys_mono_now()
				if now >= start && (now - start) >= u64(5_000_000_000) {
					return errors.new_literal(mqtt.err_deadline_exceeded, .timeout,
						'drift barrier timeout')
				}
				time.sleep(100 * time.microsecond)
			}
		}
		if msg.qos == .at_most_once_0 {
			return u16(0)
		}
		st.mtx.lock()
		pid := st.next_pid
		st.next_pid++
		st.mtx.unlock()
		return pid
	}
	st.checked_writes++
	st.last_size = size
	return if msg.qos == .at_most_once_0 { u16(0) } else { u16(1) }
}

fn drift_mqtt_receive(self voidptr, mut ctx bctx.Context, limits mqtt.MqttLimits) !mqtt.Message {
	_ = ctx
	mut st := unsafe { &DriftMqttProvider(self) }
	if st.receive_mode == 1 {
		bad_vbi := [u8(0x30), 0x80, 0x00]
		defer {
			unsafe { (&array(&bad_vbi)).free() }
		}
		_ = mqtt.validate_inbound_fixed_header(bad_vbi, limits)!
		st.body_allocs++
	} else if st.receive_mode == 2 {
		mut big_hdr := [u8(0x30), 0x00, 0x00, 0x00, 0x00]
		defer {
			unsafe { (&array(&big_hdr)).free() }
		}
		n := mqtt.encode_vbi_into(limits.max_remaining_bytes, mut big_hdr[1..])!
		_ = mqtt.validate_inbound_fixed_header(big_hdr[..1 + n], limits)!
		st.body_allocs++
	}
	st.body_allocs++
	mut p := [u8(1)]
	defer {
		unsafe { p.free() }
	}
	return mqtt.new_message('sensors/t', p, .at_most_once_0, false, false, 0, '')
}

fn drift_mqtt_disconnect(self voidptr) ! {
	_ = self
}

struct DriftInflightWorkerArgs {
mut:
	client &mqtt.Client = unsafe { nil }
	ok     bool
}

fn drift_inflight_worker(args &DriftInflightWorkerArgs) {
	mut a := unsafe { args }
	mut bg := &bctx.Context{}
	unsafe {
		*bg = bctx.background()
	}
	mut p := [u8(0x01)]
	mut msg := &mqtt.Message{}
	mv := mqtt.new_message('sensors/hold', p, .at_least_once_1, false, false, 0, '') or {
		errors.destroy_error(err)
		unsafe {
			p.free()
			free(msg)
			free(bg)
		}
		return
	}
	unsafe {
		p.free()
		*msg = mv
	}
	empty_p := mqtt.PublishProperties{}
	if _ := a.client.publish_checked(mut bg, msg, &empty_p) {
		a.ok = true
	} else {
		errors.destroy_error(err)
	}
	msg.destroy()
	unsafe {
		free(msg)
		free(bg)
	}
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
	mut text_out := ''
	mut text_out_owned := false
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
		'mqtt_invalid_identity_rejected', 'mqtt_connect_terminal_tls' {
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut prov_st := DriftMqttProvider{}
			terminal := op == 'mqtt_connect_terminal_tls'
			if terminal {
				prov_st.connect_error = int(ctx.when_int(case_id, 'int_input')!)
			}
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
			mut id := if terminal { drift_mqtt_identity(clk)! } else { identity.Identity{} }
			defer {
				id.destroy()
			}
			mut bg := bctx.background()
			if _ := client.connect(mut bg, &id) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(prov_st.connect_calls)
		}
		'mqtt_publish_checked_exact_fit', 'mqtt_publish_checked_oversized_rejected' {
			max_pkt := u32(ctx.when_int(case_id, 'int_limit')!)
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut prov_st := DriftMqttProvider{}
			prov := mqtt.MqttProviderRef{
				self:               &prov_st
				connect_fn:         drift_mqtt_connect
				subscribe_fn:       drift_mqtt_subscribe
				unsubscribe_fn:     drift_mqtt_unsubscribe
				publish_fn:         drift_mqtt_publish
				receive_fn:         drift_mqtt_receive
				disconnect_fn:      drift_mqtt_disconnect
				supports_tls:       true
				name:               'drift-mqtt'
				publish_checked_fn: drift_mqtt_publish_checked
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
					max_remaining_bytes: 256
					max_topic_bytes:     128
					max_inflight:        4
					max_subscriptions:   4
					max_packet_size:     max_pkt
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
			p := [u8(1), 2, 3, 4, 5]
			corr := [u8(0xde), 0xad]
			ups := [mqtt.UserProperty{
				key:   'k'
				value: 'v'
			}]
			defer {
				unsafe {
					(&array(&p)).free()
					(&array(&corr)).free()
					(&array(&ups)).free()
				}
			}
			mut msg := mqtt.new_message('sensors/bay1/temp', p, .at_least_once_1, false,
				false, 0, 'reply/bay1')!
			defer {
				msg.destroy()
			}
			props := mqtt.PublishProperties{
				payload_format:     .utf8_text
				has_message_expiry: true
				message_expiry_sec: 60
				correlation_data:   corr
				content_type:       'application/json'
				user_properties:    ups
			}
			if rcpt := client.publish_checked(mut bg, &msg, &props) {
				ok = true
				int_out = i64(rcpt.size.total_bytes)
				int_sec = i64(rcpt.size.remaining_bytes)
				bool_out = prov_st.checked_writes == 1
					&& prov_st.last_size.total_bytes == rcpt.size.total_bytes
					&& prov_st.last_size.remaining_bytes == rcpt.size.remaining_bytes
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
				int_out = i64(prov_st.checked_writes)
			}
		}
		'mqtt_publish_size_topic_alias_vbi' {
			mut p120 := []u8{len: 120, init: u8(0x33)}
			defer {
				unsafe { p120.free() }
			}
			mut msg := mqtt.new_message('factory/line1/sensor/temp', p120, .at_least_once_1,
				false, false, 0, '')!
			defer {
				msg.destroy()
			}
			props := mqtt.PublishProperties{
				topic_alias:     7
				omit_topic_name: true
			}
			sz := mqtt.publish_wire_size(&msg, &props)!
			int_out = i64(sz.total_bytes)
			int_sec = i64(sz.remaining_bytes)
			bool_out = sz.fixed_header_bytes == 3 && sz.topic_field_bytes == 2
				&& sz.properties_bytes == 3
		}
		'mqtt_publish_checked_unsupported' {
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
				name:           'drift-mqtt-legacy'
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
					max_remaining_bytes: 256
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
			mut id := drift_mqtt_identity(clk)!
			defer {
				id.destroy()
			}
			mut bg := bctx.background()
			client.connect(mut bg, &id)!
			p := [u8(1)]
			defer {
				unsafe { (&array(&p)).free() }
			}
			mut msg := mqtt.new_message('sensors/t', p, .at_most_once_0, false, false,
				0, '')!
			defer {
				msg.destroy()
			}
			empty_p := mqtt.PublishProperties{}
			if _ := client.publish_checked(mut bg, &msg, &empty_p) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(prov_st.checked_writes)
		}
		'mqtt_publish_checked_max_inflight' {
			lim := u16(ctx.when_int(case_id, 'int_limit')!)
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut pmtx := &sync.Mutex{}
			pmtx.init()
			mut prov_st := &DriftMqttProvider{
				mtx:      pmtx
				hold_ack: true
			}
			defer {
				pmtx.destroy()
				unsafe {
					free(pmtx)
					free(prov_st)
				}
			}
			prov := mqtt.MqttProviderRef{
				self:               voidptr(prov_st)
				connect_fn:         drift_mqtt_connect
				subscribe_fn:       drift_mqtt_subscribe
				unsubscribe_fn:     drift_mqtt_unsubscribe
				publish_fn:         drift_mqtt_publish
				receive_fn:         drift_mqtt_receive
				disconnect_fn:      drift_mqtt_disconnect
				supports_tls:       true
				name:               'drift-mqtt-inflight'
				publish_checked_fn: drift_mqtt_publish_checked
			}
			mut client := &mqtt.Client{}
			cv := mqtt.new_client(mqtt.ClientConfig{
				client_id:       'c-inf'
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
					max_remaining_bytes: 256
					max_topic_bytes:     128
					max_inflight:        lim
					max_subscriptions:   4
				}
				plaintext:       .forbid_plaintext
				clock:           clk
			}, prov) or {
				unsafe { free(client) }
				return err
			}
			unsafe {
				*client = cv
			}
			defer {
				client.destroy()
				unsafe { free(client) }
			}
			mut id := drift_mqtt_identity(clk)!
			defer {
				id.destroy()
			}
			mut bg := bctx.background()
			client.connect(mut bg, &id)!
			mut w := &DriftInflightWorkerArgs{
				client: client
			}
			defer {
				unsafe { free(w) }
			}
			th := spawn drift_inflight_worker(w)
			start := time.sys_mono_now()
			for {
				pmtx.lock()
				in_cb := prov_st.in_cb
				pmtx.unlock()
				if in_cb {
					break
				}
				now := time.sys_mono_now()
				if now >= start && (now - start) >= u64(5_000_000_000) {
					break
				}
				time.sleep(100 * time.microsecond)
			}
			int_out = i64(client.inflight_count())
			p2 := [u8(0x02)]
			defer {
				unsafe { (&array(&p2)).free() }
			}
			mut m2 := mqtt.new_message('sensors/c2', p2, .at_least_once_1, false, false,
				0, '')!
			defer {
				m2.destroy()
			}
			empty_p := mqtt.PublishProperties{}
			if _ := client.publish_checked(mut bg, &m2, &empty_p) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			pmtx.lock()
			prov_st.release_ack = true
			pmtx.unlock()
			th.wait()
			assert w.ok
			int_sec = i64(client.inflight_count())
		}
		'mqtt_receive_preserves_vbi_and_limit' {
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut prov_st := DriftMqttProvider{
				receive_mode: 1
			}
			prov := mqtt.MqttProviderRef{
				self:           &prov_st
				connect_fn:     drift_mqtt_connect
				subscribe_fn:   drift_mqtt_subscribe
				unsubscribe_fn: drift_mqtt_unsubscribe
				publish_fn:     drift_mqtt_publish
				receive_fn:     drift_mqtt_receive
				disconnect_fn:  drift_mqtt_disconnect
				supports_tls:   true
				name:           'drift-mqtt-rcv'
			}
			mut client := mqtt.new_client(mqtt.ClientConfig{
				client_id:       'c-rcv'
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
					max_remaining_bytes: 64
					max_topic_bytes:     64
					max_inflight:        4
					max_subscriptions:   4
					max_packet_size:     65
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
			if mut r1 := client.receive(mut bg) {
				r1.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			prov_st.receive_mode = 2
			if mut r2 := client.receive(mut bg) {
				r2.destroy()
			} else {
				int_sec = i64(errors.code_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(prov_st.body_allocs)
		}
		'mqtt_shared_filter_valid_match' {
			f := ctx.when_str(case_id, 'text_arg')!
			t := ctx.when_str(case_id, 'text_secondary')!
			mut sf := mqtt.parse_shared_filter(f, 128)!
			defer {
				sf.destroy()
			}
			text_out = '${sf.share_name}|${sf.topic_filter}'
			text_out_owned = true
			bool_out = sf.matches_topic(t)
			bool_sec = mqtt.topic_matches(r'$share/workers/#', r'$SYS/broker/load')!
		}
		'mqtt_shared_filter_invalid_and_unsupported' {
			bad_f := ctx.when_str(case_id, 'text_arg')!
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut prov_st := DriftMqttProvider{}
			prov_sup := mqtt.MqttProviderRef{
				self:                 &prov_st
				connect_fn:           drift_mqtt_connect
				subscribe_fn:         drift_mqtt_subscribe
				unsubscribe_fn:       drift_mqtt_unsubscribe
				publish_fn:           drift_mqtt_publish
				receive_fn:           drift_mqtt_receive
				disconnect_fn:        drift_mqtt_disconnect
				supports_tls:         true
				name:                 'drift-mqtt-sh'
				supports_shared_subs: true
			}
			mut c_sup := mqtt.new_client(mqtt.ClientConfig{
				client_id:       'c-sh1'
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
					max_remaining_bytes: 256
					max_topic_bytes:     128
					max_inflight:        4
					max_subscriptions:   2
				}
				plaintext:       .forbid_plaintext
				clock:           clk
			}, prov_sup)!
			defer {
				c_sup.destroy()
			}
			mut id := drift_mqtt_identity(clk)!
			defer {
				id.destroy()
			}
			mut bg := bctx.background()
			c_sup.connect(mut bg, &id)!
			if mut sub_b := c_sup.subscribe(mut bg, bad_f, .at_least_once_1) {
				sub_b.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(c_sup.subscription_count())

			prov_unsup := mqtt.MqttProviderRef{
				self:           &prov_st
				connect_fn:     drift_mqtt_connect
				subscribe_fn:   drift_mqtt_subscribe
				unsubscribe_fn: drift_mqtt_unsubscribe
				publish_fn:     drift_mqtt_publish
				receive_fn:     drift_mqtt_receive
				disconnect_fn:  drift_mqtt_disconnect
				supports_tls:   true
				name:           'drift-mqtt-nosh'
			}
			mut c_unsup := mqtt.new_client(mqtt.ClientConfig{
				client_id:       'c-sh2'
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
					max_remaining_bytes: 256
					max_topic_bytes:     128
					max_inflight:        4
					max_subscriptions:   2
				}
				plaintext:       .forbid_plaintext
				clock:           clk
			}, prov_unsup)!
			defer {
				c_unsup.destroy()
			}
			c_unsup.connect(mut bg, &id)!
			if mut sub_u := c_unsup.subscribe(mut bg, r'$share/g/sport/+', .at_least_once_1) {
				sub_u.destroy()
			} else {
				int_sec = i64(errors.code_of(err))
				errors.destroy_error(err)
			}
			assert prov_st.sub_calls == 0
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
	obs_map['text_output'] = json2.Any(text_out)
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
			if text_out_owned && text_out != '' {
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
		'connect-preserves-terminal-tls-error',
		'publish-checked-exact-fit-counts-full-wire-packet',
		'publish-checked-rejects-oversized-header-plus-payload',
		'publish-wire-size-topic-alias-and-vbi-boundary',
		'publish-checked-unsupported-provider-fails-closed',
		'publish-checked-enforces-max-inflight-limit',
		'receive-preserves-provider-vbi-and-limit-errors',
		'shared-filter-valid-matches-and-isolates-dollar-sys',
		'shared-filter-rejects-empty-group-and-unsupported-provider',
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
