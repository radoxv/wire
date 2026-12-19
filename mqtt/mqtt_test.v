module mqtt

import base.clock
import base.context as bctx
import base.errors
import observe
import security.identity
import security.primitives
import sync
import tasks.resilience
import time
import wire
import wire.messaging

struct MockMqttProvider {
mut:
	connect_calls     int
	connect_error     int
	subscribe_calls   int
	unsubscribe_calls int
	publish_calls     int
	receive_calls     int
	disconnect_calls  int
	next_pkt_id       u16 = 1
}

fn mock_connect(self voidptr, mut ctx bctx.Context, cfg &ClientConfig, id &identity.Identity) ! {
	_ = ctx
	_ = cfg
	_ = id
	mut st := unsafe { &MockMqttProvider(self) }
	st.connect_calls++
	if st.connect_error != 0 {
		return errors.new_literal(st.connect_error, .conflict, 'mock terminal TLS failure')
	}
}

fn mock_subscribe(self voidptr, mut ctx bctx.Context, filter string, qos Qos) !Qos {
	_ = ctx
	_ = filter
	mut st := unsafe { &MockMqttProvider(self) }
	st.subscribe_calls++
	return qos
}

fn mock_unsubscribe(self voidptr, mut ctx bctx.Context, filter string) ! {
	_ = ctx
	_ = filter
	mut st := unsafe { &MockMqttProvider(self) }
	st.unsubscribe_calls++
}

fn mock_publish(self voidptr, mut ctx bctx.Context, msg &Message) !u16 {
	_ = ctx
	_ = msg
	mut st := unsafe { &MockMqttProvider(self) }
	st.publish_calls++
	pid := st.next_pkt_id
	st.next_pkt_id++
	return pid
}

fn mock_receive(self voidptr, mut ctx bctx.Context, limits MqttLimits) !Message {
	_ = ctx
	_ = limits
	mut st := unsafe { &MockMqttProvider(self) }
	st.receive_calls++
	mut p := [u8(0x2a)]
	defer {
		unsafe { p.free() }
	}
	return new_message('sensors/room1/temp', p, .at_least_once_1, false, false, 1, '')
}

fn mock_disconnect(self voidptr) ! {
	mut st := unsafe { &MockMqttProvider(self) }
	st.disconnect_calls++
}

fn make_test_clock() !clock.ManualClock {
	return clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)
}

fn make_test_identity(clk observe.ClockRef) !identity.Identity {
	raw := []u8{len: 32, init: u8(0x42 + index)}
	defer {
		unsafe { raw.free() }
	}
	mut key := &primitives.Key{}
	unsafe {
		*key = primitives.new_key(primitives.KeyConfig{
			key_id:      'kid-mqtt-1'
			algorithm:   .hmac_sha256
			usage:       .hmac_auth
			policy_mode: .standard_approved_only
		}, raw)!
	}
	issuers := ['https://idp.acme.test']
	algs := [identity.TokenAlg.hs256]
	mut v := &identity.TokenVerifier{}
	unsafe {
		*v = identity.new_token_verifier(identity.VerifierConfig{
			allowed_issuers:    issuers
			expected_audience:  'mqtt.acme.test'
			allowed_algs:       algs
			max_clock_skew_sec: 10
			max_token_bytes:    4096
			require_nonce:      true
			require_jti:        true
			clock:              clk
		}) or {
			(&array(&issuers)).free()
			(&array(&algs)).free()
			key.destroy()
			free(key)
			free(v)
			return err
		}
		(&array(&issuers)).free()
		(&array(&algs)).free()
	}
	roles := ['device']
	tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'kid-mqtt-1'
		sub:      'dev-01'
		iss:      'https://idp.acme.test'
		aud:      'mqtt.acme.test'
		tenant:   'acme'
		jti:      'jti-mqtt-1'
		nonce:    'n-mqtt-1'
		exp_unix: 1700000100
		has_nbf:  true
		nbf_unix: 1699999990
		has_iat:  true
		iat_unix: 1700000000
		roles:    roles
	}, key, 4096) or {
		unsafe { (&array(&roles)).free() }
		v.destroy()
		key.destroy()
		unsafe {
			free(v)
			free(key)
		}
		return err
	}
	unsafe { (&array(&roles)).free() }
	mut claims := &identity.Claims{}
	unsafe {
		*claims = v.verify_hs256(tok, 'https://idp.acme.test', key, 'n-mqtt-1') or {
			tok.free()
			v.destroy()
			key.destroy()
			free(v)
			free(key)
			free(claims)
			return err
		}
		tok.free()
	}
	v.destroy()
	key.destroy()
	unsafe {
		free(v)
		free(key)
	}
	id := claims.to_identity() or {
		claims.destroy()
		unsafe { free(claims) }
		return err
	}
	claims.destroy()
	unsafe { free(claims) }
	return id
}

fn test_vbi_encode_decode_boundaries() ! {
	boundaries := [u32(0), 127, 128, 16_383, 16_384, 2_097_151, 2_097_152, max_vbi_value]
	lens := [1, 1, 2, 2, 3, 3, 4, 4]
	defer {
		unsafe {
			(&array(&boundaries)).free()
			(&array(&lens)).free()
		}
	}
	mut buf := []u8{len: 4}
	defer {
		unsafe { buf.free() }
	}
	for i := 0; i < boundaries.len; i++ {
		n := encode_vbi_into(boundaries[i], mut buf)!
		assert n == lens[i]
		val, consumed := decode_vbi(buf[..n])!
		assert val == boundaries[i]
		assert consumed == n
	}

	// Undersized dst untouched
	mut small := []u8{len: 1, init: u8(0xaa)}
	defer {
		unsafe { small.free() }
	}
	if _ := encode_vbi_into(128, mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	assert small[0] == u8(0xaa)

	// Out-of-range VBI rejected
	if _ := encode_vbi_into(max_vbi_value + 1, mut buf) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		errors.destroy_error(err)
	}

	// Non-canonical overlong [0x80, 0x00] rejected
	overlong := [u8(0x80), 0x00]
	defer {
		unsafe { (&array(&overlong)).free() }
	}
	if _, _ := decode_vbi(overlong) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		errors.destroy_error(err)
	}

	// 5-byte VBI rejected
	too_long := [u8(0x80), 0x80, 0x80, 0x80, 0x01]
	defer {
		unsafe { (&array(&too_long)).free() }
	}
	if _, _ := decode_vbi(too_long) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		errors.destroy_error(err)
	}
}

fn test_topic_validation_and_matching() ! {
	validate_topic_name('sensors/room1/temp', 64)!
	validate_topic_filter('sensors/+/temp', 64)!
	validate_topic_filter('sensors/#', 64)!
	validate_topic_filter('#', 64)!

	// Wildcards forbidden in topic names
	for bad_name in ['sensors/+/temp', 'sensors/#', ''] {
		if _ := validate_topic_name(bad_name, 64) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_topic
			errors.destroy_error(err)
		}
	}

	// Invalid filters
	for bad_filter in ['sensors/#/temp', 'sensors#', 'a+b', ''] {
		if _ := validate_topic_filter(bad_filter, 64) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_topic
			errors.destroy_error(err)
		}
	}

	// §4.7 matching + §4.7.2 '$' isolation
	assert topic_matches('sensors/+/temp', 'sensors/room1/temp')! == true
	assert topic_matches('sensors/#', 'sensors')! == true
	assert topic_matches('sensors/#', 'sensors/')! == true
	assert topic_matches('sensors/#', 'sensors/room1/temp')! == true
	assert topic_matches('sensors/+', 'sensors/')! == true
	assert topic_matches('sensors/+', 'sensors')! == false
	assert topic_matches('#', r'$SYS/broker/clients')! == false
	assert topic_matches('+/broker/clients', r'$SYS/broker/clients')! == false
	assert topic_matches(r'$SYS/#', r'$SYS/broker/clients')! == true

	// Honest QoS 2 disclosure
	assert qos_2_guarantees_exactly_once_effects() == false
	assert Qos.exactly_once_protocol_2.delivery_semantics() == messaging.DeliverySemantics.at_least_once
}

fn destroy_mqtt_sub(s_in Subscription) {
	mut s := s_in
	s.destroy()
}

fn destroy_mqtt_msg(m_in Message) {
	mut m := m_in
	m.destroy()
}

fn test_mqtt_connect_preserves_terminal_tls_errors_without_connecting() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('mqtts://broker.acme.test/v1', schemes, 256)!
	defer {
		ep.destroy()
	}
	mut st := MockMqttProvider{}
	mut client := new_client(ClientConfig{
		client_id:       'c1'
		endpoint:        ep
		tls:             wire.TlsPolicy{
			mode:            .verify_strict
			min_version:     .tls_1_3
			verify_hostname: true
			trust_store_id:  'roots'
		}
		reconnect:       wire.ReconnectPolicy{ mode: .never }
		keep_alive_mode: .seconds
		keep_alive_sec:  30
		clean_start:     true
		limits:          MqttLimits{
			max_remaining_bytes: 1024
			max_topic_bytes:     128
			max_inflight:        4
			max_subscriptions:   1
		}
		plaintext:       .forbid_plaintext
		clock:           clk
	}, MqttProviderRef{
		self:           &st
		connect_fn:     mock_connect
		subscribe_fn:   mock_subscribe
		unsubscribe_fn: mock_unsubscribe
		publish_fn:     mock_publish
		receive_fn:     mock_receive
		disconnect_fn:  mock_disconnect
		supports_tls:   true
		name:           'mock-mqtt'
	})!
	defer {
		client.destroy()
	}
	mut id := make_test_identity(clk)!
	defer {
		id.destroy()
	}
	mut bg := bctx.background()
	codes := [wire.err_peer_verification_failed, wire.err_trust_store_unavailable,
		wire.err_tls_requirement_unsupported, wire.err_egress_denied]!
	for i, code in codes {
		st.connect_error = code
		if _ := client.connect(mut bg, &id) {
			assert false
		} else {
			if code == wire.err_egress_denied {
				assert errors.code_of(err) == err_provider_failed
				assert err.msg() == 'mqtt provider connect failed'
			} else {
				assert errors.code_of(err) == code
				assert err.msg() == 'mock terminal TLS failure'
			}
			errors.destroy_error(err)
		}
		assert st.connect_calls == i + 1
		assert !client.is_connected()
	}
}

fn test_mqtt_client_security_and_session() ! {
	mut mc := &clock.ManualClock{}
	unsafe {
		*mc = make_test_clock()!
	}
	defer {
		mc.destroy()
		unsafe { free(mc) }
	}
	clk := observe.manual_clock_ref(*mc)!
	schemes := ['mqtts', 'mqtt']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep_tls := &wire.Endpoint{}
	mut ep_plain := &wire.Endpoint{}
	unsafe {
		*ep_tls = wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes, 256)!
		*ep_plain = wire.parse_endpoint('mqtt://broker.acme.test:1883/v1', schemes, 256)!
	}
	limits := MqttLimits{
		max_remaining_bytes: 1024
		max_topic_bytes:     128
		max_inflight:        4
		max_subscriptions:   1
	}
	mut prov_state := &MockMqttProvider{}
	prov := MqttProviderRef{
		self:           prov_state
		connect_fn:     mock_connect
		subscribe_fn:   mock_subscribe
		unsubscribe_fn: mock_unsubscribe
		publish_fn:     mock_publish
		receive_fn:     mock_receive
		disconnect_fn:  mock_disconnect
		supports_tls:   true
		name:           'mock-mqtt'
	}

	// Plaintext rejected when forbid_plaintext (even with strict TLS if scheme is mqtt://)
	if mut bad_c := new_client(ClientConfig{
		client_id:       'c1'
		endpoint:        *ep_plain
		tls:             wire.TlsPolicy{
			mode: .disabled_plaintext_only
		}
		reconnect:       wire.ReconnectPolicy{
			mode: .never
		}
		keep_alive_mode: .seconds
		keep_alive_sec:  30
		clean_start:     true
		limits:          limits
		plaintext:       .forbid_plaintext
		clock:           clk
	}, prov)
	{
		bad_c.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_tls_required
		errors.destroy_error(err)
	}
	if mut bad_c2 := new_client(ClientConfig{
		client_id:       'c1'
		endpoint:        *ep_plain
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
		limits:          limits
		plaintext:       .forbid_plaintext
		clock:           clk
	}, prov)
	{
		bad_c2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_tls_required
		errors.destroy_error(err)
	}

	mut client := &Client{}
	unsafe {
		*client = new_client(ClientConfig{
			client_id:       'c1'
			endpoint:        *ep_tls
			tls:             wire.TlsPolicy{
				mode:            .verify_strict
				min_version:     .tls_1_3
				verify_hostname: true
				trust_store_id:  'roots'
			}
			reconnect:       wire.ReconnectPolicy{
				mode:  .backoff
				retry: resilience.RetryPolicy{
					idempotency:   .idempotent_only
					max_attempts:  3
					base_delay_ns: 100
					max_delay_ns:  1000
					backoff:       .exponential
					jitter:        .none
					clock:         clk.mono_source()
					poll_step:     10
				}
			}
			keep_alive_mode: .seconds
			keep_alive_sec:  30
			clean_start:     true
			limits:          limits
			plaintext:       .forbid_plaintext
			clock:           clk
		}, prov)!
	}

	mut bg := &bctx.Context{}
	unsafe {
		*bg = bctx.background()
	}
	// Invalid identity rejected with 0 provider connect calls
	empty_id := &identity.Identity{}
	if _ := client.connect(mut bg, empty_id) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_identity
		errors.destroy_error(err)
	}
	assert prov_state.connect_calls == 0

	mut id := &identity.Identity{}
	unsafe {
		*id = make_test_identity(clk)!
	}
	client.connect(mut bg, id)!
	assert client.is_connected()
	assert prov_state.connect_calls == 1

	sub1 := client.subscribe(mut bg, 'sensors/+/temp', .at_least_once_1)!
	destroy_mqtt_sub(sub1)
	assert client.subscription_count() == 1

	// Duplicate filter subscription updates QoS in place without exceeding max_subscriptions
	sub1_dup := client.subscribe(mut bg, 'sensors/+/temp', .at_most_once_0)!
	assert sub1_dup.qos == .at_most_once_0
	destroy_mqtt_sub(sub1_dup)
	assert client.subscription_count() == 1

	// Exceeding max_subscriptions rejected
	if sub2 := client.subscribe(mut bg, 'alerts/#', .at_most_once_0) {
		destroy_mqtt_sub(sub2)
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert client.subscription_count() == 1

	mut p := [u8(1), 2, 3]
	defer {
		unsafe { p.free() }
	}
	mut msg := &Message{}
	unsafe {
		*msg = new_message('sensors/room1/temp', p, .at_least_once_1, false, false, 0,
			'')!
	}
	pid := client.publish(mut bg, msg)!
	assert pid == 1

	rcv := client.receive(mut bg)!
	assert rcv.topic == 'sensors/room1/temp'
	destroy_mqtt_msg(rcv)

	d1, _ := client.next_reconnect_delay_ns(2, 1)!
	assert d1 == 200

	client.unsubscribe(mut bg, 'sensors/+/temp')!
	assert client.subscription_count() == 0

	client.disconnect()!
	assert !client.is_connected()
	client.destroy()
	client.destroy()
	msg.destroy()
	id.destroy()
	ep_tls.destroy()
	ep_plain.destroy()
	unsafe {
		free(msg)
		free(id)
		free(empty_id)
		free(bg)
		free(client)
		free(prov_state)
		free(ep_tls)
		free(ep_plain)
	}
}

struct SyncMqttProvider {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	next_pkt_id u16         = 1
	pub_calls   int
}

fn sync_mqtt_connect(self voidptr, mut ctx bctx.Context, cfg &ClientConfig, id &identity.Identity) ! {
	_ = self
	_ = ctx
	_ = cfg
	_ = id
}

fn sync_mqtt_subscribe(self voidptr, mut ctx bctx.Context, filter string, qos Qos) !Qos {
	_ = self
	_ = ctx
	_ = filter
	return qos
}

fn sync_mqtt_unsubscribe(self voidptr, mut ctx bctx.Context, filter string) ! {
	_ = self
	_ = ctx
	_ = filter
}

fn sync_mqtt_publish(self voidptr, mut ctx bctx.Context, msg &Message) !u16 {
	_ = ctx
	_ = msg
	mut st := unsafe { &SyncMqttProvider(self) }
	st.mtx.lock()
	pid := st.next_pkt_id
	st.next_pkt_id++
	st.pub_calls++
	st.mtx.unlock()
	return pid
}

fn sync_mqtt_receive(self voidptr, mut ctx bctx.Context, limits MqttLimits) !Message {
	_ = self
	_ = ctx
	_ = limits
	mut p := [u8(42)]
	defer {
		unsafe { p.free() }
	}
	return new_message('sensors/room1/temp', p, .at_most_once_0, false, false, 0, '')
}

fn sync_mqtt_disconnect(self voidptr) ! {
	_ = self
}

struct MqttSubWorkerArgs {
mut:
	client &Client = unsafe { nil }
	filter string
	iters  int
	ok     bool
}

fn mqtt_sub_pub_worker(args &MqttSubWorkerArgs) {
	mut a := unsafe { args }
	mut bg := &bctx.Context{}
	unsafe {
		*bg = bctx.background()
	}
	mut payload := [u8(1), 2]
	mut msg := &Message{}
	msg_val := new_message('sensors/room1/temp', payload, .at_least_once_1, false, false,
		0, '') or {
		errors.destroy_error(err)
		unsafe {
			payload.free()
			free(msg)
			free(bg)
		}
		return
	}
	unsafe {
		payload.free()
		*msg = msg_val
	}
	mut all_ok := true
	for i := 0; i < a.iters; i++ {
		sub := a.client.subscribe(mut bg, a.filter, .at_least_once_1) or {
			errors.destroy_error(err)
			all_ok = false
			break
		}
		destroy_mqtt_sub(sub)
		_ = a.client.publish(mut bg, msg) or {
			errors.destroy_error(err)
			all_ok = false
			break
		}
		a.client.unsubscribe(mut bg, a.filter) or {
			errors.destroy_error(err)
			all_ok = false
			break
		}
	}
	msg.destroy()
	unsafe {
		free(msg)
		free(bg)
	}
	a.ok = all_ok
}

struct MqttStopFlag {
mut:
	mtx   &sync.Mutex = unsafe { nil }
	ready bool
	done  bool
}

struct MqttQueryWorkerArgs {
mut:
	client &Client       = unsafe { nil }
	stop   &MqttStopFlag = unsafe { nil }
	reads  int
	ok     bool
}

fn mqtt_query_worker(args &MqttQueryWorkerArgs) {
	mut a := unsafe { args }
	for {
		_ = a.client.is_connected()
		_ = a.client.subscription_count()
		a.reads++
		a.stop.mtx.lock()
		if !a.stop.ready {
			a.stop.ready = true
		}
		done := a.stop.done
		a.stop.mtx.unlock()
		if done {
			break
		}
	}
	a.ok = true
}

fn wait_mqtt_reader_ready(mut stop MqttStopFlag) bool {
	start := time.sys_mono_now()
	for {
		stop.mtx.lock()
		r := stop.ready
		stop.mtx.unlock()
		if r {
			return true
		}
		now := time.sys_mono_now()
		if now >= start && (now - start) >= u64(5_000_000_000) {
			return false
		}
		time.sleep(100 * time.microsecond)
	}
	return false
}

fn test_mqtt_client_concurrent_sub_pub_and_queries_tsan() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep_tls := wire.parse_endpoint('mqtts://broker.acme.test:8883', schemes, 128)!
	defer {
		ep_tls.destroy()
	}
	mut pmtx := &sync.Mutex{}
	pmtx.init()
	mut pst := &SyncMqttProvider{
		mtx: pmtx
	}
	defer {
		pmtx.destroy()
		unsafe {
			free(pmtx)
			free(pst)
		}
	}
	prov := MqttProviderRef{
		self:           voidptr(pst)
		connect_fn:     sync_mqtt_connect
		subscribe_fn:   sync_mqtt_subscribe
		unsubscribe_fn: sync_mqtt_unsubscribe
		publish_fn:     sync_mqtt_publish
		receive_fn:     sync_mqtt_receive
		disconnect_fn:  sync_mqtt_disconnect
		supports_tls:   true
		name:           'sync-mqtt'
	}
	mut client := &Client{}
	client_val := new_client(ClientConfig{
		client_id:       'c-tsan'
		endpoint:        ep_tls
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
		limits:          MqttLimits{
			max_remaining_bytes: 256
			max_topic_bytes:     64
			max_subscriptions:   8
			max_inflight:        8
		}
		plaintext:       .forbid_plaintext
		clock:           clk
	}, prov) or {
		unsafe { free(client) }
		return err
	}
	unsafe {
		*client = client_val
	}
	defer {
		client.destroy()
		unsafe { free(client) }
	}

	mut id := make_test_identity(clk)!
	defer {
		id.destroy()
	}
	mut bg := bctx.background()
	client.connect(mut bg, &id)!

	mut w0 := &MqttSubWorkerArgs{
		client: client
		filter: 'sensors/+/temp'
		iters:  200
	}
	mut w1 := &MqttSubWorkerArgs{
		client: client
		filter: 'alerts/+/crit'
		iters:  200
	}
	mut smtx := &sync.Mutex{}
	smtx.init()
	mut stop := &MqttStopFlag{
		mtx: smtx
	}
	mut wq := &MqttQueryWorkerArgs{
		client: client
		stop:   stop
	}
	defer {
		smtx.destroy()
		unsafe {
			free(smtx)
			free(stop)
			free(w0)
			free(w1)
			free(wq)
		}
	}
	tq := spawn mqtt_query_worker(wq)
	ready_ok := wait_mqtt_reader_ready(mut stop)
	t0 := spawn mqtt_sub_pub_worker(w0)
	t1 := spawn mqtt_sub_pub_worker(w1)
	t0.wait()
	t1.wait()
	// Also exercise disconnect/connect transitions while query worker reads is_connected(),
	// without propagating errors before joining tq.
	mut dc_ok := true
	client.disconnect() or {
		errors.destroy_error(err)
		dc_ok = false
	}
	mut rc_ok := true
	client.connect(mut bg, &id) or {
		errors.destroy_error(err)
		rc_ok = false
	}
	smtx.lock()
	stop.done = true
	smtx.unlock()
	tq.wait()

	assert ready_ok
	assert dc_ok && rc_ok
	assert w0.ok && w1.ok && wq.ok
	assert wq.reads > 0
	assert client.is_connected()
	assert client.subscription_count() == 0
	pmtx.lock()
	pubs := pst.pub_calls
	pmtx.unlock()
	assert pubs == 400
	client.disconnect()!
	assert !client.is_connected()
}

struct CheckedMockProvider {
mut:
	mtx               &sync.Mutex = unsafe { nil }
	checked_writes    int
	last_size         PublishSize
	subscribe_calls   int
	unsubscribe_calls int
	fail_sub          bool
	sub_err_code      int
	pub_err_code      int
	force_zero_pid    bool
	force_nonzero_q0  bool
	receive_mode      int // 0=ok, 1=malformed_vbi_before_alloc, 2=oversize_hdr_before_alloc, 3=oversize_msg_post_alloc, 4=canceled, 5=deadline, 6=generic_io
	body_allocs       int
	next_pkt_id       u16 = 1
	// Optional barriers for holding QoS 1/2 publish_checked until PUBACK/PUBCOMP under TSan
	// (including independent old/new session gates to discriminate session_gen isolation).
	hold_qos_gt0   bool
	in_callback    bool
	release_ack    bool
	dual_gate      bool
	gate_count     int
	in_gate_0      bool
	in_gate_1      bool
	release_gate_0 bool
	release_gate_1 bool
	gate_0_err     bool
}

fn checked_mock_connect(self voidptr, mut ctx bctx.Context, cfg &ClientConfig, id &identity.Identity) ! {
	_ = self
	_ = ctx
	_ = cfg
	_ = id
}

fn checked_mock_subscribe(self voidptr, mut ctx bctx.Context, filter string, qos Qos) !Qos {
	_ = ctx
	_ = filter
	mut st := unsafe { &CheckedMockProvider(self) }
	st.mtx.lock()
	st.subscribe_calls++
	should_fail := st.fail_sub
	code := st.sub_err_code
	st.mtx.unlock()
	if should_fail {
		if code == err_limit_exceeded {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'broker sub limit')
		}
		return errors.new_literal(err_provider_failed, .unavailable, 'broker sub failed')
	}
	return qos
}

fn checked_mock_unsubscribe(self voidptr, mut ctx bctx.Context, filter string) ! {
	_ = ctx
	_ = filter
	mut st := unsafe { &CheckedMockProvider(self) }
	st.mtx.lock()
	st.unsubscribe_calls++
	st.mtx.unlock()
}

fn checked_mock_publish(self voidptr, mut ctx bctx.Context, msg &Message) !u16 {
	_ = ctx
	_ = msg
	mut st := unsafe { &CheckedMockProvider(self) }
	st.mtx.lock()
	err_code := st.pub_err_code
	st.mtx.unlock()
	if err_code == err_invalid_vbi {
		return errors.new_literal(err_invalid_vbi, .corrupt, 'legacy vbi error')
	}
	if err_code == err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'legacy limit error')
	}
	if err_code == err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'legacy canceled')
	}
	if err_code == err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'legacy timeout')
	}
	if err_code == err_not_connected {
		return errors.new_literal(err_not_connected, .closed, 'legacy disconnected')
	}
	if err_code == err_not_supported {
		return errors.new_literal(err_not_supported, .unsupported, 'legacy unsupported')
	}
	st.mtx.lock()
	pid := st.next_pkt_id
	st.next_pkt_id++
	st.mtx.unlock()
	return pid
}

fn checked_mock_publish_checked(self voidptr, mut ctx bctx.Context, msg &Message, props &PublishProperties, size PublishSize) !u16 {
	_ = ctx
	_ = props
	mut st := unsafe { &CheckedMockProvider(self) }
	st.mtx.lock()
	st.checked_writes++
	st.last_size = size
	err_code := st.pub_err_code
	hold := st.hold_qos_gt0 && msg.qos != .at_most_once_0
	use_dual := st.dual_gate && msg.qos != .at_most_once_0
	mut my_gate := -1
	if use_dual {
		my_gate = st.gate_count
		st.gate_count++
		if my_gate == 0 {
			st.in_gate_0 = true
		} else if my_gate == 1 {
			st.in_gate_1 = true
		}
	} else if hold {
		st.in_callback = true
	}
	zero_pid := st.force_zero_pid
	nz_q0 := st.force_nonzero_q0
	st.mtx.unlock()

	if use_dual && (my_gate == 0 || my_gate == 1) {
		start := time.sys_mono_now()
		for {
			st.mtx.lock()
			rel := if my_gate == 0 { st.release_gate_0 } else { st.release_gate_1 }
			fail0 := my_gate == 0 && st.gate_0_err
			st.mtx.unlock()
			if rel {
				if fail0 {
					return errors.new_literal(err_provider_failed, .unavailable, 'stale session error')
				}
				break
			}
			now := time.sys_mono_now()
			if now >= start && (now - start) >= u64(5_000_000_000) {
				return errors.new_literal(err_deadline_exceeded, .timeout, 'dual barrier timeout')
			}
			time.sleep(100 * time.microsecond)
		}
	} else if hold {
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
				return errors.new_literal(err_deadline_exceeded, .timeout, 'test barrier timeout')
			}
			time.sleep(100 * time.microsecond)
		}
	}

	if err_code == err_invalid_vbi {
		return errors.new_literal(err_invalid_vbi, .corrupt, 'wire vbi error')
	}
	if err_code == err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'broker max packet size exceeded')
	}
	if err_code == err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'canceled during puback')
	}
	if err_code == err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'puback timeout')
	}
	if err_code == err_not_connected {
		return errors.new_literal(err_not_connected, .closed, 'provider closed')
	}
	if err_code == err_not_supported {
		return errors.new_literal(err_not_supported, .unsupported, 'provider unsupported')
	}
	if err_code == err_provider_failed {
		return errors.new_literal(err_provider_failed, .unavailable, 'socket broken')
	}
	if msg.qos == .at_most_once_0 {
		return if nz_q0 { u16(7) } else { u16(0) }
	}
	if zero_pid {
		return u16(0)
	}
	st.mtx.lock()
	pid := st.next_pkt_id
	st.next_pkt_id++
	st.mtx.unlock()
	return pid
}

fn checked_mock_receive(self voidptr, mut ctx bctx.Context, limits MqttLimits) !Message {
	_ = ctx
	mut st := unsafe { &CheckedMockProvider(self) }
	st.mtx.lock()
	mode := st.receive_mode
	st.mtx.unlock()
	if mode == 1 {
		// Malformed non-canonical VBI rejected BEFORE body allocation.
		bad_hdr := [u8(0x30), 0x80, 0x00]
		defer {
			unsafe { (&array(&bad_hdr)).free() }
		}
		_ = validate_inbound_fixed_header(bad_hdr, limits)!
		st.mtx.lock()
		st.body_allocs++
		st.mtx.unlock()
	} else if mode == 2 {
		// Valid VBI exceeding max_remaining_bytes or max_packet_size rejected BEFORE body allocation.
		mut big_hdr := [u8(0x30), 0x00, 0x00, 0x00, 0x00]
		defer {
			unsafe { (&array(&big_hdr)).free() }
		}
		n := encode_vbi_into(limits.max_remaining_bytes, mut big_hdr[1..])!
		// Bump remaining by +1 when max_packet_size == 0, or rely on total_bytes > max_packet_size.
		if limits.max_packet_size == 0 {
			_ = encode_vbi_into(limits.max_remaining_bytes + 1, mut big_hdr[1..])!
			_ = validate_inbound_fixed_header(big_hdr[..1 + n], limits)!
		} else {
			_ = validate_inbound_fixed_header(big_hdr[..1 + n], limits)!
		}
		st.mtx.lock()
		st.body_allocs++
		st.mtx.unlock()
	} else if mode == 3 {
		// Returns a message whose payload alone <= max_remaining_bytes, but full PUBLISH packet exceeds limits.
		st.mtx.lock()
		st.body_allocs++
		st.mtx.unlock()
		mut pay := []u8{len: int(limits.max_remaining_bytes) - 2, init: u8(0x7f)}
		defer {
			unsafe { pay.free() }
		}
		return new_message('sensors/room1/temp', pay, .at_least_once_1, false, false, 9,
			'')
	} else if mode == 4 {
		return errors.new_literal(bctx.err_canceled, .canceled, 'provider canceled')
	} else if mode == 5 {
		return errors.new_literal(bctx.err_deadline_exceeded, .timeout, 'provider deadline')
	} else if mode == 6 {
		return errors.new_literal(err_provider_failed, .unavailable, 'tcp reset')
	}
	st.mtx.lock()
	st.body_allocs++
	st.mtx.unlock()
	mut ok_p := [u8(0x2a)]
	defer {
		unsafe { ok_p.free() }
	}
	return new_message('sensors/t', ok_p, .at_most_once_0, false, false, 0, '')
}

fn checked_mock_disconnect(self voidptr) ! {
	_ = self
}

fn make_checked_test_client(clk observe.ClockRef, ep wire.Endpoint, limits MqttLimits, st &CheckedMockProvider, with_checked bool, with_shared bool) !Client {
	prov := MqttProviderRef{
		self:                 voidptr(st)
		connect_fn:           checked_mock_connect
		subscribe_fn:         checked_mock_subscribe
		unsubscribe_fn:       checked_mock_unsubscribe
		publish_fn:           checked_mock_publish
		receive_fn:           checked_mock_receive
		disconnect_fn:        checked_mock_disconnect
		supports_tls:         true
		name:                 'checked-mock'
		publish_checked_fn:   if with_checked {
			CheckedPublishFn(checked_mock_publish_checked)
		} else {
			unsafe { nil }
		}
		supports_shared_subs: with_shared
	}
	return new_client(ClientConfig{
		client_id:       'c-rm01'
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
		limits:          limits
		plaintext:       .forbid_plaintext
		clock:           clk
	}, prov)
}

fn test_rm01_publish_checked_five_vectors_and_provider_copy() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883', schemes, 128)!
	defer {
		ep.destroy()
	}
	mut id := make_test_identity(clk)!
	defer {
		id.destroy()
	}
	mut pmtx := &sync.Mutex{}
	pmtx.init()
	mut st := &CheckedMockProvider{
		mtx: pmtx
	}
	defer {
		pmtx.destroy()
		unsafe {
			free(pmtx)
			free(st)
		}
	}

	// Verify new_client copies publish_checked_fn and supports_shared_subs (Adv-M3)
	// and legacy provider defaults safely to err_not_supported (130413).
	mut legacy_c := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 256
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
	}, st, false, false)!
	defer {
		legacy_c.destroy()
	}
	assert !legacy_c.supports_checked_publish()
	assert !legacy_c.supports_shared_subscriptions()
	mut bg := bctx.background()
	legacy_c.connect(mut bg, &id)!
	p_hello := [u8(`h`), `e`, `l`, `l`, `o`]
	defer {
		unsafe { (&array(&p_hello)).free() }
	}
	mut m_v1 := new_message('a/b', p_hello, .at_most_once_0, false, false, 0, '')!
	defer {
		m_v1.destroy()
	}
	empty_p := PublishProperties{}
	if _ := legacy_c.publish_checked(mut bg, &m_v1, &empty_p) {
		assert false
	} else {
		assert errors.code_of(err) == err_not_supported
		assert errors.category_of(err) == .unsupported
		errors.destroy_error(err)
	}
	assert st.checked_writes == 0

	// RV01 Vector 1: QoS 0, topic 'a/b' (3B), empty props (1B), payload 'hello' (5B) => rem=11, total=13.
	sz1 := publish_wire_size(&m_v1, &empty_p)!
	assert sz1.remaining_bytes == 11 && sz1.total_bytes == 13
	for pass in [true, false] {
		lim := MqttLimits{
			max_remaining_bytes: 128
			max_topic_bytes:     64
			max_inflight:        2
			max_subscriptions:   2
			max_packet_size:     if pass { sz1.total_bytes } else { sz1.total_bytes - 1 }
		}
		mut c := make_checked_test_client(clk, ep, lim, st, true, true)!
		assert c.supports_checked_publish()
		assert c.supports_shared_subscriptions()
		c.connect(mut bg, &id)!
		before := st.checked_writes
		if pass {
			rcpt := c.publish_checked(mut bg, &m_v1, &empty_p)!
			assert rcpt.packet_id == 0
			assert rcpt.size.total_bytes == 13
			assert st.checked_writes == before + 1
		} else {
			if _ := c.publish_checked(mut bg, &m_v1, &empty_p) {
				c.destroy()
				assert false
			} else {
				assert errors.code_of(err) == err_limit_exceeded
				errors.destroy_error(err)
			}
			assert st.checked_writes == before
		}
		c.destroy()
	}

	// RV01 Vector 2: QoS 1 (+2B Packet Identifier) => rem=13, total=15.
	mut m_v2 := new_message('a/b', p_hello, .at_least_once_1, false, false, 0, '')!
	defer {
		m_v2.destroy()
	}
	sz2 := publish_wire_size(&m_v2, &empty_p)!
	assert sz2.packet_id_bytes == 2 && sz2.remaining_bytes == 13 && sz2.total_bytes == 15
	mut c_v2_fit := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 13
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
		max_packet_size:     15
	}, st, true, false)!
	c_v2_fit.connect(mut bg, &id)!
	r2 := c_v2_fit.publish_checked(mut bg, &m_v2, &empty_p)!
	assert r2.packet_id >= 1 && r2.size.total_bytes == 15
	c_v2_fit.destroy()

	mut c_v2_fail := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 12
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
	}, st, true, false)!
	c_v2_fail.connect(mut bg, &id)!
	w_before_v2 := st.checked_writes
	if _ := c_v2_fail.publish_checked(mut bg, &m_v2, &empty_p) {
		c_v2_fail.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert st.checked_writes == w_before_v2
	// Also verify Message.validate catches header+payload exceeding max_remaining_bytes even though payload.len (5) <= 12.
	if _ := m_v2.validate(MqttLimits{
		max_remaining_bytes: 12
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
	})
	{
		c_v2_fail.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	c_v2_fail.destroy()

	// RV01 Vector 3: QoS 2 + rich MQTT 5.0 PUBLISH properties + multiple UserProperties.
	corr := [u8(0xde), 0xad, 0xbe, 0xef]
	ups := [
		UserProperty{
			key:   'k1'
			value: 'v1'
		},
		UserProperty{
			key:   'tenant'
			value: 'acme'
		},
	]
	defer {
		unsafe {
			(&array(&corr)).free()
			(&array(&ups)).free()
		}
	}
	mut m_v3 := new_message('sensors/bay1/temp', p_hello, .exactly_once_protocol_2, false,
		false, 0, 'reply/bay1')!
	defer {
		m_v3.destroy()
	}
	p_v3 := PublishProperties{
		payload_format:     .utf8_text
		has_message_expiry: true
		message_expiry_sec: 60
		correlation_data:   corr
		content_type:       'application/json'
		user_properties:    ups
	}
	// P = 2(pf) + 5(exp) + 13(rt) + 7(corr) + 19(ct) + 9(up1) + 15(up2) = 70 bytes (vbi=1).
	// rem = 2 + 17 + 2 + 1 + 70 + 5 = 97, fixed = 2, total = 99.
	sz3 := publish_wire_size(&m_v3, &p_v3)!
	assert sz3.properties_bytes == 70 && sz3.remaining_bytes == 97 && sz3.total_bytes == 99
	mut c_v3_fit := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 128
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
		max_packet_size:     99
	}, st, true, false)!
	c_v3_fit.connect(mut bg, &id)!
	r3 := c_v3_fit.publish_checked(mut bg, &m_v3, &p_v3)!
	assert r3.size.total_bytes == 99
	c_v3_fit.destroy()

	mut c_v3_fail := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 128
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
		max_packet_size:     98
	}, st, true, false)!
	c_v3_fail.connect(mut bg, &id)!
	w_before_v3 := st.checked_writes
	if _ := c_v3_fail.publish_checked(mut bg, &m_v3, &p_v3) {
		c_v3_fail.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert st.checked_writes == w_before_v3
	c_v3_fail.destroy()

	// RV01 Vector 4: Topic Alias (omit_topic_name: true => T=0 + 3B alias prop; false => T=len + 3B alias prop).
	mut m_v4 := new_message('factory/line1/sensor/temp', p_hello, .at_least_once_1, false,
		false, 0, '')!
	defer {
		m_v4.destroy()
	}
	p_alias_omit := PublishProperties{
		topic_alias:     7
		omit_topic_name: true
	}
	// T=0 => topic_field=2, I=2, vbi(3)=1, P=3, D=5 => rem=13, total=15.
	sz4_omit := publish_wire_size(&m_v4, &p_alias_omit)!
	assert sz4_omit.topic_field_bytes == 2 && sz4_omit.properties_bytes == 3
	assert sz4_omit.remaining_bytes == 13 && sz4_omit.total_bytes == 15

	p_alias_full := PublishProperties{
		topic_alias:     7
		omit_topic_name: false
	}
	// T=25 => topic_field=27, I=2, vbi(3)=1, P=3, D=5 => rem=38, total=40.
	sz4_full := publish_wire_size(&m_v4, &p_alias_full)!
	assert sz4_full.topic_field_bytes == 27 && sz4_full.remaining_bytes == 38
	assert sz4_full.total_bytes == 40

	mut c_v4 := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 128
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
		max_packet_size:     15
	}, st, true, false)!
	c_v4.connect(mut bg, &id)!
	r4 := c_v4.publish_checked(mut bg, &m_v4, &p_alias_omit)!
	assert r4.size.total_bytes == 15
	// Without omit_topic_name, same message exceeds max_packet_size=15 (total=40).
	w_before_v4 := st.checked_writes
	if _ := c_v4.publish_checked(mut bg, &m_v4, &p_alias_full) {
		c_v4.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert st.checked_writes == w_before_v4
	// omit_topic_name without topic_alias rejected fail-closed (130403).
	bad_omit := PublishProperties{
		omit_topic_name: true
	}
	if _ := c_v4.publish_checked(mut bg, &m_v4, &bad_omit) {
		c_v4.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_topic
		errors.destroy_error(err)
	}
	assert st.checked_writes == w_before_v4
	c_v4.destroy()

	// RV01 Vector 5: VBI 127 -> 128 boundary jump (total 129 -> 131; max_packet_size=130 accepts 127B rem and rejects 128B rem).
	mut pay123 := []u8{len: 123, init: u8(0x11)}
	mut pay124 := []u8{len: 124, init: u8(0x11)}
	defer {
		unsafe {
			pay123.free()
			pay124.free()
		}
	}
	mut m_127 := new_message('t', pay123, .at_most_once_0, false, false, 0, '')!
	mut m_128 := new_message('t', pay124, .at_most_once_0, false, false, 0, '')!
	defer {
		m_127.destroy()
		m_128.destroy()
	}
	mut c_v5 := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 256
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
		max_packet_size:     130
	}, st, true, false)!
	c_v5.connect(mut bg, &id)!
	r_127 := c_v5.publish_checked(mut bg, &m_127, &empty_p)!
	assert r_127.size.remaining_bytes == 127 && r_127.size.total_bytes == 129
	w_before_v5 := st.checked_writes
	if _ := c_v5.publish_checked(mut bg, &m_128, &empty_p) {
		c_v5.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert st.checked_writes == w_before_v5
	// Negative property checks: outbound subscription_ids, conflicting response_topic, expiry mismatch, NUL in user property.
	bad_sub_ids := [u32(1)]
	defer {
		unsafe { (&array(&bad_sub_ids)).free() }
	}
	p_bad_sid := PublishProperties{
		subscription_ids: bad_sub_ids
	}
	if _ := c_v5.publish_checked(mut bg, &m_v1, &p_bad_sid) {
		c_v5.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	p_bad_rt := PublishProperties{
		response_topic: 'reply/other'
	}
	if _ := c_v5.publish_checked(mut bg, &m_v3, &p_bad_rt) {
		c_v5.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	p_bad_exp := PublishProperties{
		has_message_expiry: false
		message_expiry_sec: 15
	}
	if _ := c_v5.publish_checked(mut bg, &m_v1, &p_bad_exp) {
		c_v5.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	assert st.checked_writes == w_before_v5
	c_v5.destroy()
}

fn test_rm01_error_preservation_publish_checked_and_receive() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883', schemes, 128)!
	defer {
		ep.destroy()
	}
	mut id := make_test_identity(clk)!
	defer {
		id.destroy()
	}
	mut pmtx := &sync.Mutex{}
	pmtx.init()
	mut st := &CheckedMockProvider{
		mtx: pmtx
	}
	defer {
		pmtx.destroy()
		unsafe {
			free(pmtx)
			free(st)
		}
	}
	mut client := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 64
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
		max_packet_size:     65
	}, st, true, true)!
	defer {
		client.destroy()
	}
	mut bg := bctx.background()
	client.connect(mut bg, &id)!

	p := [u8(0x01), 0x02]
	defer {
		unsafe { (&array(&p)).free() }
	}
	mut msg := new_message('sensors/t', p, .at_least_once_1, false, false, 0, '')!
	defer {
		msg.destroy()
	}
	empty_p := PublishProperties{}

	// Provider errors preserved in publish_checked AND legacy publish (and inflight slot released after every error).
	pub_codes := [err_invalid_vbi, err_limit_exceeded, err_canceled, err_deadline_exceeded,
		err_not_connected, err_not_supported, err_provider_failed]
	defer {
		unsafe { (&array(&pub_codes)).free() }
	}
	for code in pub_codes {
		st.pub_err_code = code
		if _ := client.publish_checked(mut bg, &msg, &empty_p) {
			assert false
		} else {
			assert errors.code_of(err) == code
			errors.destroy_error(err)
		}
		assert client.inflight_count() == 0
		if code != err_provider_failed {
			if _ := client.publish(mut bg, &msg) {
				assert false
			} else {
				assert errors.code_of(err) == code
				errors.destroy_error(err)
			}
			assert client.inflight_count() == 0
		}
	}
	st.pub_err_code = 0

	// Zero packet_id for QoS 1 rejected and slot released.
	st.force_zero_pid = true
	if _ := client.publish_checked(mut bg, &msg, &empty_p) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
	assert client.inflight_count() == 0
	st.force_zero_pid = false

	// Non-zero packet_id for QoS 0 rejected.
	mut q0_msg := new_message('sensors/t', p, .at_most_once_0, false, false, 0, '')!
	defer {
		q0_msg.destroy()
	}
	st.force_nonzero_q0 = true
	if _ := client.publish_checked(mut bg, &q0_msg, &empty_p) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
	st.force_nonzero_q0 = false

	// Client.receive preserves 130404 (malformed VBI before body alloc) and 130406 (oversized before body alloc).
	st.receive_mode = 1
	if rcv1 := client.receive(mut bg) {
		destroy_mqtt_msg(rcv1)
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		assert errors.category_of(err) == .corrupt
		errors.destroy_error(err)
	}
	assert st.body_allocs == 0

	st.receive_mode = 2
	if rcv2 := client.receive(mut bg) {
		destroy_mqtt_msg(rcv2)
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		assert errors.category_of(err) == .limit_exceeded
		errors.destroy_error(err)
	}
	assert st.body_allocs == 0

	// Post-receive Message.validate rejects message whose payload fits max_remaining_bytes but full PUBLISH exceeds limits (0 leaks).
	st.receive_mode = 3
	if rcv3 := client.receive(mut bg) {
		destroy_mqtt_msg(rcv3)
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert st.body_allocs == 1

	st.receive_mode = 4
	if rcv4 := client.receive(mut bg) {
		destroy_mqtt_msg(rcv4)
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
	st.receive_mode = 5
	if rcv5 := client.receive(mut bg) {
		destroy_mqtt_msg(rcv5)
		assert false
	} else {
		assert errors.code_of(err) == err_deadline_exceeded
		errors.destroy_error(err)
	}
	st.receive_mode = 6
	if rcv6 := client.receive(mut bg) {
		destroy_mqtt_msg(rcv6)
		assert false
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
}

fn test_rm01_shared_subscriptions_client_lifecycle() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883', schemes, 128)!
	defer {
		ep.destroy()
	}
	mut id := make_test_identity(clk)!
	defer {
		id.destroy()
	}
	mut pmtx := &sync.Mutex{}
	pmtx.init()
	mut st := &CheckedMockProvider{
		mtx: pmtx
	}
	defer {
		pmtx.destroy()
		unsafe {
			free(pmtx)
			free(st)
		}
	}
	mut bg := bctx.background()

	// Unsupported provider rejects valid $share/ immediately with 130413 before max_subscriptions
	// (both subscribe and unsubscribe).
	mut c_unsup := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 256
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   1
	}, st, true, false)!
	defer {
		c_unsup.destroy()
	}
	c_unsup.connect(mut bg, &id)!
	if sub_u := c_unsup.subscribe(mut bg, r'$share/g/sport/+', .at_least_once_1) {
		destroy_mqtt_sub(sub_u)
		assert false
	} else {
		assert errors.code_of(err) == err_not_supported
		errors.destroy_error(err)
	}
	if _ := c_unsup.unsubscribe(mut bg, r'$share/g/sport/+') {
		assert false
	} else {
		assert errors.code_of(err) == err_not_supported
		errors.destroy_error(err)
	}
	assert c_unsup.subscription_count() == 0
	assert st.subscribe_calls == 0
	assert st.unsubscribe_calls == 0

	// Supported provider: validate §4.8.2 before max_subscriptions, preserve full identity across dedup/update/unsubscribe.
	mut c := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 256
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
	}, st, true, true)!
	defer {
		c.destroy()
	}
	c.connect(mut bg, &id)!

	for bad in [r'$share//sport', r'$share/g/', r'$share/g+1/sport', r'$share/g/$share/h/a'] {
		if sub_b := c.subscribe(mut bg, bad, .at_least_once_1) {
			destroy_mqtt_sub(sub_b)
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_topic
			errors.destroy_error(err)
		}
	}
	assert c.subscription_count() == 0
	assert st.subscribe_calls == 0

	s1 := c.subscribe(mut bg, r'$share/g1/sport/+', .at_least_once_1)!
	assert s1.filter == r'$share/g1/sport/+' && s1.qos == .at_least_once_1
	destroy_mqtt_sub(s1)
	assert c.subscription_count() == 1

	// Re-subscribing identical shared filter updates QoS in place without consuming slot #2.
	s1_upd := c.subscribe(mut bg, r'$share/g1/sport/+', .at_most_once_0)!
	assert s1_upd.qos == .at_most_once_0
	destroy_mqtt_sub(s1_upd)
	assert c.subscription_count() == 1

	// Distinct ShareName consumes slot #2.
	s2 := c.subscribe(mut bg, r'$share/g2/sport/+', .at_least_once_1)!
	destroy_mqtt_sub(s2)
	assert c.subscription_count() == 2

	// Plain 'sport/+' is distinct from '$share/g1/sport/+' and hits max_subscriptions=2.
	if s3 := c.subscribe(mut bg, 'sport/+', .at_most_once_0) {
		destroy_mqtt_sub(s3)
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	// Invalid $share/ while full still fails with err_invalid_topic (validated BEFORE max_subscriptions!).
	if s4 := c.subscribe(mut bg, r'$share//sport', .at_most_once_0) {
		destroy_mqtt_sub(s4)
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_topic
		errors.destroy_error(err)
	}

	c.unsubscribe(mut bg, r'$share/g1/sport/+')!
	assert c.subscription_count() == 1
	s_plain := c.subscribe(mut bg, 'sport/+', .at_most_once_0)!
	destroy_mqtt_sub(s_plain)
	assert c.subscription_count() == 2
}

struct InflightPubWorkerArgs {
mut:
	client &Client = unsafe { nil }
	qos    Qos     = .at_least_once_1
	ok     bool
	code   int
}

fn inflight_pub_worker(args &InflightPubWorkerArgs) {
	mut a := unsafe { args }
	mut bg := &bctx.Context{}
	unsafe {
		*bg = bctx.background()
	}
	mut p := [u8(0xaa), 0xbb]
	mut msg := &Message{}
	mv := new_message('sensors/hold', p, a.qos, false, false, 0, '') or {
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
	empty_p := PublishProperties{}
	if _ := a.client.publish_checked(mut bg, msg, &empty_p) {
		a.ok = true
	} else {
		a.code = errors.code_of(err)
		errors.destroy_error(err)
	}
	msg.destroy()
	unsafe {
		free(msg)
		free(bg)
	}
}

fn wait_provider_in_callback(st &CheckedMockProvider) bool {
	mut s := unsafe { st }
	start := time.sys_mono_now()
	for {
		s.mtx.lock()
		inside := s.in_callback
		s.mtx.unlock()
		if inside {
			return true
		}
		now := time.sys_mono_now()
		if now >= start && (now - start) >= u64(5_000_000_000) {
			return false
		}
		time.sleep(100 * time.microsecond)
	}
	return false
}

fn test_rm01_max_inflight_hold_until_ack_and_disconnect_tsan() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883', schemes, 128)!
	defer {
		ep.destroy()
	}
	mut id := make_test_identity(clk)!
	defer {
		id.destroy()
	}
	mut pmtx := &sync.Mutex{}
	pmtx.init()
	mut st := &CheckedMockProvider{
		mtx:          pmtx
		hold_qos_gt0: true
	}
	defer {
		pmtx.destroy()
		unsafe {
			free(pmtx)
			free(st)
		}
	}
	mut client := &Client{}
	cv := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 256
		max_topic_bytes:     64
		max_inflight:        1
		max_subscriptions:   4
	}, st, true, true) or {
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
	mut bg := bctx.background()
	client.connect(mut bg, &id)!

	// 1. QoS 1 publish holds the single inflight slot until PUBACK release.
	mut w1 := &InflightPubWorkerArgs{
		client: client
		qos:    .at_least_once_1
	}
	defer {
		unsafe { free(w1) }
	}
	t1 := spawn inflight_pub_worker(w1)
	entered := wait_provider_in_callback(st)

	// While held: inflight == 1, concurrent QoS 1 & QoS 2 rejected (130406, 0 extra writes), QoS 0 passes (no deadlock!).
	mut concurrent_q1_rejected := false
	mut concurrent_q2_rejected := false
	mut concurrent_q0_ok := false
	mut inflight_seen := 0
	if entered {
		inflight_seen = client.inflight_count()
		p := [u8(0x01)]
		defer {
			unsafe { (&array(&p)).free() }
		}
		mut mq1 := new_message('sensors/c1', p, .at_least_once_1, false, false, 0, '')!
		mut mq2 := new_message('sensors/c2', p, .exactly_once_protocol_2, false, false,
			0, '')!
		mut mq0 := new_message('sensors/c0', p, .at_most_once_0, false, false, 0, '')!
		defer {
			mq1.destroy()
			mq2.destroy()
			mq0.destroy()
		}
		empty_p := PublishProperties{}
		if _ := client.publish_checked(mut bg, &mq1, &empty_p) {
			concurrent_q1_rejected = false
		} else {
			concurrent_q1_rejected = errors.code_of(err) == err_limit_exceeded
			errors.destroy_error(err)
		}
		if _ := client.publish_checked(mut bg, &mq2, &empty_p) {
			concurrent_q2_rejected = false
		} else {
			concurrent_q2_rejected = errors.code_of(err) == err_limit_exceeded
			errors.destroy_error(err)
		}
		if rcpt0 := client.publish_checked(mut bg, &mq0, &empty_p) {
			concurrent_q0_ok = rcpt0.packet_id == 0
		} else {
			errors.destroy_error(err)
		}
	}
	pmtx.lock()
	st.release_ack = true
	pmtx.unlock()
	t1.wait()

	assert entered
	assert inflight_seen == 1
	assert concurrent_q1_rejected && concurrent_q2_rejected && concurrent_q0_ok
	assert w1.ok
	assert client.inflight_count() == 0

	// 2. Discriminating session_gen isolation test (Adv #8):
	// Hold BOTH old-session callback (gate 0) and new-session callback (gate 1) concurrently;
	// release ONLY old-session callback (tested on both success and error paths) and assert
	// new session still holds inflight == 1 and rejects concurrent QoS 1/legacy publishes.
	p3 := [u8(0x03)]
	defer {
		unsafe { (&array(&p3)).free() }
	}
	mut m3 := new_message('sensors/third', p3, .at_least_once_1, false, false, 0, '')!
	defer {
		m3.destroy()
	}
	empty_p3 := PublishProperties{}
	for old_fails in [false, true] {
		pmtx.lock()
		st.hold_qos_gt0 = false
		st.dual_gate = true
		st.gate_count = 0
		st.in_gate_0 = false
		st.in_gate_1 = false
		st.release_gate_0 = false
		st.release_gate_1 = false
		st.gate_0_err = old_fails
		pmtx.unlock()

		mut w_old := &InflightPubWorkerArgs{
			client: client
			qos:    .at_least_once_1
		}
		mut w_new := &InflightPubWorkerArgs{
			client: client
			qos:    .at_least_once_1
		}
		t_old := spawn inflight_pub_worker(w_old)
		// Wait for old callback to enter gate 0.
		mut g0_entered := false
		start0 := time.sys_mono_now()
		for {
			pmtx.lock()
			g0_entered = st.in_gate_0
			pmtx.unlock()
			if g0_entered {
				break
			}
			now := time.sys_mono_now()
			if now >= start0 && (now - start0) >= u64(5_000_000_000) {
				break
			}
			time.sleep(100 * time.microsecond)
		}
		// Disconnect & reconnect while w_old is still blocked in gate 0.
		client.disconnect() or { errors.destroy_error(err) }
		dc_zero := !client.is_connected() && client.inflight_count() == 0
		client.connect(mut bg, &id) or { errors.destroy_error(err) }
		// Launch w_new in the NEW session; it holds gate 1 (inflight == 1).
		t_new := spawn inflight_pub_worker(w_new)
		mut g1_entered := false
		start1 := time.sys_mono_now()
		for {
			pmtx.lock()
			g1_entered = st.in_gate_1
			pmtx.unlock()
			if g1_entered {
				break
			}
			now := time.sys_mono_now()
			if now >= start1 && (now - start1) >= u64(5_000_000_000) {
				break
			}
			time.sleep(100 * time.microsecond)
		}
		// Release ONLY old-session callback and join t_old while w_new STILL holds gate 1!
		pmtx.lock()
		st.release_gate_0 = true
		pmtx.unlock()
		t_old.wait()

		// CRITICAL: stale session completion must NOT decrement the new session's inflight count!
		still_one := client.inflight_count() == 1
		mut third_checked_rej := false
		mut third_legacy_rej := false
		if _ := client.publish_checked(mut bg, &m3, &empty_p3) {
			third_checked_rej = false
		} else {
			third_checked_rej = errors.code_of(err) == err_limit_exceeded
			errors.destroy_error(err)
		}
		if _ := client.publish(mut bg, &m3) {
			third_legacy_rej = false
		} else {
			third_legacy_rej = errors.code_of(err) == err_limit_exceeded
			errors.destroy_error(err)
		}

		// Now release w_new and verify clean teardown to 0.
		pmtx.lock()
		st.release_gate_1 = true
		pmtx.unlock()
		t_new.wait()

		w_new_ok := w_new.ok
		unsafe {
			free(w_old)
			free(w_new)
		}
		assert g0_entered && dc_zero && g1_entered
		assert still_one && third_checked_rej && third_legacy_rej
		assert w_new_ok
		assert client.inflight_count() == 0
	}
	client.disconnect()!
}

struct SharedHdrWorkerArgs {
mut:
	buf    []u8
	limits MqttLimits
	iters  int
	ok     bool
}

fn shared_hdr_worker(args &SharedHdrWorkerArgs) {
	mut a := unsafe { args }
	mut all_ok := true
	for _ in 0 .. a.iters {
		hdr := validate_inbound_fixed_header(a.buf, a.limits) or {
			errors.destroy_error(err)
			all_ok = false
			break
		}
		if hdr.packet_type != .publish || hdr.remaining_bytes != 128 || hdr.total_bytes != 131 {
			all_ok = false
			break
		}
	}
	a.ok = all_ok
}

fn test_rm01_validate_inbound_fixed_header_concurrent_shared_buffer_tsan() ! {
	// Previously-unsliced shared buffer validated concurrently across threads (zero-slice TSan check).
	buf := [u8(0x32), 0x80, 0x01]
	defer {
		unsafe { (&array(&buf)).free() }
	}
	lim := MqttLimits{
		max_remaining_bytes: 256
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
		max_packet_size:     131
	}
	mut wa := &SharedHdrWorkerArgs{
		buf:    buf
		limits: lim
		iters:  500
	}
	mut wb := &SharedHdrWorkerArgs{
		buf:    buf
		limits: lim
		iters:  500
	}
	defer {
		unsafe {
			free(wa)
			free(wb)
		}
	}
	ta := spawn shared_hdr_worker(wa)
	tb := spawn shared_hdr_worker(wb)
	ta.wait()
	tb.wait()
	assert wa.ok && wb.ok
}

fn test_rm01_defensive_negative_boundaries() ! {
	// 1. MqttLimits.effective_max_packet_size interactions & invalid max_packet_size ceiling.
	l_derived := MqttLimits{
		max_remaining_bytes: 127
		max_topic_bytes:     64
		max_inflight:        1
		max_subscriptions:   1
	}
	assert l_derived.effective_max_packet_size()! == 129
	l_tighter := MqttLimits{
		max_remaining_bytes: 127
		max_topic_bytes:     64
		max_inflight:        1
		max_subscriptions:   1
		max_packet_size:     64
	}
	assert l_tighter.effective_max_packet_size()! == 64
	l_looser := MqttLimits{
		max_remaining_bytes: 127
		max_topic_bytes:     64
		max_inflight:        1
		max_subscriptions:   1
		max_packet_size:     500
	}
	assert l_looser.effective_max_packet_size()! == 129
	l_over := MqttLimits{
		max_remaining_bytes: 127
		max_topic_bytes:     64
		max_inflight:        1
		max_subscriptions:   1
		max_packet_size:     max_mqtt_packet_bytes + 1
	}
	if _ := l_over.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// 2. subscription_ids 0 (130401) and > max_vbi_value (130404).
	sid_zero := [u32(0)]
	sid_over := [max_vbi_value + 1]
	defer {
		unsafe {
			(&array(&sid_zero)).free()
			(&array(&sid_over)).free()
		}
	}
	p_sid0 := PublishProperties{
		subscription_ids: sid_zero
	}
	if _ := publish_properties_wire_len(&p_sid0, '', 64) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	p_sid_over := PublishProperties{
		subscription_ids: sid_over
	}
	if _ := publish_properties_wire_len(&p_sid_over, '', 64) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		errors.destroy_error(err)
	}

	// 3. Invalid UTF-8, embedded NUL, and 65535/65536 limits on content_type, user_properties, correlation_data.
	bad_utf8_bytes := [u8(0xff), 0xfe]
	nul_bytes := [u8(`a`), 0x00, `b`]
	defer {
		unsafe {
			(&array(&bad_utf8_bytes)).free()
			(&array(&nul_bytes)).free()
		}
	}
	bad_utf8 := bad_utf8_bytes.bytestr()
	with_nul := nul_bytes.bytestr()
	defer {
		unsafe {
			bad_utf8.free()
			with_nul.free()
		}
	}
	p_bad_ct_utf8 := PublishProperties{
		content_type: bad_utf8
	}
	if _ := publish_properties_wire_len(&p_bad_ct_utf8, '', 64) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	p_bad_ct_nul := PublishProperties{
		content_type: with_nul
	}
	if _ := publish_properties_wire_len(&p_bad_ct_nul, '', 64) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	up_nul := [UserProperty{
		key:   'k'
		value: with_nul
	}]
	defer {
		unsafe { (&array(&up_nul)).free() }
	}
	p_up_nul := PublishProperties{
		user_properties: up_nul
	}
	if _ := publish_properties_wire_len(&p_up_nul, '', 64) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Binary correlation_data ALLOWS NUL bytes, accepts 65535B, and rejects 65536B (130406).
	p_corr_nul := PublishProperties{
		correlation_data: nul_bytes
	}
	assert publish_properties_wire_len(&p_corr_nul, '', 64)! == u32(3 + 3)

	mut b65535 := []u8{len: 65_535, init: u8(`x`)}
	mut b65536 := []u8{len: 65_536, init: u8(`x`)}
	defer {
		unsafe {
			b65535.free()
			b65536.free()
		}
	}
	s65535 := b65535.bytestr()
	s65536 := b65536.bytestr()
	defer {
		unsafe {
			s65535.free()
			s65536.free()
		}
	}
	p_ct_max := PublishProperties{
		content_type: s65535
	}
	assert publish_properties_wire_len(&p_ct_max, '', 64)! == u32(3 + 65_535)
	p_ct_over := PublishProperties{
		content_type: s65536
	}
	if _ := publish_properties_wire_len(&p_ct_over, '', 64) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	p_corr_max := PublishProperties{
		correlation_data: b65535
	}
	assert publish_properties_wire_len(&p_corr_max, '', 64)! == u32(3 + 65_535)
	p_corr_over := PublishProperties{
		correlation_data: b65536
	}
	if _ := publish_properties_wire_len(&p_corr_over, '', 64) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// 4. validate_inbound_fixed_header negative vectors (OASIS §2.1.3 flags, min PUBLISH len, truncated VBI, remaining-only limit).
	lim_rem_only := MqttLimits{
		max_remaining_bytes: 64
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
	}
	// Reserved type 0, invalid CONNECT flags, invalid PUBREL flags, invalid SUBSCRIBE flags,
	// PUBLISH QoS=3, PUBLISH QoS=0+DUP=1, truncated VBI, PINGREQ non-zero rem, PUBLISH rem<min.
	corrupt_prefixes := [
		[u8(0x00), 0x00],
		[u8(0x11), 0x00],
		[u8(0x60), 0x02],
		[u8(0x80), 0x05],
		[u8(0x36), 0x08],
		[u8(0x38), 0x08],
		[u8(0x30), 0x80],
		[u8(0xc0), 0x01],
		[u8(0x30), 0x03],
		[u8(0x32), 0x05],
	]
	defer {
		unsafe {
			for pfx in corrupt_prefixes {
				(&array(&pfx)).free()
			}
			(&array(&corrupt_prefixes)).free()
		}
	}
	for pfx in corrupt_prefixes {
		if _ := validate_inbound_fixed_header(pfx, lim_rem_only) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_vbi
			errors.destroy_error(err)
		}
	}
	// Valid PUBLISH header with rem=64 accepted, rem=65 rejected with 130406 when max_packet_size==0.
	hdr_ok := [u8(0x30), 64]
	hdr_over := [u8(0x30), 65]
	defer {
		unsafe {
			(&array(&hdr_ok)).free()
			(&array(&hdr_over)).free()
		}
	}
	h_ok := validate_inbound_fixed_header(hdr_ok, lim_rem_only)!
	assert h_ok.remaining_bytes == 64 && h_ok.total_bytes == 66
	if _ := validate_inbound_fixed_header(hdr_over, lim_rem_only) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// 5. Invalid UTF-8 and embedded NUL in $share/ ShareName rejected with 130403.
	sh_nul_bytes := [u8(`$`), `s`, `h`, `a`, `r`, `e`, `/`, `g`, 0x00, `1`, `/`, `a`]
	sh_utf8_bytes := [u8(`$`), `s`, `h`, `a`, `r`, `e`, `/`, 0xff, `/`, `a`]
	defer {
		unsafe {
			(&array(&sh_nul_bytes)).free()
			(&array(&sh_utf8_bytes)).free()
		}
	}
	sh_nul := sh_nul_bytes.bytestr()
	sh_utf8 := sh_utf8_bytes.bytestr()
	defer {
		unsafe {
			sh_nul.free()
			sh_utf8.free()
		}
	}
	for bad_sh in [sh_nul, sh_utf8] {
		if _ := validate_topic_filter(bad_sh, 64) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_topic
			errors.destroy_error(err)
		}
		if mut sf := parse_shared_filter(bad_sh, 64) {
			sf.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_topic
			errors.destroy_error(err)
		}
	}
}

struct SharedRollbackWorkerArgs {
mut:
	client &Client = unsafe { nil }
	filter string
	iters  int
	ok     bool
}

fn shared_rollback_worker(args &SharedRollbackWorkerArgs) {
	mut a := unsafe { args }
	mut bg := &bctx.Context{}
	unsafe {
		*bg = bctx.background()
	}
	mut all_ok := true
	for _ in 0 .. a.iters {
		if sub := a.client.subscribe(mut bg, a.filter, .at_least_once_1) {
			destroy_mqtt_sub(sub)
			all_ok = false
			break
		} else {
			if errors.code_of(err) != err_provider_failed {
				errors.destroy_error(err)
				all_ok = false
				break
			}
			errors.destroy_error(err)
		}
	}
	unsafe { free(bg) }
	a.ok = all_ok
}

fn test_rm01_shared_subscribe_concurrent_pending_rollback_tsan() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883', schemes, 128)!
	defer {
		ep.destroy()
	}
	mut id := make_test_identity(clk)!
	defer {
		id.destroy()
	}
	mut pmtx := &sync.Mutex{}
	pmtx.init()
	mut st := &CheckedMockProvider{
		mtx:      pmtx
		fail_sub: true
	}
	defer {
		pmtx.destroy()
		unsafe {
			free(pmtx)
			free(st)
		}
	}
	mut client := &Client{}
	cv := make_checked_test_client(clk, ep, MqttLimits{
		max_remaining_bytes: 256
		max_topic_bytes:     64
		max_inflight:        2
		max_subscriptions:   2
	}, st, true, true) or {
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
	mut bg := bctx.background()
	client.connect(mut bg, &id)!

	mut wa := &SharedRollbackWorkerArgs{
		client: client
		filter: r'$share/g1/sensors/+'
		iters:  100
	}
	mut wb := &SharedRollbackWorkerArgs{
		client: client
		filter: r'$share/g2/alerts/#'
		iters:  100
	}
	defer {
		unsafe {
			free(wa)
			free(wb)
		}
	}
	ta := spawn shared_rollback_worker(wa)
	tb := spawn shared_rollback_worker(wb)
	ta.wait()
	tb.wait()

	assert wa.ok && wb.ok
	assert client.subscription_count() == 0

	// After 200 concurrent failing shared subscribes, both max_subscriptions slots must be free.
	pmtx.lock()
	st.fail_sub = false
	pmtx.unlock()
	s1 := client.subscribe(mut bg, r'$share/g1/sensors/+', .at_least_once_1)!
	s2 := client.subscribe(mut bg, r'$share/g2/alerts/#', .at_most_once_0)!
	destroy_mqtt_sub(s1)
	destroy_mqtt_sub(s2)
	assert client.subscription_count() == 2
	client.disconnect()!
}
