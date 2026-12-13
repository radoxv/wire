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
