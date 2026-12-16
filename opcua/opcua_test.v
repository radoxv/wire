module opcua

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import inspect
import observe
import time
import wire

struct MockOpcuaProvider {
mut:
	server_digest inspect.Digest
	status_code   u32
	source_ns     i64
	server_ns     i64
	payload_len   int
	connect_fail  bool
	closed_calls  int
}

fn mock_opcua_connect(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, policy &TrustPolicy) !inspect.Digest {
	_ = ctx
	_ = ep
	_ = policy
	st := unsafe { &MockOpcuaProvider(self) }
	if st.connect_fail {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock connect failed')
	}
	return st.server_digest
}

fn mock_opcua_read(self voidptr, mut ctx bctx.Context, node &NodeRef, max_bytes int) !DataValue {
	_ = ctx
	_ = node
	_ = max_bytes
	st := unsafe { &MockOpcuaProvider(self) }
	mut payload := []u8{len: st.payload_len, init: u8(0x42)}
	defer {
		unsafe { payload.free() }
	}
	return new_data_value(st.status_code, st.source_ns, st.server_ns, payload, schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	})
}

fn mock_opcua_subscribe(self voidptr, mut ctx bctx.Context, cfg SubscriptionConfig) !RevisedSubscription {
	_ = self
	_ = ctx
	return RevisedSubscription{
		subscription_id:                7
		revised_publishing_interval_ms: cfg.publishing_interval_ms
		revised_max_keep_alive_count:   cfg.max_keep_alive_count
		revised_lifetime_count:         cfg.lifetime_count
	}
}

fn mock_opcua_unsubscribe(self voidptr, mut ctx bctx.Context, sub_id u32) ! {
	_ = self
	_ = ctx
	_ = sub_id
}

fn mock_opcua_close(self voidptr) ! {
	mut st := unsafe { &MockOpcuaProvider(self) }
	st.closed_calls++
}

fn make_test_digest(seed u8) inspect.Digest {
	mut data := []u8{len: 4, init: seed}
	defer {
		unsafe { data.free() }
	}
	return inspect.sha256_bytes(data)
}

fn make_test_endpoint() !wire.Endpoint {
	mut schemes := ['opc.tcp']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	return wire.parse_endpoint('opc.tcp://plc.local:4840/UA/Server', schemes, 128)
}

fn test_opcua_status_severity() {
	assert status_severity(u32(0x00000000)) == .good
	assert status_severity(u32(0x40000000)) == .uncertain
	assert status_severity(u32(0x80000000)) == .bad
	assert status_severity(u32(0xc0000000)) == .bad

	mut empty := []u8{}
	sv := schema.SchemaVersion{
		major: 1
	}
	mut dv_good := new_data_value(0x00000000, 10, 20, empty, sv) or {
		errors.destroy_error(err)
		assert false
		DataValue{}
	}
	defer {
		dv_good.destroy()
	}
	assert dv_good.is_good()

	mut dv_bad := new_data_value(0x80010000, 10, 20, empty, sv) or {
		errors.destroy_error(err)
		assert false
		DataValue{}
	}
	defer {
		dv_bad.destroy()
	}
	assert !dv_bad.is_good()
	assert dv_bad.severity() == .bad
}

fn test_opcua_node_ref_validate_and_format() {
	n_str := NodeRef{
		namespace_uri:   'urn:test'
		namespace_index: 2
		kind:            .string_id
		string_id:       'Temperature'
	}
	mut small := []u8{len: 8, init: u8(0x5a)}
	defer {
		unsafe { small.free() }
	}
	if _ := n_str.format_into(mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x5a)
	}

	mut out := []u8{len: 32}
	defer {
		unsafe { out.free() }
	}
	n := n_str.format_into(mut out) or {
		errors.destroy_error(err)
		assert false
		0
	}
	got_str := out[..n].bytestr()
	assert got_str == 'ns=2;s=Temperature'
	unsafe { got_str.free() }

	n_guid := NodeRef{
		namespace_uri:   'urn:test'
		namespace_index: 1
		kind:            .guid
		string_id:       '550e8400-e29b-41d4-a716-446655440000'
	}
	n_guid.validate() or {
		errors.destroy_error(err)
		assert false
	}

	n_bad_guid := NodeRef{
		namespace_uri:   'urn:test'
		namespace_index: 1
		kind:            .guid
		string_id:       'not-a-guid'
	}
	if _ := n_bad_guid.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_node
		errors.destroy_error(err)
	}

	n_bad_opaque := NodeRef{
		namespace_uri:   'urn:test'
		namespace_index: 1
		kind:            .opaque_id
		string_id:       'abc'
	}
	if _ := n_bad_opaque.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_node
		errors.destroy_error(err)
	}
}

fn test_opcua_trust_policy() {
	d1 := make_test_digest(1)
	d2 := make_test_digest(2)

	if _ := (TrustPolicy{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	insecure_mismatch := TrustPolicy{
		security_mode:     .sign_and_encrypt
		security_policy:   .basic256sha256
		cert_verification: .none_insecure
	}
	if _ := insecure_mismatch.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_insecure_policy
		errors.destroy_error(err)
	}

	missing_pin := TrustPolicy{
		security_mode:     .sign_and_encrypt
		security_policy:   .basic256sha256
		cert_verification: .pinned_sha256
	}
	if _ := missing_pin.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_insecure_policy
		errors.destroy_error(err)
	}

	pinned := TrustPolicy{
		security_mode:      .sign_and_encrypt
		security_policy:    .basic256sha256
		cert_verification:  .pinned_sha256
		server_cert_sha256: d1
	}
	pinned.verify_server_cert(d1) or {
		errors.destroy_error(err)
		assert false
	}
	if _ := pinned.verify_server_cert(d2) {
		assert false
	} else {
		assert errors.code_of(err) == err_cert_mismatch
		errors.destroy_error(err)
	}
}

fn test_opcua_subscription_config_and_sequence() {
	bad_sub := SubscriptionConfig{
		publishing_interval_ms: 500
		max_keep_alive_count:   5
		lifetime_count:         14
	}
	if _ := bad_sub.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut sub := Subscription{
		subscription_id:                1
		revised_publishing_interval_ms: 500
		revised_max_keep_alive_count:   5
		revised_lifetime_count:         15
		active:                         true
		initialized:                    true
	}
	defer {
		sub.destroy()
	}

	if _ := sub.record_notification(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_sequence
		errors.destroy_error(err)
	}

	assert (sub.record_notification(u32(0xffffffff)) or {
		errors.destroy_error(err)
		assert false
		NotificationOrder.unset
	}) == .in_order
	assert (sub.record_notification(1) or {
		errors.destroy_error(err)
		assert false
		NotificationOrder.unset
	}) == .in_order
	assert sub.missed_count() == 0

	assert (sub.record_notification(1) or {
		errors.destroy_error(err)
		assert false
		NotificationOrder.unset
	}) == .duplicate_or_stale
	assert (sub.record_notification(4) or {
		errors.destroy_error(err)
		assert false
		NotificationOrder.unset
	}) == .gap_detected
	assert sub.missed_count() == 2
}

fn test_opcua_client_lifecycle_and_cert_pin() {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual) or {
		errors.destroy_error(err)
		assert false
		clock.Timestamp{}
	}, 0) or {
		errors.destroy_error(err)
		assert false
		clock.ManualClock{}
	}
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc) or {
		errors.destroy_error(err)
		assert false
		observe.ClockRef{}
	}

	mut ep := make_test_endpoint() or {
		errors.destroy_error(err)
		assert false
		wire.Endpoint{}
	}
	defer {
		ep.destroy()
	}

	d_expected := make_test_digest(10)
	d_wrong := make_test_digest(99)
	mut prov_state := MockOpcuaProvider{
		server_digest: d_wrong
		status_code:   0
		source_ns:     1700000000000000000
		server_ns:     1700000000000001000
		payload_len:   8
	}
	provider := OpcuaProviderRef{
		self:           &prov_state
		connect_fn:     mock_opcua_connect
		read_fn:        mock_opcua_read
		subscribe_fn:   mock_opcua_subscribe
		unsubscribe_fn: mock_opcua_unsubscribe
		close_fn:       mock_opcua_close
		name:           'mock-opcua'
	}
	cfg := ClientConfig{
		endpoint:          ep
		trust:             TrustPolicy{
			security_mode:      .sign_and_encrypt
			security_policy:    .basic256sha256
			cert_verification:  .pinned_sha256
			server_cert_sha256: d_expected
		}
		reconnect:         wire.ReconnectPolicy{
			mode: .never
		}
		max_payload_bytes: 16
		clock:             clk_ref
	}
	mut client := new_client(cfg, provider) or {
		errors.destroy_error(err)
		assert false
		Client{}
	}
	defer {
		client.destroy()
	}

	mut ctx := bctx.background()
	if _ := client.connect(mut ctx) {
		assert false
	} else {
		assert errors.code_of(err) == err_cert_mismatch
		errors.destroy_error(err)
	}
	assert !client.is_connected()
	assert prov_state.closed_calls == 1

	node := NodeRef{
		namespace_uri:   'urn:test'
		namespace_index: 2
		kind:            .numeric
		numeric_id:      1001
	}
	if mut dv0 := client.read(mut ctx, &node) {
		dv0.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_not_connected
		errors.destroy_error(err)
	}

	prov_state.server_digest = d_expected
	client.connect(mut ctx) or {
		errors.destroy_error(err)
		assert false
	}
	assert client.is_connected()

	// Double connect() while already connected must fail with err_invalid_config without dropping session.
	if _ := client.connect(mut ctx) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	assert client.is_connected()
	assert prov_state.closed_calls == 1

	mut dv := client.read(mut ctx, &node) or {
		errors.destroy_error(err)
		assert false
		DataValue{}
	}
	defer {
		dv.destroy()
	}
	assert dv.is_good()
	assert dv.source_unix_ns == 1700000000000000000

	prov_state.payload_len = 32
	if mut dv_big := client.read(mut ctx, &node) {
		dv_big.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	mut sub := client.subscribe(mut ctx, SubscriptionConfig{
		publishing_interval_ms: 250
		max_keep_alive_count:   3
		lifetime_count:         9
	}) or {
		errors.destroy_error(err)
		assert false
		Subscription{}
	}
	defer {
		sub.destroy()
	}
	client.unsubscribe(mut ctx, mut sub) or {
		errors.destroy_error(err)
		assert false
	}
	client.close() or {
		errors.destroy_error(err)
		assert false
	}
	assert !client.is_connected()
	assert prov_state.closed_calls == 2

	client.destroy()
	client.destroy()
}

struct BadRevisedOpcuaProvider {
mut:
	server_digest     inspect.Digest
	revised_sub_id    u32
	revised_keepalive u32
	revised_lifetime  u32
	unsubscribe_calls int
	last_unsub_id     u32
}

fn bad_revised_connect(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, policy &TrustPolicy) !inspect.Digest {
	_ = ctx
	_ = ep
	_ = policy
	st := unsafe { &BadRevisedOpcuaProvider(self) }
	return st.server_digest
}

fn bad_revised_subscribe(self voidptr, mut ctx bctx.Context, cfg SubscriptionConfig) !RevisedSubscription {
	_ = ctx
	st := unsafe { &BadRevisedOpcuaProvider(self) }
	return RevisedSubscription{
		subscription_id:                st.revised_sub_id
		revised_publishing_interval_ms: cfg.publishing_interval_ms
		revised_max_keep_alive_count:   st.revised_keepalive
		revised_lifetime_count:         st.revised_lifetime
	}
}

fn bad_revised_unsubscribe(self voidptr, mut ctx bctx.Context, sub_id u32) ! {
	_ = ctx
	mut st := unsafe { &BadRevisedOpcuaProvider(self) }
	st.unsubscribe_calls++
	st.last_unsub_id = sub_id
}

fn bad_revised_close(self voidptr) ! {
	_ = self
}

fn test_opcua_secure_scheme_downgrade_revised_sub_and_nil_node_hardening() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!

	// 1. opc.tls:// endpoint with .none_insecure TrustPolicy fails closed via both validate() and new_client();
	//    positive control: opc.tcp:// with .none_insecure remains accepted.
	tls_schemes := ['opc.tls']
	defer {
		unsafe { (&array(&tls_schemes)).free() }
	}
	mut ep_tls := wire.parse_endpoint('opc.tls://plc.local:4843/UA', tls_schemes, 128)!
	defer {
		ep_tls.destroy()
	}
	mut ep_tcp := make_test_endpoint()!
	defer {
		ep_tcp.destroy()
	}
	bad_tls_cfg := ClientConfig{
		endpoint:          ep_tls
		trust:             TrustPolicy{
			security_mode:     .none_insecure
			cert_verification: .none_insecure
		}
		reconnect:         wire.ReconnectPolicy{
			mode: .never
		}
		max_payload_bytes: 64
		clock:             clk_ref
	}
	if _ := bad_tls_cfg.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_insecure_policy
		errors.destroy_error(err)
	}
	d1 := make_test_digest(7)
	mut prov_state := BadRevisedOpcuaProvider{
		server_digest:     d1
		revised_sub_id:    9
		revised_keepalive: 5
		revised_lifetime:  14
	}
	prov_ref := OpcuaProviderRef{
		self:           &prov_state
		connect_fn:     bad_revised_connect
		read_fn:        mock_opcua_read
		subscribe_fn:   bad_revised_subscribe
		unsubscribe_fn: bad_revised_unsubscribe
		close_fn:       bad_revised_close
		name:           'mock-opcua-hardening'
	}
	if mut bad_c := new_client(bad_tls_cfg, prov_ref) {
		bad_c.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_insecure_policy
		errors.destroy_error(err)
	}
	mut tcp_plain_c := new_client(ClientConfig{
		endpoint:          ep_tcp
		trust:             TrustPolicy{
			security_mode:     .none_insecure
			cert_verification: .none_insecure
		}
		reconnect:         wire.ReconnectPolicy{
			mode: .never
		}
		max_payload_bytes: 64
		clock:             clk_ref
	}, prov_ref)!
	tcp_plain_c.destroy()

	// 2. Server-revised subscription violating lifetime >= 3 * keep_alive (including u32-widening boundary)
	//    must reject AND roll back the server-side subscription via unsubscribe_fn; nil NodeRef fails closed.
	mut client := new_client(ClientConfig{
		endpoint:          ep_tls
		trust:             TrustPolicy{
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
	}, prov_ref)!
	defer {
		client.destroy()
	}
	mut ctx := bctx.background()
	client.connect(mut ctx)!

	if mut bad_sub := client.subscribe(mut ctx, SubscriptionConfig{
		publishing_interval_ms: 250
		max_keep_alive_count:   5
		lifetime_count:         15
	})
	{
		bad_sub.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	assert prov_state.unsubscribe_calls == 1 && prov_state.last_unsub_id == 9

	// Wide u32 boundary: 3 * 0x80000000 overflows u32 to 0x80000000 if un-widened, but u64 widening catches it.
	prov_state.revised_sub_id = 12
	prov_state.revised_keepalive = u32(0x80000000)
	prov_state.revised_lifetime = u32(0xffffffff)
	if mut bad_wide := client.subscribe(mut ctx, SubscriptionConfig{
		publishing_interval_ms: 250
		max_keep_alive_count:   5
		lifetime_count:         15
	})
	{
		bad_wide.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	assert prov_state.unsubscribe_calls == 2 && prov_state.last_unsub_id == 12

	if mut dv_nil := client.read(mut ctx, unsafe { nil }) {
		dv_nil.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_node
		errors.destroy_error(err)
	}
}
