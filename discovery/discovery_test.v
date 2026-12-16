module discovery

import base.clock
import base.context as bctx
import base.errors
import observe
import time

struct MockDiscProvider {
mut:
	calls       int
	mode        int
	fail_err    bool
	partial     bool
	prov_errors int
	truncated   bool
}

fn mock_disc_query(self voidptr, mut ctx bctx.Context, service_type string, max_entries int) !DiscoveryResult {
	_ = ctx
	_ = max_entries
	mut p := unsafe { &MockDiscProvider(self) }
	p.calls++
	if p.fail_err {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock provider down')
	}
	if p.mode == 1 {
		s0 := Service{
			service_type:  service_type
			instance_name: 'bad-zero-port'
			domain:        'local'
			host:          'bad.local'
			port:          0
			ttl_sec:       30
			trust:         .unverified_hint
		}
		mut svcs := [s0]
		defer {
			unsafe { (&array(&svcs)).free() }
		}
		return new_discovery_result(svcs, false, 0, false)
	}
	if p.mode == 2 {
		s0 := Service{
			service_type:  service_type
			instance_name: 's1'
			domain:        'local'
			host:          's1.local'
			port:          1883
			ttl_sec:       120
			trust:         .unverified_hint
		}
		s1 := Service{
			service_type:  service_type
			instance_name: 's2'
			domain:        'local'
			host:          's2.local'
			port:          1884
			ttl_sec:       120
			trust:         .unverified_hint
		}
		s2 := Service{
			service_type:  service_type
			instance_name: 's3'
			domain:        'local'
			host:          's3.local'
			port:          1885
			ttl_sec:       120
			trust:         .unverified_hint
		}
		mut svcs := [s0, s1, s2]
		defer {
			unsafe { (&array(&svcs)).free() }
		}
		return new_discovery_result(svcs, p.partial, p.prov_errors, p.truncated)
	}
	s0 := Service{
		service_type:  service_type
		instance_name: 'sensor1'
		domain:        'local'
		host:          'sensor1.local'
		port:          8883
		ttl_sec:       120
		trust:         .unverified_hint
	}
	mut svcs := [s0]
	defer {
		unsafe { (&array(&svcs)).free() }
	}
	return new_discovery_result(svcs, p.partial, p.prov_errors, p.truncated)
}

fn test_authenticates_identity_always_false() {
	assert !authenticates_identity()
}

fn test_is_valid_service_type_boundaries() {
	assert is_valid_service_type('_http._tcp')
	assert is_valid_service_type('_mqtt._udp')
	assert is_valid_service_type('_a._tcp')
	assert is_valid_service_type('_a1-b2._udp')
	assert is_valid_service_type('_a23456789012345._tcp')

	assert !is_valid_service_type('')
	assert !is_valid_service_type('mqtt.tcp')
	assert !is_valid_service_type('_._tcp')
	assert !is_valid_service_type('_123._tcp')
	assert !is_valid_service_type('_123456789012345._tcp')
	assert !is_valid_service_type('_mqtt._sctp')
	assert !is_valid_service_type('_mqtt._tcp.local')
	assert !is_valid_service_type('_-mqtt._tcp')
	assert !is_valid_service_type('_mqtt-._tcp')
	assert !is_valid_service_type('_mq--tt._tcp')
	assert !is_valid_service_type('_1234567890123456._tcp')
	assert !is_valid_service_type('_mq tt._tcp')
	assert !is_valid_service_type('_mqtt')
}

fn test_new_service_validate_and_to_endpoint() ! {
	mut svc := new_service('_mqtt._tcp', 'sensor1', 'local', 'sensor1.local', 8883, 60,
		1000)!
	defer {
		svc.destroy()
	}
	assert svc.trust == .unverified_hint
	svc.validate(64)!
	assert !svc.is_expired(1000 + u64(59) * u64(1_000_000_000))
	assert svc.is_expired(1000 + u64(60) * u64(1_000_000_000))

	mut ep := service_to_untrusted_endpoint(&svc, 'mqtts')!
	defer {
		ep.destroy()
	}
	mut dst := []u8{len: 128}
	defer {
		unsafe { dst.free() }
	}
	n := ep.format_into(mut dst)!
	uri := dst[..n].bytestr()
	defer {
		unsafe { uri.free() }
	}
	assert uri == 'mqtts://sensor1.local:8883/'

	if mut bad := new_service('bad.type', 's', 'local', 'h.local', 80, 10, 0) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_service_type
		errors.destroy_error(err)
	}
	if mut bad := new_service('_http._tcp', 's', 'local', 'h.local', 0, 10, 0) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_record
		errors.destroy_error(err)
	}
	if mut bad := new_service('_http._tcp', 's', 'local', 'h.local', 80, 0, 0) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_record
		errors.destroy_error(err)
	}
	for bad_host in ['evil.local/path', 'evil.local?q=1', 'evil.local#frag', 'user@evil.local'] {
		if mut bad := new_service('_http._tcp', 's', 'local', bad_host, 80, 10, 0) {
			bad.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_record
			errors.destroy_error(err)
		}
	}
	if _ := svc.validate(4) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	svc.destroy()
	svc.destroy()
}

fn test_resolver_cache_ttl_clamp_evict_and_withdraw() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut prov_state := MockDiscProvider{
		partial:     true
		prov_errors: 1
	}
	prov := DiscoveryProviderRef{
		self:     &prov_state
		query_fn: mock_disc_query
		name:     'mock-mdns'
	}
	if mut bad_r := new_resolver(CacheConfig{}, prov) {
		bad_r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut r := new_resolver(CacheConfig{
		max_entries:    4
		max_ttl_sec:    30
		max_name_bytes: 64
		clock:          clk
	}, prov)!
	defer {
		r.destroy()
	}
	assert !r.authenticates_identity()

	mut root := bctx.background()
	mut res1 := r.fetch(mut root, '_mqtt._tcp')!
	defer {
		res1.destroy()
	}
	assert prov_state.calls == 1
	assert res1.services.len == 1
	assert res1.services[0].ttl_sec == 30
	assert res1.services[0].trust == .unverified_hint
	assert res1.partial
	assert res1.provider_errors == 1
	assert r.cached_len() == 1

	mc.advance(u64(10) * u64(1_000_000_000))!
	mut res2 := r.fetch(mut root, '_mqtt._tcp')!
	defer {
		res2.destroy()
	}
	assert prov_state.calls == 1
	assert res2.partial
	assert res2.provider_errors == 1

	assert r.withdraw('_mqtt._tcp', 'sensor1') == 1
	assert r.cached_len() == 0

	mut res3 := r.fetch(mut root, '_mqtt._tcp')!
	defer {
		res3.destroy()
	}
	assert prov_state.calls == 2
	mc.advance(u64(30) * u64(1_000_000_000))!
	assert r.evict_expired() == 1
	assert r.cached_len() == 0

	r.destroy()
	r.destroy()
}

fn test_resolver_truncation_and_error_paths() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut prov_state := MockDiscProvider{
		mode: 2
	}
	prov := DiscoveryProviderRef{
		self:     &prov_state
		query_fn: mock_disc_query
		name:     'mock-mdns'
	}
	mut r := new_resolver(CacheConfig{
		max_entries:    2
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
	assert res.services.len == 2
	assert res.truncated
	assert r.cached_len() == 2

	prov_state.mode = 1
	if mut bad := r.fetch(mut root, '_http._tcp') {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_record
		errors.destroy_error(err)
	}

	mut cctx, mut cancel := bctx.with_cancel_bounded(mut root, 4, 4)!
	defer {
		cancel.close()
		cctx.destroy()
	}
	cancel.cancel()
	if mut bad := r.fetch(mut cctx, '_http._tcp') {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
}

fn mock_disc_query_foreign(self voidptr, mut ctx bctx.Context, service_type string, max_entries int) !DiscoveryResult {
	_ = self
	_ = ctx
	_ = service_type
	_ = max_entries
	s0 := Service{
		service_type:  '_other._tcp'
		instance_name: 'foreign1'
		domain:        'local'
		host:          'foreign1.local'
		port:          9000
		ttl_sec:       60
		trust:         .unverified_hint
	}
	mut svcs := [s0]
	defer {
		unsafe { (&array(&svcs)).free() }
	}
	return new_discovery_result(svcs, false, 0, false)
}

fn mock_disc_query_dups(self voidptr, mut ctx bctx.Context, service_type string, max_entries int) !DiscoveryResult {
	_ = self
	_ = ctx
	_ = max_entries
	s0 := Service{
		service_type:  service_type
		instance_name: 'dup1'
		domain:        'local'
		host:          'dup1-a.local'
		port:          1883
		ttl_sec:       60
		trust:         .unverified_hint
	}
	s1 := Service{
		service_type:  service_type
		instance_name: 'dup1'
		domain:        'local'
		host:          'dup1-b.local'
		port:          1884
		ttl_sec:       60
		trust:         .unverified_hint
	}
	s2 := Service{
		service_type:  service_type
		instance_name: 'uniq2'
		domain:        'local'
		host:          'uniq2.local'
		port:          1885
		ttl_sec:       60
		trust:         .unverified_hint
	}
	mut svcs := [s0, s1, s2]
	defer {
		unsafe { (&array(&svcs)).free() }
	}
	return new_discovery_result(svcs, false, 0, false)
}

fn test_resolver_rejects_foreign_type_and_deduplicates() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut root := bctx.background()

	// Duplicate instance deduplication
	mut r_dup := new_resolver(CacheConfig{
		max_entries:    4
		max_ttl_sec:    60
		max_name_bytes: 64
		clock:          clk
	}, DiscoveryProviderRef{
		self:     unsafe { nil }
		query_fn: mock_disc_query_dups
		name:     'mock-dups'
	})!
	defer {
		r_dup.destroy()
	}
	mut res_dup := r_dup.fetch(mut root, '_mqtt._tcp')!
	defer {
		res_dup.destroy()
	}
	assert res_dup.services.len == 2
	assert res_dup.services[0].instance_name == 'dup1'
	assert res_dup.services[1].instance_name == 'uniq2'
	assert r_dup.cached_len() == 2

	// Foreign service_type rejected without touching cache
	mut r_for := new_resolver(CacheConfig{
		max_entries:    4
		max_ttl_sec:    60
		max_name_bytes: 64
		clock:          clk
	}, DiscoveryProviderRef{
		self:     unsafe { nil }
		query_fn: mock_disc_query_foreign
		name:     'mock-foreign'
	})!
	defer {
		r_for.destroy()
	}
	if mut bad := r_for.fetch(mut root, '_http._tcp') {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_record
		errors.destroy_error(err)
	}
	assert r_for.cached_len() == 0
}

fn test_discovery_host_backslash_and_nil_service_hardening() ! {
	bad_hosts := [
		'evil.local\\good.local',
		'foo[bar].local',
		'foo]bar.local',
		'[not-ipv6]',
	]
	defer {
		unsafe { (&array(&bad_hosts)).free() }
	}
	for bh in bad_hosts {
		if mut bad := new_service('_http._tcp', 's1', 'local', bh, 80, 30, 0) {
			bad.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_record
			errors.destroy_error(err)
		}
	}
	// Legitimate bracketed IPv6 literal remains accepted and converts cleanly to wire.Endpoint.
	mut v6 := new_service('_https._tcp', 'v6node', 'local', '[2001:db8::1]', 8443, 30,
		0)!
	defer {
		v6.destroy()
	}
	mut v6_ep := service_to_untrusted_endpoint(&v6, 'https')!
	defer {
		v6_ep.destroy()
	}
	assert v6_ep.host == '[2001:db8::1]' && v6_ep.port == 8443

	if mut ep := service_to_untrusted_endpoint(unsafe { nil }, 'https') {
		ep.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_record
		errors.destroy_error(err)
	}
}
