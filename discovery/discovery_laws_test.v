module discovery

import base.clock
import base.context as bctx
import observe
import time

struct DiscPrng {
mut:
	s u64
}

fn (mut p DiscPrng) next() u64 {
	p.s += u64(0x9e3779b97f4a7c15)
	mut z := p.s
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

struct LawDiscState {
mut:
	ttl u32
}

fn law_disc_query(self voidptr, mut ctx bctx.Context, service_type string, max_entries int) !DiscoveryResult {
	_ = ctx
	_ = max_entries
	st := unsafe { &LawDiscState(self) }
	s0 := Service{
		service_type:  service_type
		instance_name: 'inst'
		domain:        'local'
		host:          'node.local'
		port:          8883
		ttl_sec:       st.ttl
		trust:         .unverified_hint
	}
	mut svcs := [s0]
	defer {
		unsafe { (&array(&svcs)).free() }
	}
	return new_discovery_result(svcs, false, 0, false)
}

fn oracle_is_valid_service_type(s string) bool {
	if s.len < 7 || s[0] != `_` {
		return false
	}
	mut dot_count := 0
	mut dot_pos := -1
	for i := 0; i < s.len; i++ {
		if s[i] == `.` {
			dot_count++
			dot_pos = i
		}
	}
	if dot_count != 1 {
		return false
	}
	suffix := s[dot_pos..]
	defer {
		unsafe { suffix.free() }
	}
	if suffix != '._tcp' && suffix != '._udp' {
		return false
	}
	label := s[1..dot_pos]
	defer {
		unsafe { label.free() }
	}
	if label.len < 1 || label.len > 15 {
		return false
	}
	if label[0] == `-` || label[label.len - 1] == `-` {
		return false
	}
	mut has_alpha := false
	for i := 0; i < label.len; i++ {
		c := label[i]
		is_alpha := (c >= `a` && c <= `z`) || (c >= `A` && c <= `Z`)
		is_alnum := is_alpha || (c >= `0` && c <= `9`)
		if !is_alnum && c != `-` {
			return false
		}
		if i > 0 && c == `-` && label[i - 1] == `-` {
			return false
		}
		if is_alpha {
			has_alpha = true
		}
	}
	return has_alpha
}

fn test_law_rfc6763_service_type_oracle() {
	samples := [
		'_http._tcp',
		'_mqtt._udp',
		'_a._tcp',
		'_a-1._udp',
		'_a23456789012345._tcp',
		'_123456789012345._tcp',
		'_a234567890123456._tcp',
		'mqtt.tcp',
		'_._tcp',
		'_-a._tcp',
		'_a-._tcp',
		'_a--b._tcp',
		'_mqtt._sctp',
		'_mqtt._tcp.local',
		'_a_b._tcp',
		'',
	]
	defer {
		unsafe { (&array(&samples)).free() }
	}
	for s in samples {
		assert is_valid_service_type(s) == oracle_is_valid_service_type(s)
	}
}

fn test_law_unverified_hint_and_monotonic_ttl_oracle() ! {
	mut prng := DiscPrng{
		s: u64(0x123456789abcdef0)
	}
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		10_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	max_ttl := u32(30)
	mut st := LawDiscState{
		ttl: 60
	}
	prov := DiscoveryProviderRef{
		self:     &st
		query_fn: law_disc_query
		name:     'law-mdns'
	}
	mut r := new_resolver(CacheConfig{
		max_entries:    8
		max_ttl_sec:    max_ttl
		max_name_bytes: 64
		clock:          clk
	}, prov)!
	defer {
		r.destroy()
	}
	mut root := bctx.background()

	for step := 0; step < 25; step++ {
		st.ttl = u32(1 + (prng.next() % 90))
		expected_ttl := if st.ttl > max_ttl { max_ttl } else { st.ttl }
		obs_ns := mc.monotonic_now_ns()
		mut res := r.fetch(mut root, '_mqtt._tcp')!
		assert !r.authenticates_identity()
		assert res.services.len == 1
		assert res.services[0].trust == .unverified_hint
		assert res.services[0].ttl_sec == expected_ttl
		res.destroy()

		advance_sec := u64(expected_ttl) + u64(prng.next() % 5)
		mc.advance(advance_sec * u64(1_000_000_000))!
		now_ns := mc.monotonic_now_ns()
		assert (now_ns - obs_ns) >= u64(expected_ttl) * u64(1_000_000_000)
		assert r.evict_expired() == 1
		assert r.cached_len() == 0
	}
}
