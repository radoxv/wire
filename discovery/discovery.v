// Module discovery provides an mDNS/DNS-SD service discovery adapter enforcing
// RFC 6763 service type validation, bounded monotonic TTL caching, explicit
// partial-result disclosure, and strict non-authentication semantics
// (DiscoveryTrust.unverified_hint) over DiscoveryProviderRef
// (V6 surface: net.discovery).
module discovery

import base.context as bctx
import base.errors
import observe
import sync
import wire

// Disjoint stable error codes for module wire.discovery (131400..131499).
pub const err_invalid_config = 131401
pub const err_uninitialized = 131402
pub const err_invalid_service_type = 131403
pub const err_invalid_record = 131404
pub const err_limit_exceeded = 131405
pub const err_canceled = 131406
pub const err_deadline_exceeded = 131407
pub const err_provider_failed = 131408

// authenticates_identity reports whether mDNS/DNS-SD authenticates peer identity.
// Always false: discovered records are unverified network hints.
pub fn authenticates_identity() bool {
	return false
}

// DiscoveryTrust tags discovered records. Deliberately lacks a .trusted variant.
// Zero value .unset fails closed.
pub enum DiscoveryTrust {
	unset
	unverified_hint
}

// ServiceKind classifies common discovered service categories. Zero value .unset fails closed.
pub enum ServiceKind {
	unset
	http
	https
	mqtt
	coap
	opcua
	matter
	custom
}

fn has_control_bytes(s string) bool {
	for i := 0; i < s.len; i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

fn has_control_or_ws(s string) bool {
	for i := 0; i < s.len; i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return true
		}
	}
	return false
}

fn is_invalid_host(s string) bool {
	if s == '' {
		return true
	}
	if s[0] == `[` {
		if s.len < 4 || s[s.len - 1] != `]` {
			return true
		}
		mut has_colon := false
		for i := 1; i < s.len - 1; i++ {
			b := s[i]
			is_hex := (b >= `0` && b <= `9`) || (b >= `a` && b <= `f`) || (b >= `A` && b <= `F`)
			if b == `:` {
				has_colon = true
			} else if !is_hex && b != `.` {
				return true
			}
		}
		return !has_colon
	}
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b <= 0x20 || b >= 0x7f || b == `/` || b == `?` || b == `#` || b == `@` || b == `\\`
			|| b == `[` || b == `]` {
			return true
		}
	}
	return false
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn is_ascii_alpha(b u8) bool {
	return (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`)
}

fn is_ascii_alnum(b u8) bool {
	return is_ascii_alpha(b) || (b >= `0` && b <= `9`)
}

// is_valid_service_type validates RFC 6763 DNS-SD service type syntax ("_<name>._tcp" or "_<name>._udp").
pub fn is_valid_service_type(service_type string) bool {
	if service_type.len < 7 || service_type[0] != `_` {
		return false
	}
	mut dot_idx := -1
	for i := 1; i < service_type.len; i++ {
		if service_type[i] == `.` {
			dot_idx = i
			break
		}
	}
	if dot_idx <= 1 || service_type.len - dot_idx != 5 {
		return false
	}
	if service_type[dot_idx + 1] != `_` {
		return false
	}
	is_tcp := service_type[dot_idx + 2] == `t` && service_type[dot_idx + 3] == `c`
		&& service_type[dot_idx + 4] == `p`
	is_udp := service_type[dot_idx + 2] == `u` && service_type[dot_idx + 3] == `d`
		&& service_type[dot_idx + 4] == `p`
	if !is_tcp && !is_udp {
		return false
	}
	svc_len := dot_idx - 1
	if svc_len < 1 || svc_len > 15 {
		return false
	}
	if service_type[1] == `-` || service_type[dot_idx - 1] == `-` {
		return false
	}
	mut prev_hyphen := false
	mut has_alpha := false
	for i := 1; i < dot_idx; i++ {
		b := service_type[i]
		if b == `-` {
			if prev_hyphen {
				return false
			}
			prev_hyphen = true
		} else if is_ascii_alnum(b) {
			prev_hyphen = false
			if is_ascii_alpha(b) {
				has_alpha = true
			}
		} else {
			return false
		}
	}
	return has_alpha
}

// Service represents a single discovered mDNS/DNS-SD service record with monotonic TTL and unverified trust.
// Call destroy() on owned Services under -gc none.
pub struct Service {
pub:
	service_type     string
	instance_name    string
	domain           string
	host             string
	port             u16
	ttl_sec          u32
	trust            DiscoveryTrust
	observed_mono_ns u64
mut:
	owned bool
}

fn clone_service(s Service, ttl_override u32, observed_override u64) Service {
	return Service{
		service_type:     clone_str(s.service_type)
		instance_name:    clone_str(s.instance_name)
		domain:           clone_str(s.domain)
		host:             clone_str(s.host)
		port:             s.port
		ttl_sec:          ttl_override
		trust:            .unverified_hint
		observed_mono_ns: observed_override
		owned:            true
	}
}

// new_service constructs an owned Service cloning strings and always enforcing .unverified_hint trust.
pub fn new_service(service_type string, instance_name string, domain string, host string, port u16, ttl_sec u32, observed_mono_ns u64) !Service {
	if !is_valid_service_type(service_type) {
		return errors.new_literal(err_invalid_service_type, .invalid_input, 'invalid RFC 6763 service type')
	}
	if instance_name == '' || domain == '' || host == '' || port == 0 || ttl_sec == 0
		|| has_control_bytes(instance_name) || has_control_or_ws(domain)
		|| is_invalid_host(host) {
		return errors.new_literal(err_invalid_record, .corrupt, 'invalid discovery service record')
	}
	return Service{
		service_type:     clone_str(service_type)
		instance_name:    clone_str(instance_name)
		domain:           clone_str(domain)
		host:             clone_str(host)
		port:             port
		ttl_sec:          ttl_sec
		trust:            .unverified_hint
		observed_mono_ns: observed_mono_ns
		owned:            true
	}
}

// validate enforces RFC 6763 service_type, non-empty names/host, non-zero port/TTL, and .unverified_hint trust.
pub fn (s &Service) validate(max_name_bytes int) ! {
	if max_name_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_name_bytes must be positive')
	}
	if s.trust != .unverified_hint {
		return errors.new_literal(err_invalid_record, .corrupt, 'discovery service trust must be unverified_hint')
	}
	if !is_valid_service_type(s.service_type) {
		return errors.new_literal(err_invalid_service_type, .invalid_input, 'invalid RFC 6763 service type')
	}
	if s.instance_name == '' || s.domain == '' || s.host == '' || s.port == 0 || s.ttl_sec == 0
		|| has_control_bytes(s.instance_name) || has_control_or_ws(s.domain)
		|| is_invalid_host(s.host) {
		return errors.new_literal(err_invalid_record, .corrupt, 'invalid discovery service record')
	}
	if s.service_type.len > max_name_bytes || s.instance_name.len > max_name_bytes
		|| s.domain.len > max_name_bytes || s.host.len > max_name_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'discovery service field exceeds max_name_bytes')
	}
}

// is_expired reports true iff monotonic elapsed time since observed_mono_ns >= ttl_sec seconds.
pub fn (s &Service) is_expired(now_mono_ns u64) bool {
	if s.ttl_sec == 0 || now_mono_ns < s.observed_mono_ns {
		return true
	}
	return (now_mono_ns - s.observed_mono_ns) >= u64(s.ttl_sec) * u64(1_000_000_000)
}

// service_to_untrusted_endpoint builds an owned wire.Endpoint for scheme; caller must still authenticate the peer.
pub fn service_to_untrusted_endpoint(s &Service, scheme string) !wire.Endpoint {
	if s == unsafe { nil } {
		return errors.new_literal(err_invalid_record, .corrupt, 'nil discovery service record')
	}
	if scheme == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'scheme must not be empty')
	}
	s.validate(1024)!
	uri := '${scheme}://${s.host}:${s.port}/'
	allowed := [scheme]
	defer {
		unsafe {
			uri.free()
			(&array(&allowed)).free()
		}
	}
	return wire.parse_endpoint(uri, allowed, 4096)
}

// destroy releases owned Service strings idempotently under -gc none.
pub fn (mut s Service) destroy() {
	if !s.owned {
		return
	}
	s.owned = false
	free_str_only(s.service_type)
	free_str_only(s.instance_name)
	free_str_only(s.domain)
	free_str_only(s.host)
	s = Service{}
}

// DiscoveryResult aggregates discovered Services alongside explicit partial, provider_errors, and truncated flags.
// External providers construct owned values via new_discovery_result. Call destroy() under -gc none.
pub struct DiscoveryResult {
pub:
	services        []Service
	partial         bool
	provider_errors int
	truncated       bool
mut:
	owned bool
}

// new_discovery_result deep-clones services and metadata into an owned DiscoveryResult.
pub fn new_discovery_result(services []Service, partial bool, provider_errors int, truncated bool) !DiscoveryResult {
	if provider_errors < 0 {
		return errors.new_literal(err_invalid_record, .invalid_input, 'provider_errors must be non-negative')
	}
	mut cloned := []Service{cap: services.len}
	for svc in services {
		cloned << clone_service(svc, svc.ttl_sec, svc.observed_mono_ns)
	}
	return DiscoveryResult{
		services:        cloned
		partial:         partial
		provider_errors: provider_errors
		truncated:       truncated
		owned:           true
	}
}

// destroy releases every owned Service in services idempotently under -gc none.
pub fn (mut r DiscoveryResult) destroy() {
	if !r.owned {
		return
	}
	r.owned = false
	for i := 0; i < r.services.len; i++ {
		mut svc := r.services[i]
		svc.destroy()
	}
	unsafe {
		r.services.free()
	}
	r = DiscoveryResult{}
}

// CacheConfig configures bounded discovery cache entries, TTL clamping, name cap, and monotonic clock.
// Zero value CacheConfig{} fails closed.
pub struct CacheConfig {
pub:
	max_entries    int
	max_ttl_sec    u32
	max_name_bytes int
	clock          observe.ClockRef
}

// validate checks positive bounds and valid ClockRef fail-closed.
pub fn (c CacheConfig) validate() ! {
	if c.max_entries <= 0 || c.max_ttl_sec == 0 || c.max_name_bytes <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid discovery cache config')
	}
}

// DiscoveryQueryFn is the provider callback resolving service_type into a DiscoveryResult.
pub type DiscoveryQueryFn = fn (voidptr, mut bctx.Context, string, int) !DiscoveryResult

// DiscoveryProviderRef is a non-owning vtable bridging discovery.Resolver to an mDNS/DNS-SD backend.
// Zero value DiscoveryProviderRef{} fails closed.
pub struct DiscoveryProviderRef {
pub:
	self     voidptr
	query_fn DiscoveryQueryFn = unsafe { nil }
	name     string
}

// validate verifies DiscoveryProviderRef callback and name.
pub fn (p DiscoveryProviderRef) validate() ! {
	if p.query_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid discovery provider ref')
	}
}

struct CachedQueryMeta {
mut:
	service_type    string
	partial         bool
	provider_errors int
	truncated       bool
}

// Resolver queries DiscoveryProviderRef and maintains a bounded monotonic TTL cache of unverified hints,
// preserving query-level partial/truncated/provider_errors metadata on cache hits.
// Single owner; call destroy() idempotently under -gc none.
pub struct Resolver {
mut:
	cfg         CacheConfig
	provider    DiscoveryProviderRef
	cache       []Service
	query_meta  []CachedQueryMeta
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

fn check_disc_ctx(ctx &bctx.Context) ! {
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
		}
		return errors.new_literal(err_canceled, .canceled, 'context canceled')
	}
}

fn (mut r Resolver) cleanup_orphan_meta_locked() {
	mut w := 0
	for i := 0; i < r.query_meta.len; i++ {
		meta := r.query_meta[i]
		mut found := false
		for svc in r.cache {
			if svc.service_type == meta.service_type {
				found = true
				break
			}
		}
		if found {
			r.query_meta[w] = meta
			w++
		} else {
			free_str_only(meta.service_type)
		}
	}
	unsafe {
		r.query_meta.trim(w)
	}
}

fn (mut r Resolver) evict_expired_locked(now_mono_ns u64) int {
	mut removed := 0
	mut w := 0
	for i := 0; i < r.cache.len; i++ {
		mut svc := r.cache[i]
		if svc.is_expired(now_mono_ns) {
			svc.destroy()
			removed++
		} else {
			r.cache[w] = svc
			w++
		}
	}
	if removed > 0 {
		unsafe {
			r.cache.trim(w)
		}
		r.cleanup_orphan_meta_locked()
	}
	return removed
}

fn (mut r Resolver) remove_service_type_locked(service_type string) {
	mut removed := 0
	mut w := 0
	for i := 0; i < r.cache.len; i++ {
		mut svc := r.cache[i]
		if svc.service_type == service_type {
			svc.destroy()
			removed++
		} else {
			r.cache[w] = svc
			w++
		}
	}
	if removed > 0 {
		unsafe {
			r.cache.trim(w)
		}
		r.cleanup_orphan_meta_locked()
	}
}

fn (r &Resolver) find_meta_locked(service_type string) CachedQueryMeta {
	for meta in r.query_meta {
		if meta.service_type == service_type {
			return meta
		}
	}
	return CachedQueryMeta{}
}

fn (mut r Resolver) set_meta_locked(service_type string, partial bool, provider_errors int, truncated bool) {
	for i := 0; i < r.query_meta.len; i++ {
		if r.query_meta[i].service_type == service_type {
			r.query_meta[i].partial = partial
			r.query_meta[i].provider_errors = provider_errors
			r.query_meta[i].truncated = truncated
			return
		}
	}
	if r.query_meta.len < r.query_meta.cap {
		r.query_meta << CachedQueryMeta{
			service_type:    clone_str(service_type)
			partial:         partial
			provider_errors: provider_errors
			truncated:       truncated
		}
	}
}

// new_resolver validates cfg and provider before constructing a discovery.Resolver.
pub fn new_resolver(cfg CacheConfig, provider DiscoveryProviderRef) !Resolver {
	cfg.validate()!
	provider.validate()!
	return Resolver{
		cfg:         cfg
		provider:    provider
		cache:       []Service{cap: cfg.max_entries}
		query_meta:  []CachedQueryMeta{cap: cfg.max_entries}
		mtx:         sync.new_mutex()
		initialized: true
	}
}

// fetch validates service_type and ctx, serves unexpired cache (with original completeness metadata)
// or queries provider, clamps TTL, and returns unverified hints.
pub fn (mut r Resolver) fetch(mut ctx bctx.Context, service_type string) !DiscoveryResult {
	if !r.initialized || r.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'discovery resolver not initialized')
	}
	check_disc_ctx(&ctx)!
	if !is_valid_service_type(service_type) {
		return errors.new_literal(err_invalid_service_type, .invalid_input, 'invalid RFC 6763 service type')
	}
	if service_type.len > r.cfg.max_name_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'service_type exceeds max_name_bytes')
	}
	now_mono := r.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'discovery clock failed')
	}

	r.mtx.lock()
	r.evict_expired_locked(now_mono)
	mut match_count := 0
	for svc in r.cache {
		if svc.service_type == service_type {
			match_count++
		}
	}
	if match_count > 0 {
		meta := r.find_meta_locked(service_type)
		mut hit_svcs := []Service{cap: match_count}
		for svc in r.cache {
			if svc.service_type == service_type {
				hit_svcs << clone_service(svc, svc.ttl_sec, svc.observed_mono_ns)
			}
		}
		r.mtx.unlock()
		return DiscoveryResult{
			services:        hit_svcs
			partial:         meta.partial
			provider_errors: meta.provider_errors
			truncated:       meta.truncated
			owned:           true
		}
	}
	r.mtx.unlock()

	mut raw := r.provider.query_fn(r.provider.self, mut ctx, service_type, r.cfg.max_entries) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded || code == err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'discovery provider deadline exceeded')
		}
		if code == bctx.err_canceled || code == err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'discovery provider canceled')
		}
		return errors.new_literal(err_provider_failed, .unavailable, 'discovery provider failed')
	}
	defer {
		raw.destroy()
	}

	if raw.provider_errors < 0 {
		return errors.new_literal(err_invalid_record, .corrupt, 'discovery provider_errors must be non-negative')
	}
	for rec in raw.services {
		if !is_valid_service_type(rec.service_type) || rec.service_type != service_type
			|| rec.instance_name == '' || rec.domain == '' || rec.host == '' || rec.port == 0
			|| rec.ttl_sec == 0 || has_control_bytes(rec.instance_name)
			|| has_control_or_ws(rec.domain) || is_invalid_host(rec.host) {
			return errors.new_literal(err_invalid_record, .corrupt, 'discovery provider returned invalid service record')
		}
		if rec.service_type.len > r.cfg.max_name_bytes
			|| rec.instance_name.len > r.cfg.max_name_bytes
			|| rec.domain.len > r.cfg.max_name_bytes || rec.host.len > r.cfg.max_name_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'discovery record field exceeds max_name_bytes')
		}
	}

	if raw.services.len == 0 && !raw.partial && raw.provider_errors > 0 {
		return errors.new_literal(err_provider_failed, .unavailable, 'discovery provider failed with zero usable results')
	}

	mut keep_indices := []int{cap: raw.services.len}
	defer {
		unsafe { keep_indices.free() }
	}
	for i := 0; i < raw.services.len; i++ {
		rec := raw.services[i]
		mut dup := false
		for idx in keep_indices {
			prev := raw.services[idx]
			if prev.service_type == rec.service_type && prev.instance_name == rec.instance_name
				&& prev.domain == rec.domain {
				dup = true
				break
			}
		}
		if !dup {
			keep_indices << i
		}
	}

	commit_mono := r.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'discovery clock failed')
	}

	mut truncated := raw.truncated
	mut keep_count := keep_indices.len
	if keep_count > r.cfg.max_entries {
		keep_count = r.cfg.max_entries
		truncated = true
	}

	r.mtx.lock()
	r.evict_expired_locked(commit_mono)
	r.remove_service_type_locked(service_type)
	avail := if r.cfg.max_entries > r.cache.len { r.cfg.max_entries - r.cache.len } else { 0 }
	if keep_count > avail {
		keep_count = avail
		truncated = true
	}
	mut out_svcs := []Service{cap: keep_count}
	for i := 0; i < keep_count; i++ {
		rec := raw.services[keep_indices[i]]
		clamped_ttl := if rec.ttl_sec > r.cfg.max_ttl_sec { r.cfg.max_ttl_sec } else { rec.ttl_sec }
		r.cache << clone_service(rec, clamped_ttl, commit_mono)
		out_svcs << clone_service(rec, clamped_ttl, commit_mono)
	}
	if keep_count > 0 {
		r.set_meta_locked(service_type, raw.partial, raw.provider_errors, truncated)
	}
	r.mtx.unlock()

	return DiscoveryResult{
		services:        out_svcs
		partial:         raw.partial
		provider_errors: raw.provider_errors
		truncated:       truncated
		owned:           true
	}
}

// withdraw removes cached entries matching (service_type, instance_name) for mDNS TTL-0 goodbye records.
pub fn (mut r Resolver) withdraw(service_type string, instance_name string) int {
	if !r.initialized || r.mtx == unsafe { nil } {
		return 0
	}
	r.mtx.lock()
	defer {
		r.mtx.unlock()
	}
	mut removed := 0
	mut w := 0
	for i := 0; i < r.cache.len; i++ {
		mut svc := r.cache[i]
		if svc.service_type == service_type && svc.instance_name == instance_name {
			svc.destroy()
			removed++
		} else {
			r.cache[w] = svc
			w++
		}
	}
	if removed > 0 {
		unsafe {
			r.cache.trim(w)
		}
		r.cleanup_orphan_meta_locked()
	}
	return removed
}

// evict_expired removes all cache entries whose monotonic TTL has elapsed and returns the evicted count.
pub fn (mut r Resolver) evict_expired() int {
	if !r.initialized || r.mtx == unsafe { nil } {
		return 0
	}
	now_mono := r.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return 0
	}
	r.mtx.lock()
	defer {
		r.mtx.unlock()
	}
	return r.evict_expired_locked(now_mono)
}

// cached_len returns the current number of cached Service records.
pub fn (mut r Resolver) cached_len() int {
	if !r.initialized || r.mtx == unsafe { nil } {
		return 0
	}
	r.mtx.lock()
	defer {
		r.mtx.unlock()
	}
	return r.cache.len
}

// authenticates_identity reports false: mDNS/DNS-SD never authenticates identity.
pub fn (r &Resolver) authenticates_identity() bool {
	return false
}

// destroy releases owned Resolver cache and mutex idempotently under -gc none.
pub fn (mut r Resolver) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	if r.mtx != unsafe { nil } {
		r.mtx.destroy()
		unsafe {
			free(r.mtx)
		}
		r.mtx = unsafe { nil }
	}
	for i := 0; i < r.cache.len; i++ {
		mut svc := r.cache[i]
		svc.destroy()
	}
	unsafe {
		r.cache.free()
	}
	for i := 0; i < r.query_meta.len; i++ {
		free_str_only(r.query_meta[i].service_type)
	}
	unsafe {
		r.query_meta.free()
	}
	r = Resolver{}
}
