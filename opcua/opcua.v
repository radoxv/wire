// Module opcua provides an OPC UA adapter enforcing explicit certificate
// pinning and security modes, namespace-scoped NodeRefs, DataValue status and
// timestamp preservation, and sequence-gap-detecting Subscriptions over
// OpcuaProviderRef (V6 surface: net.opcua).
module opcua

import base.context as bctx
import base.errors
import codec.schema
import inspect
import observe
import sync
import wire

// Disjoint stable error codes for module wire.opcua (131100..131199).
pub const err_invalid_config = 131101
pub const err_uninitialized = 131102
pub const err_invalid_node = 131103
pub const err_insecure_policy = 131104
pub const err_cert_mismatch = 131105
pub const err_limit_exceeded = 131106
pub const err_buffer_too_small = 131107
pub const err_invalid_sequence = 131108
pub const err_canceled = 131109
pub const err_deadline_exceeded = 131110
pub const err_provider_failed = 131111
pub const err_not_connected = 131112

// SecurityMode selects OPC UA message security mode. Zero value .unset fails closed.
pub enum SecurityMode {
	unset
	none_insecure
	sign
	sign_and_encrypt
}

// SecurityPolicy selects the OPC UA cryptographic suite. Zero value .unset fails closed when secured.
pub enum SecurityPolicy {
	unset
	basic256sha256
	aes128_sha256_rsaoaep
	aes256_sha256_rsapss
}

// CertVerificationMode selects how OPC UA server certificates are verified during connect().
// Zero value .unset fails closed; never silently accepts unverified certificates.
pub enum CertVerificationMode {
	unset
	pinned_sha256
	pki_provider
	none_insecure
}

// NodeIdKind discriminates OPC UA NodeId identifier encodings. Zero value .unset fails closed.
pub enum NodeIdKind {
	unset
	numeric
	string_id
	guid
	opaque_id
}

// StatusSeverity partitions OPC UA 32-bit StatusCodes by their top 2 severity bits.
// Zero value .unset fails closed.
pub enum StatusSeverity {
	unset
	good
	uncertain
	bad
}

// status_severity decodes the top 2 bits of an OPC UA 32-bit StatusCode.
pub fn status_severity(code u32) StatusSeverity {
	top := code >> 30
	return match top {
		0 { StatusSeverity.good }
		1 { StatusSeverity.uncertain }
		else { StatusSeverity.bad }
	}
}

// NotificationOrder classifies an incoming OPC UA subscription sequence number.
// Zero value .unset fails closed.
pub enum NotificationOrder {
	unset
	in_order
	duplicate_or_stale
	gap_detected
}

// NodeRef identifies an OPC UA node by stable server namespace URI, index, and typed identifier.
// Call destroy() on owned NodeRefs under -gc none.
pub struct NodeRef {
pub:
	namespace_uri   string
	namespace_index u16
	kind            NodeIdKind
	numeric_id      u32
	string_id       string
mut:
	owned bool
}

fn is_hex_char(b u8) bool {
	return (b >= `0` && b <= `9`) || (b >= `a` && b <= `f`) || (b >= `A` && b <= `F`)
}

fn is_valid_guid_text(s string) bool {
	if s.len != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		if i in [8, 13, 18, 23] {
			if s[i] != `-` {
				return false
			}
		} else if !is_hex_char(s[i]) {
			return false
		}
	}
	return true
}

fn is_valid_opaque_text(s string) bool {
	if s == '' || (s.len % 2) != 0 {
		return false
	}
	for i := 0; i < s.len; i++ {
		if !is_hex_char(s[i]) {
			return false
		}
	}
	return true
}

// validate verifies non-empty namespace_uri and strict kind-specific identifier grammar.
pub fn (n &NodeRef) validate() ! {
	if n.namespace_uri == '' || n.kind == .unset {
		return errors.new_literal(err_invalid_node, .invalid_input, 'invalid opcua node ref')
	}
	match n.kind {
		.numeric {
			if n.string_id != '' {
				return errors.new_literal(err_invalid_node, .invalid_input, 'numeric opcua node must not set string_id')
			}
		}
		.string_id {
			if n.string_id == '' || n.numeric_id != 0 {
				return errors.new_literal(err_invalid_node, .invalid_input, 'invalid string opcua node id')
			}
		}
		.guid {
			if n.numeric_id != 0 || !is_valid_guid_text(n.string_id) {
				return errors.new_literal(err_invalid_node, .invalid_input, 'invalid guid opcua node id')
			}
		}
		.opaque_id {
			if n.numeric_id != 0 || !is_valid_opaque_text(n.string_id) {
				return errors.new_literal(err_invalid_node, .invalid_input, 'invalid opaque hex opcua node id')
			}
		}
		.unset {
			return errors.new_literal(err_invalid_node, .invalid_input, 'unset opcua node id kind')
		}
	}
}

fn format_u32_decimal(val u32, mut out [10]u8) int {
	if val == 0 {
		out[9] = `0`
		return 1
	}
	mut v := val
	mut pos := 10
	for v > 0 {
		pos--
		out[pos] = u8(`0` + (v % 10))
		v /= 10
	}
	return 10 - pos
}

// format_into writes canonical "ns=<idx>;<i|s|g|b>=<id>" into dst without mutating dst on error.
pub fn (n &NodeRef) format_into(mut dst []u8) !int {
	n.validate()!
	mut idx_buf := [10]u8{}
	idx_len := format_u32_decimal(u32(n.namespace_index), mut idx_buf)
	mut num_buf := [10]u8{}
	mut val_len := 0
	mut tag := u8(`i`)
	match n.kind {
		.numeric {
			tag = `i`
			val_len = format_u32_decimal(n.numeric_id, mut num_buf)
		}
		.string_id {
			tag = `s`
			val_len = n.string_id.len
		}
		.guid {
			tag = `g`
			val_len = n.string_id.len
		}
		.opaque_id {
			tag = `b`
			val_len = n.string_id.len
		}
		.unset {
			return errors.new_literal(err_invalid_node, .invalid_input, 'unset opcua node id kind')
		}
	}
	needed := 3 + idx_len + 1 + 1 + 1 + val_len
	if dst.len < needed {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	mut pos := 0
	dst[pos] = `n`
	dst[pos + 1] = `s`
	dst[pos + 2] = `=`
	pos += 3
	idx_start := 10 - idx_len
	for i in 0 .. idx_len {
		dst[pos + i] = idx_buf[idx_start + i]
	}
	pos += idx_len
	dst[pos] = `;`
	dst[pos + 1] = tag
	dst[pos + 2] = `=`
	pos += 3
	if n.kind == .numeric {
		num_start := 10 - val_len
		for i in 0 .. val_len {
			dst[pos + i] = num_buf[num_start + i]
		}
	} else {
		for i in 0 .. val_len {
			dst[pos + i] = n.string_id[i]
		}
	}
	return needed
}

// destroy releases owned NodeRef strings idempotently under -gc none.
pub fn (mut n NodeRef) destroy() {
	if !n.owned {
		return
	}
	n.owned = false
	unsafe {
		mut ns := n.namespace_uri
		mut sid := n.string_id
		ns.free()
		sid.free()
	}
}

// DataValue preserves OPC UA 32-bit StatusCode, source/server timestamps, payload, and schema version.
// External providers construct owned values via new_data_value. Call destroy() under -gc none.
pub struct DataValue {
pub:
	status_code    u32
	source_unix_ns i64
	server_unix_ns i64
	payload        []u8
	schema_version schema.SchemaVersion
mut:
	owned bool
}

// new_data_value constructs an owned DataValue cloning payload bytes.
pub fn new_data_value(status_code u32, source_unix_ns i64, server_unix_ns i64, payload []u8, schema_version schema.SchemaVersion) !DataValue {
	schema_version.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid opcua data value schema version')
	}
	mut cloned := []u8{len: payload.len}
	for i in 0 .. payload.len {
		cloned[i] = payload[i]
	}
	return DataValue{
		status_code:    status_code
		source_unix_ns: source_unix_ns
		server_unix_ns: server_unix_ns
		payload:        cloned
		schema_version: schema_version
		owned:          true
	}
}

// severity returns the OPC UA StatusSeverity derived from status_code.
pub fn (v &DataValue) severity() StatusSeverity {
	return status_severity(v.status_code)
}

// is_good reports true iff status_code has Good severity.
pub fn (v &DataValue) is_good() bool {
	return v.severity() == .good
}

// destroy releases owned payload bytes idempotently under -gc none.
pub fn (mut v DataValue) destroy() {
	if !v.owned {
		return
	}
	v.owned = false
	unsafe {
		mut p := v.payload
		p.free()
	}
}

// TrustPolicy specifies OPC UA security mode, cryptographic policy, and explicit CertVerificationMode.
// Zero value TrustPolicy{} fails closed; contradictory combinations are rejected.
pub struct TrustPolicy {
pub:
	security_mode      SecurityMode
	security_policy    SecurityPolicy
	cert_verification  CertVerificationMode
	server_cert_sha256 inspect.Digest
}

// validate rejects .unset discriminants and contradictory security/certificate verification modes.
pub fn (p TrustPolicy) validate() ! {
	if p.security_mode == .unset || p.cert_verification == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'opcua security_mode and cert_verification must not be unset')
	}
	if p.security_mode == .none_insecure {
		if p.cert_verification != .none_insecure || p.security_policy != .unset
			|| p.server_cert_sha256.is_valid() {
			return errors.new_literal(err_insecure_policy, .conflict, 'none_insecure requires cert_verification == .none_insecure and no policy/pin')
		}
		return
	}
	if p.cert_verification == .none_insecure {
		return errors.new_literal(err_insecure_policy, .conflict, 'secured opcua mode forbids none_insecure cert verification')
	}
	if p.security_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'secured opcua mode requires security_policy')
	}
	if p.cert_verification == .pinned_sha256 && !p.server_cert_sha256.is_valid() {
		return errors.new_literal(err_insecure_policy, .conflict, 'pinned_sha256 requires a valid server_cert_sha256 digest')
	}
	if p.cert_verification == .pki_provider && p.server_cert_sha256.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'pki_provider mode must not set a static pin digest')
	}
}

// verify_server_cert validates negotiated server certificate digest against TrustPolicy.
// In .pinned_sha256 and .pki_provider modes, an uninitialized actual digest is always rejected.
pub fn (p TrustPolicy) verify_server_cert(actual inspect.Digest) ! {
	p.validate()!
	if p.cert_verification == .none_insecure {
		return
	}
	if !actual.is_valid() {
		return errors.new_literal(err_cert_mismatch, .conflict, 'missing negotiated opcua server certificate digest')
	}
	if p.cert_verification == .pinned_sha256 && !actual.equal(p.server_cert_sha256) {
		return errors.new_literal(err_cert_mismatch, .conflict, 'opcua server certificate digest mismatch')
	}
}

// SubscriptionConfig defines OPC UA subscription publishing interval and keep-alive bounds.
// Zero value SubscriptionConfig{} fails closed.
pub struct SubscriptionConfig {
pub:
	publishing_interval_ms u32
	max_keep_alive_count   u32
	lifetime_count         u32
}

// validate enforces positive publishing interval and OPC UA lifetime_count >= 3 * max_keep_alive_count.
pub fn (c SubscriptionConfig) validate() ! {
	if c.publishing_interval_ms == 0 || c.max_keep_alive_count == 0
		|| u64(c.lifetime_count) < u64(c.max_keep_alive_count) * 3 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid opcua subscription config')
	}
}

// RevisedSubscription captures server-negotiated OPC UA subscription parameters returned by subscribe_fn.
pub struct RevisedSubscription {
pub:
	subscription_id                u32
	revised_publishing_interval_ms u32
	revised_max_keep_alive_count   u32
	revised_lifetime_count         u32
}

// Subscription tracks OPC UA publish notification sequence ordering (including u32 wrap 0xFFFFFFFF->1) and gap counts.
// Single owner; call destroy() idempotently under -gc none.
pub struct Subscription {
pub:
	subscription_id                u32
	revised_publishing_interval_ms u32
	revised_max_keep_alive_count   u32
	revised_lifetime_count         u32
mut:
	last_sequence u32
	has_seen      bool
	missed        u64
	active        bool
	initialized   bool
}

// record_notification classifies seq as .in_order, .duplicate_or_stale, or .gap_detected.
// Handles OPC UA u32 wraparound (0xFFFFFFFF -> 1; 0 is rejected). Duplicates never mutate last_sequence or missed.
pub fn (mut s Subscription) record_notification(seq u32) !NotificationOrder {
	if !s.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized opcua subscription')
	}
	if seq == 0 {
		return errors.new_literal(err_invalid_sequence, .invalid_input, 'opcua sequence number must not be zero')
	}
	if !s.has_seen {
		s.has_seen = true
		s.last_sequence = seq
		return .in_order
	}
	expected := if s.last_sequence == u32(0xffffffff) {
		u32(1)
	} else {
		s.last_sequence + 1
	}
	if seq == expected {
		s.last_sequence = seq
		return .in_order
	}
	if seq == s.last_sequence {
		return .duplicate_or_stale
	}
	diff := if seq > s.last_sequence {
		u64(seq - s.last_sequence)
	} else {
		u64(u32(0xffffffff) - s.last_sequence) + u64(seq)
	}
	if diff >= u64(0x80000000) {
		return .duplicate_or_stale
	}
	s.missed += diff - 1
	s.last_sequence = seq
	return .gap_detected
}

// missed_count returns cumulative missed notification sequences observed on s.
pub fn (s &Subscription) missed_count() u64 {
	return s.missed
}

// destroy resets Subscription state idempotently under -gc none.
pub fn (mut s Subscription) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
}

// OpcuaConnectFn establishes the OPC UA secure channel and returns the live negotiated server certificate SHA-256 digest.
pub type OpcuaConnectFn = fn (voidptr, mut bctx.Context, &wire.Endpoint, &TrustPolicy) !inspect.Digest

// OpcuaReadFn is the provider callback reading one NodeRef over the active session.
pub type OpcuaReadFn = fn (voidptr, mut bctx.Context, &NodeRef, int) !DataValue

// OpcuaSubscribeFn is the provider callback creating a server subscription and returning server-revised parameters.
pub type OpcuaSubscribeFn = fn (voidptr, mut bctx.Context, SubscriptionConfig) !RevisedSubscription

// OpcuaUnsubscribeFn is the provider callback deleting an active subscription by ID.
pub type OpcuaUnsubscribeFn = fn (voidptr, mut bctx.Context, u32) !

// OpcuaCloseFn is the provider callback closing the OPC UA session.
pub type OpcuaCloseFn = fn (voidptr) !

// OpcuaProviderRef is a non-owning vtable bridging opcua.Client to a verified OPC UA stack.
// Zero value OpcuaProviderRef{} fails closed.
pub struct OpcuaProviderRef {
pub:
	self           voidptr
	connect_fn     OpcuaConnectFn     = unsafe { nil }
	read_fn        OpcuaReadFn        = unsafe { nil }
	subscribe_fn   OpcuaSubscribeFn   = unsafe { nil }
	unsubscribe_fn OpcuaUnsubscribeFn = unsafe { nil }
	close_fn       OpcuaCloseFn       = unsafe { nil }
	name           string
}

// validate verifies OpcuaProviderRef callbacks and name.
pub fn (p OpcuaProviderRef) validate() ! {
	if p.connect_fn == unsafe { nil } || p.read_fn == unsafe { nil }
		|| p.subscribe_fn == unsafe { nil } || p.unsubscribe_fn == unsafe { nil }
		|| p.close_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete opcua provider ref')
	}
}

// ClientConfig configures OPC UA endpoint, TrustPolicy, reconnect policy, payload cap, and clock.
// Zero value ClientConfig{} fails closed.
pub struct ClientConfig {
pub:
	endpoint          wire.Endpoint
	trust             TrustPolicy
	reconnect         wire.ReconnectPolicy
	max_payload_bytes int
	clock             observe.ClockRef
}

// validate verifies every ClientConfig field fail-closed.
pub fn (c ClientConfig) validate() ! {
	c.endpoint.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid opcua endpoint')
	}
	c.trust.validate()!
	if c.endpoint.is_secure_scheme() && c.trust.security_mode == .none_insecure {
		return errors.new_literal(err_insecure_policy, .conflict, 'secure opcua endpoint scheme forbids none_insecure security mode')
	}
	c.reconnect.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid opcua reconnect policy')
	}
	if c.max_payload_bytes <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid opcua payload cap or clock')
	}
}

// Client enforces live negotiated certificate trust, bounded reads, and sequence-checked subscriptions.
// Deep-clones cfg.endpoint on construction. Single owner; call destroy() idempotently under -gc none.
pub struct Client {
mut:
	cfg         ClientConfig
	provider    OpcuaProviderRef
	connected   bool
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

fn check_opcua_ctx(ctx &bctx.Context) ! {
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'opcua operation deadline exceeded')
		}
		return errors.new_literal(err_canceled, .canceled, 'opcua operation canceled')
	}
}

fn clone_endpoint_ref(mut e wire.Endpoint) !wire.Endpoint {
	return e.clone_owned()
}

// new_client validates cfg and provider before constructing a disconnected opcua.Client.
pub fn new_client(cfg ClientConfig, provider OpcuaProviderRef) !Client {
	cfg.validate()!
	provider.validate()!
	mut ep := cfg.endpoint
	cloned_ep := clone_endpoint_ref(mut ep) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to clone opcua endpoint')
	}
	return Client{
		cfg:         ClientConfig{
			endpoint:          cloned_ep
			trust:             cfg.trust
			reconnect:         cfg.reconnect
			max_payload_bytes: cfg.max_payload_bytes
			clock:             cfg.clock
		}
		provider:    provider
		connected:   false
		mtx:         sync.new_mutex()
		initialized: true
	}
}

// connect opens the OPC UA channel via provider.connect_fn and verifies the live server cert digest against TrustPolicy.
pub fn (mut c Client) connect(mut ctx bctx.Context) ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized opcua client')
	}
	check_opcua_ctx(&ctx)!
	c.mtx.lock()
	if c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_invalid_config, .conflict, 'opcua client already connected')
	}
	provider := c.provider
	trust := c.cfg.trust
	ep := c.cfg.endpoint
	c.mtx.unlock()

	actual_digest := provider.connect_fn(provider.self, mut ctx, &ep, &trust) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'opcua provider connect failed')
	}
	trust.verify_server_cert(actual_digest) or {
		provider.close_fn(provider.self) or { errors.destroy_error(err) }
		return err
	}

	c.mtx.lock()
	if !c.initialized {
		c.mtx.unlock()
		provider.close_fn(provider.self) or { errors.destroy_error(err) }
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized opcua client')
	}
	if c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_invalid_config, .conflict, 'opcua client already connected')
	}
	c.connected = true
	c.mtx.unlock()
}

// read validates ctx, connection state, and node before fetching a bounded DataValue from provider.
pub fn (mut c Client) read(mut ctx bctx.Context, node &NodeRef) !DataValue {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized opcua client')
	}
	check_opcua_ctx(&ctx)!
	if node == unsafe { nil } {
		return errors.new_literal(err_invalid_node, .invalid_input, 'nil opcua node ref')
	}
	node.validate()!
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'opcua client is not connected')
	}
	provider := c.provider
	max_payload := c.cfg.max_payload_bytes
	c.mtx.unlock()

	mut dv := provider.read_fn(provider.self, mut ctx, node, max_payload) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'opcua provider read failed')
	}
	if dv.payload.len > max_payload {
		dv.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'opcua data value payload exceeds max_payload_bytes')
	}
	return dv
}

// subscribe validates ctx, connection state, and sub_cfg and opens a sequence-checked Subscription.
pub fn (mut c Client) subscribe(mut ctx bctx.Context, sub_cfg SubscriptionConfig) !Subscription {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized opcua client')
	}
	check_opcua_ctx(&ctx)!
	sub_cfg.validate()!
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'opcua client is not connected')
	}
	provider := c.provider
	c.mtx.unlock()

	rev := provider.subscribe_fn(provider.self, mut ctx, sub_cfg) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'opcua provider subscribe failed')
	}
	if rev.subscription_id == 0 || rev.revised_publishing_interval_ms == 0
		|| rev.revised_max_keep_alive_count == 0 || rev.revised_lifetime_count == 0
		|| u64(rev.revised_lifetime_count) < u64(rev.revised_max_keep_alive_count) * 3 {
		if rev.subscription_id != 0 {
			provider.unsubscribe_fn(provider.self, mut ctx, rev.subscription_id) or {
				errors.destroy_error(err)
			}
		}
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid revised opcua subscription parameters')
	}
	return Subscription{
		subscription_id:                rev.subscription_id
		revised_publishing_interval_ms: rev.revised_publishing_interval_ms
		revised_max_keep_alive_count:   rev.revised_max_keep_alive_count
		revised_lifetime_count:         rev.revised_lifetime_count
		active:                         true
		initialized:                    true
	}
}

// unsubscribe deletes sub on the OPC UA server and marks sub inactive.
pub fn (mut c Client) unsubscribe(mut ctx bctx.Context, mut sub Subscription) ! {
	if !c.initialized || !sub.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized opcua client or subscription')
	}
	check_opcua_ctx(&ctx)!
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'opcua client is not connected')
	}
	provider := c.provider
	c.mtx.unlock()

	provider.unsubscribe_fn(provider.self, mut ctx, sub.subscription_id) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'opcua provider unsubscribe failed')
	}
	sub.active = false
}

// close terminates the active OPC UA session cleanly.
pub fn (mut c Client) close() ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized opcua client')
	}
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return
	}
	c.connected = false
	provider := c.provider
	c.mtx.unlock()

	provider.close_fn(provider.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'opcua provider close failed')
	}
}

// is_connected reports whether c currently has a verified active OPC UA session.
pub fn (mut c Client) is_connected() bool {
	if !c.initialized || c.mtx == unsafe { nil } {
		return false
	}
	c.mtx.lock()
	defer {
		c.mtx.unlock()
	}
	return c.connected
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	if c.connected {
		c.connected = false
		c.provider.close_fn(c.provider.self) or { errors.destroy_error(err) }
	}
	c.cfg.endpoint.destroy()
	if c.mtx != unsafe { nil } {
		c.mtx.destroy()
		unsafe {
			free(c.mtx)
		}
		c.mtx = unsafe { nil }
	}
}
