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

// format_into writes canonical "ns=<idx>;<i|s|g|b>=<id>" into dst without mutating dst on error.
pub fn (n &NodeRef) format_into(mut dst []u8) !int {
	_ = dst
	return errors.new_literal(err_invalid_node, .unsupported, 'not implemented')
}

// destroy releases owned NodeRef strings idempotently under -gc none.
pub fn (mut n NodeRef) destroy() {
	if !n.owned {
		return
	}
	n.owned = false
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
	_ = status_code
	_ = source_unix_ns
	_ = server_unix_ns
	_ = payload
	_ = schema_version
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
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
	_ = seq
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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

// new_client validates cfg and provider before constructing a disconnected opcua.Client.
pub fn new_client(cfg ClientConfig, provider OpcuaProviderRef) !Client {
	_ = cfg
	_ = provider
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// connect opens the OPC UA channel via provider.connect_fn and verifies the live server cert digest against TrustPolicy.
pub fn (mut c Client) connect(mut ctx bctx.Context) ! {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// read validates ctx, connection state, and node before fetching a bounded DataValue from provider.
pub fn (mut c Client) read(mut ctx bctx.Context, node &NodeRef) !DataValue {
	_ = ctx
	_ = node
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// subscribe validates ctx, connection state, and sub_cfg and opens a sequence-checked Subscription.
pub fn (mut c Client) subscribe(mut ctx bctx.Context, sub_cfg SubscriptionConfig) !Subscription {
	_ = ctx
	_ = sub_cfg
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// unsubscribe deletes sub on the OPC UA server and marks sub inactive.
pub fn (mut c Client) unsubscribe(mut ctx bctx.Context, mut sub Subscription) ! {
	_ = ctx
	_ = sub
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close terminates the active OPC UA session cleanly.
pub fn (mut c Client) close() ! {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_connected reports whether c currently has a verified active OPC UA session.
pub fn (mut c Client) is_connected() bool {
	return c.initialized && c.connected
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
}
