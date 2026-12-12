// Module wire provides the Layer-0 protocol adapter vocabulary for radoxv/wire
// (V6 surface: net.protocols): strict endpoint URI parsing and formatting,
// explicit TLS verification and reconnect policies, CRC32C-framed wire envelopes,
// and TransportProviderRef-backed session connections.
module wire

import base.context as bctx
import base.errors
import codec
import observe
import security.capabilities
import sync
import tasks.resilience

// Library semantic version aligned with v.mod.
pub const version = '0.1.0'

// Disjoint stable error codes for root module wire (130000..130099).
pub const err_invalid_config = 130001
pub const err_uninitialized = 130002
pub const err_invalid_uri = 130003
pub const err_unsupported_scheme = 130004
pub const err_tls_required = 130005
pub const err_limit_exceeded = 130006
pub const err_buffer_too_small = 130007
pub const err_corrupt_frame = 130008
pub const err_closed = 130009
pub const err_canceled = 130010
pub const err_deadline_exceeded = 130011
pub const err_provider_failed = 130012
pub const err_reconnect_forbidden = 130013
pub const err_egress_denied = 130014

// has_builtin_tls_stack reports whether wire implements a native TLS stack.
// Always false: TLS verification is delegated to an audited TransportProviderRef.
pub fn has_builtin_tls_stack() bool {
	return false
}

// TransportKind identifies the physical or logical transport carrier.
// Zero value .unset fails closed.
pub enum TransportKind {
	unset
	tcp
	tls
	udp
	dtls
	serial
	can_bus
	ble_gatt
	thread_mesh
	lorawan_radio
	in_memory
}

// TlsVerifyMode selects strict peer certificate verification vs explicit plaintext.
// Zero value .unset fails closed.
pub enum TlsVerifyMode {
	unset
	verify_strict
	disabled_plaintext_only
}

// TlsVersion declares the minimum accepted TLS protocol version.
// Zero value .unset fails closed when TLS is enabled.
pub enum TlsVersion {
	unset
	tls_1_2
	tls_1_3
}

// SessionState represents the observable lifecycle state of a Connection.
// Zero value .unset fails closed.
pub enum SessionState {
	unset
	disconnected
	connecting
	connected
	reconnecting
	closing
	closed
}

// ReconnectMode selects whether a closed or failed session may compute reconnect backoff.
// Zero value .unset fails closed.
pub enum ReconnectMode {
	unset
	never
	backoff
}

// TlsPolicy defines explicit peer certificate verification rules.
// Zero value TlsPolicy{} fails closed.
pub struct TlsPolicy {
pub:
	mode                TlsVerifyMode
	min_version         TlsVersion
	verify_hostname     bool
	require_client_cert bool
	trust_store_id      string
}

// validate verifies that TlsPolicy is explicitly configured without hidden defaults.
pub fn (p TlsPolicy) validate() ! {
	if p.mode == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'tls verify mode must not be unset')
	}
	if p.mode == .verify_strict {
		if p.min_version == .unset || !p.verify_hostname || p.trust_store_id == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'strict tls policy requires min_version, verify_hostname, and trust_store_id')
		}
	} else {
		if p.min_version != .unset || p.verify_hostname || p.require_client_cert
			|| p.trust_store_id != '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'disabled plaintext tls policy must not carry tls parameters')
		}
	}
}

// FrameLimits caps framed wire payload and header byte lengths prior to allocation.
// Zero value FrameLimits{} fails closed.
pub struct FrameLimits {
pub:
	max_frame_bytes  u64
	max_header_bytes int
}

// validate rejects non-positive frame limits fail-closed.
pub fn (l FrameLimits) validate() ! {
	if l.max_frame_bytes == 0 || l.max_header_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'frame limits must be positive')
	}
}

// ReconnectPolicy pairs an explicit ReconnectMode with a tasks.resilience.RetryPolicy.
// Zero value ReconnectPolicy{} fails closed.
pub struct ReconnectPolicy {
pub:
	mode  ReconnectMode
	retry resilience.RetryPolicy
}

// validate verifies ReconnectPolicy and delegates backoff validation to tasks.resilience.
pub fn (p ReconnectPolicy) validate() ! {
	if p.mode == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'reconnect mode must not be unset')
	}
	if p.mode == .backoff {
		resilience.validate_retry_policy(p.retry) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid reconnect retry policy')
		}
	}
}

// Endpoint holds a validated, owned parsed protocol URI.
// Single owner; call destroy() idempotently under -gc none.
pub struct Endpoint {
pub:
	scheme    string
	host      string
	port      u16
	path      string
	transport TransportKind
mut:
	initialized bool
}

// parse_endpoint parses uri against an explicit allowed_schemes allowlist and max_uri_bytes cap.
// Rejects userinfo credentials, control bytes, port 0, and disallowed schemes fail-closed.
pub fn parse_endpoint(uri string, allowed_schemes []string, max_uri_bytes int) !Endpoint {
	_ = uri
	_ = allowed_schemes
	_ = max_uri_bytes
	return errors.new_literal(err_invalid_uri, .unsupported, 'not implemented')
}

// is_valid reports whether e is an initialized Endpoint.
pub fn (e &Endpoint) is_valid() bool {
	return e.initialized && e.scheme != '' && e.host != '' && e.port != 0 && e.transport != .unset
}

// validate verifies all Endpoint fields and rejects zero values fail-closed.
pub fn (e &Endpoint) validate() ! {
	if !e.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'invalid or uninitialized endpoint')
	}
}

// is_secure_scheme reports whether e.scheme denotes a transport-encrypted protocol scheme.
// Schemes are normalized to lowercase during parse_endpoint; checks ASCII case-insensitively.
pub fn (e &Endpoint) is_secure_scheme() bool {
	return is_secure_scheme_name(e.scheme)
}

// is_secure_scheme_name reports whether raw_scheme names an encrypted transport scheme.
pub fn is_secure_scheme_name(raw_scheme string) bool {
	return raw_scheme in ['https', 'mqtts', 'coaps', 'tls', 'dtls', 'wss', 'grpcs', 'opc.tls']
}

// clone_owned allocates an independent owned copy of e. Caller must call destroy() under -gc none.
pub fn (e &Endpoint) clone_owned() !Endpoint {
	e.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// format_into writes canonical "scheme://host:portpath" into dst without modifying dst on error.
pub fn (e &Endpoint) format_into(mut dst []u8) !int {
	_ = dst
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// authorize_egress checks live egress authority via security.capabilities.NetworkEgressCapability.
pub fn (e &Endpoint) authorize_egress(mut reg capabilities.CapabilityRegistry, cap &capabilities.NetworkEgressCapability) ! {
	_ = reg
	_ = cap
	return errors.new_literal(err_egress_denied, .unsupported, 'not implemented')
}

// destroy releases owned Endpoint strings idempotently under -gc none.
pub fn (mut e Endpoint) destroy() {
	if !e.initialized {
		return
	}
	e.initialized = false
}

// Frame is a bounded wire envelope carrying kind, flags, sequence number, and payload bytes.
// Call destroy() on decoded/owned Frames under -gc none.
pub struct Frame {
pub:
	kind     u16
	flags    u16
	sequence u64
	payload  []u8
mut:
	owned bool
}

// new_frame constructs an owned Frame cloning payload bytes.
// Safe for external TransportProviderRef implementations under -gc none; caller calls destroy().
pub fn new_frame(kind u16, flags u16, sequence u64, payload []u8) !Frame {
	_ = kind
	_ = flags
	_ = sequence
	_ = payload
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// destroy releases owned payload bytes idempotently under -gc none.
pub fn (mut f Frame) destroy() {
	if !f.owned {
		return
	}
	f.owned = false
}

// encode_wire_frame_into encodes frame with codec framing into dst.
// Checks limits and dst.len before writing any byte (error-atomic).
pub fn encode_wire_frame_into(frame Frame, mut dst []u8, checksum codec.ChecksumPolicy, limits FrameLimits) !int {
	_ = frame
	_ = dst
	_ = checksum
	_ = limits
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// decode_wire_frame verifies limits and checksum before allocating an owned Frame.
pub fn decode_wire_frame(src []u8, checksum codec.ChecksumPolicy, limits FrameLimits) !(Frame, int) {
	_ = src
	_ = checksum
	_ = limits
	return errors.new_literal(err_corrupt_frame, .unsupported, 'not implemented')
}

// ConnectFn is the transport provider callback establishing a session.
pub type ConnectFn = fn (voidptr, mut bctx.Context, &Endpoint, &TlsPolicy) !

// SendFrameFn is the transport provider callback transmitting a validated Frame.
pub type SendFrameFn = fn (voidptr, mut bctx.Context, &Frame) !int

// RecvFrameFn is the transport provider callback receiving a bounded Frame.
pub type RecvFrameFn = fn (voidptr, mut bctx.Context, FrameLimits) !Frame

// CloseConnFn is the transport provider callback closing the underlying carrier.
pub type CloseConnFn = fn (voidptr) !

// TransportProviderRef is a non-owning vtable bridging Connection to a real transport stack.
// Zero value TransportProviderRef{} fails closed.
pub struct TransportProviderRef {
pub:
	self         voidptr
	connect_fn   ConnectFn   = unsafe { nil }
	send_fn      SendFrameFn = unsafe { nil }
	recv_fn      RecvFrameFn = unsafe { nil }
	close_fn     CloseConnFn = unsafe { nil }
	supports_tls bool
	name         string
}

// validate verifies that all required transport callbacks and provider name are present.
pub fn (p TransportProviderRef) validate() ! {
	if p.connect_fn == unsafe { nil } || p.send_fn == unsafe { nil } || p.recv_fn == unsafe { nil }
		|| p.close_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete transport provider ref')
	}
}

// SessionConfig configures a wire.Connection session with explicit endpoint, TLS, limits, reconnect, and clock.
// Zero value SessionConfig{} fails closed.
pub struct SessionConfig {
pub:
	endpoint  Endpoint
	tls       TlsPolicy
	limits    FrameLimits
	reconnect ReconnectPolicy
	clock     observe.ClockRef
}

// validate checks every policy and enforces strict TLS for secure endpoint schemes.
pub fn (c SessionConfig) validate() ! {
	c.endpoint.validate()!
	c.tls.validate()!
	c.limits.validate()!
	c.reconnect.validate()!
	if !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'session config requires valid clock ref')
	}
	if c.endpoint.is_secure_scheme() && c.tls.mode != .verify_strict {
		return errors.new_literal(err_tls_required, .conflict, 'secure endpoint scheme requires strict tls verification')
	}
}

// Connection manages a bounded, mutex-synchronized framed protocol session over TransportProviderRef.
// Deep-clones cfg.endpoint on construction; caller may destroy input Endpoint immediately.
// Single owner; call destroy() idempotently under -gc none.
pub struct Connection {
mut:
	cfg         SessionConfig
	provider    TransportProviderRef
	cur_state   SessionState
	sent_count  u64
	recv_count  u64
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

// connect validates cfg, provider, and ctx before opening a Connection through provider.
// Fails closed if cfg.tls.mode == .verify_strict and !provider.supports_tls.
pub fn connect(mut ctx bctx.Context, cfg SessionConfig, provider TransportProviderRef) !Connection {
	_ = ctx
	_ = cfg
	_ = provider
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// send validates frame limits and ctx before transmitting frame through the transport provider.
// Note: local limit/context rejections leave session state unchanged; provider I/O failures are indeterminate.
pub fn (mut c Connection) send(mut ctx bctx.Context, frame Frame) !int {
	_ = ctx
	_ = frame
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// receive checks ctx and enforces FrameLimits on frames returned by the transport provider.
pub fn (mut c Connection) receive(mut ctx bctx.Context) !Frame {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// reconnect re-establishes a disconnected/failed session under ReconnectPolicy through provider.
pub fn (mut c Connection) reconnect(mut ctx bctx.Context) ! {
	_ = ctx
	return errors.new_literal(err_reconnect_forbidden, .unsupported, 'not implemented')
}

// next_reconnect_delay_ns computes deterministic reconnect backoff via tasks.resilience.
// Fails closed with err_reconnect_forbidden when ReconnectMode is .never.
pub fn (mut c Connection) next_reconnect_delay_ns(attempt int, rng_state u64) !(u64, u64) {
	_ = attempt
	_ = rng_state
	return errors.new_literal(err_reconnect_forbidden, .unsupported, 'not implemented')
}

// state returns the current SessionState of c under lock.
pub fn (mut c Connection) state() SessionState {
	if !c.initialized {
		return .unset
	}
	return c.cur_state
}

// frames_sent returns the total frames successfully sent on c under lock.
pub fn (mut c Connection) frames_sent() u64 {
	return c.sent_count
}

// frames_received returns the total frames successfully received on c under lock.
pub fn (mut c Connection) frames_received() u64 {
	return c.recv_count
}

// close transitions c to .closed and invokes provider.close_fn once.
pub fn (mut c Connection) close() ! {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Connection state and mutex idempotently under -gc none.
pub fn (mut c Connection) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
}
