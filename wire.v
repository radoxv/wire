// Module wire provides the Layer-0 protocol adapter vocabulary for radoxv/wire
// (V6 surface: net.protocols): strict endpoint URI parsing and formatting,
// explicit TLS verification and reconnect policies, CRC32C-framed wire envelopes,
// and TransportProviderRef-backed session connections.
module wire

import base.context as bctx
import base.errors
import codec
import kernels.bits
import observe
import security.capabilities
import sync
import tasks.resilience

// Library semantic version aligned with v.mod.
pub const version = '0.3.2'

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
pub const err_peer_verification_failed = 130015
pub const err_trust_store_unavailable = 130016
pub const err_tls_requirement_unsupported = 130017

// is_terminal_tls_error reports whether a wire provider error requires a policy or trust change before retry.
pub fn is_terminal_tls_error(code int) bool {
	return code == err_peer_verification_failed || code == err_trust_store_unavailable
		|| code == err_tls_requirement_unsupported
}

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

// clone_owned copies the policy and owns its trust_store_id independently of p.
// Call destroy() on the clone when it is no longer needed under -gc none.
pub fn (p TlsPolicy) clone_owned() TlsPolicy {
	return TlsPolicy{
		...p
		trust_store_id: clone_str(p.trust_store_id)
	}
}

// destroy releases a clone_owned() result and resets it idempotently.
// Do not call it on a policy with a borrowed trust_store_id.
pub fn (mut p TlsPolicy) destroy() {
	free_str_only(p.trust_store_id)
	p = TlsPolicy{}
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

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn free_str(s string) string {
	if s != '' {
		unsafe { s.free() }
	}
	return ''
}

fn clone_bytes(src []u8) []u8 {
	if src.len == 0 {
		return []u8{}
	}
	mut out := []u8{len: src.len}
	unsafe {
		vmemcpy(out.data, src.data, src.len)
	}
	return out
}

fn ascii_to_lower(b u8) u8 {
	if b >= `A` && b <= `Z` {
		return b + 32
	}
	return b
}

fn ascii_eq_ci(a string, b string) bool {
	if a.len != b.len {
		return false
	}
	for i := 0; i < a.len; i++ {
		if ascii_to_lower(a[i]) != ascii_to_lower(b[i]) {
			return false
		}
	}
	return true
}

fn ascii_lower_clone(s string, start int, end int) string {
	n := end - start
	if n <= 0 {
		return ''
	}
	mut out := s[start..end]
	unsafe {
		for i := 0; i < n; i++ {
			b := out.str[i]
			if b >= `A` && b <= `Z` {
				out.str[i] = b + 32
			}
		}
	}
	return out
}

fn is_valid_scheme_char(b u8, first bool) bool {
	if (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) {
		return true
	}
	if first {
		return false
	}
	return (b >= `0` && b <= `9`) || b == `+` || b == `-` || b == `.`
}

fn default_port_for_scheme(scheme string) u16 {
	return match scheme {
		'https', 'grpcs', 'wss' { u16(443) }
		'http', 'grpc', 'ws' { u16(80) }
		'mqtts' { u16(8883) }
		'mqtt' { u16(1883) }
		'coaps' { u16(5684) }
		'coap' { u16(5683) }
		'opc.tcp' { u16(4840) }
		'opc.tls' { u16(4843) }
		else { u16(0) }
	}
}

fn transport_for_scheme(scheme string) TransportKind {
	return match scheme {
		'https', 'mqtts', 'grpcs', 'wss', 'tls', 'opc.tls' { .tls }
		'coaps', 'dtls' { .dtls }
		'coap', 'udp' { .udp }
		'http', 'mqtt', 'grpc', 'ws', 'tcp', 'opc.tcp' { .tcp }
		else { .tcp }
	}
}

fn has_dotdot_segment(s string, start int, end int) bool {
	mut seg_start := start
	for i := start; i <= end; i++ {
		if i == end || s[i] == `/` || s[i] == `?` || s[i] == `#` {
			seg_len := i - seg_start
			if seg_len == 2 && s[seg_start] == `.` && s[seg_start + 1] == `.` {
				return true
			}
			if i < end && (s[i] == `?` || s[i] == `#`) {
				break
			}
			seg_start = i + 1
		}
	}
	return false
}

fn map_ctx_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
	}
	return errors.new_literal(err_canceled, .canceled, 'context canceled')
}

// parse_endpoint parses uri against an explicit allowed_schemes allowlist and max_uri_bytes cap.
// Rejects userinfo credentials, control bytes, port 0, and disallowed schemes fail-closed.
pub fn parse_endpoint(uri string, allowed_schemes []string, max_uri_bytes int) !Endpoint {
	if max_uri_bytes <= 0 || allowed_schemes.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_uri_bytes and allowed_schemes must be positive')
	}
	if uri == '' {
		return errors.new_literal(err_invalid_uri, .invalid_input, 'uri must not be empty')
	}
	if uri.len > max_uri_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'uri exceeds max_uri_bytes')
	}
	for i := 0; i < uri.len; i++ {
		if uri[i] <= 0x20 || uri[i] >= 0x7f {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'uri contains control, whitespace, or non-ascii byte')
		}
	}
	mut sep := -1
	for i := 0; uri.len - i > 2; i++ {
		if uri[i] == `:` && uri[i + 1] == `/` && uri[i + 2] == `/` {
			sep = i
			break
		}
	}
	if sep <= 0 {
		return errors.new_literal(err_invalid_uri, .invalid_input, 'missing uri scheme separator')
	}
	for i := 0; i < sep; i++ {
		if !is_valid_scheme_char(uri[i], i == 0) {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'invalid character in uri scheme')
		}
	}
	mut scheme := ascii_lower_clone(uri, 0, sep)
	mut host := ''
	mut path := ''
	mut ok := false
	defer {
		if !ok {
			scheme = free_str(scheme)
			host = free_str(host)
			path = free_str(path)
		}
	}
	mut scheme_allowed := false
	for allowed in allowed_schemes {
		if ascii_eq_ci(scheme, allowed) {
			scheme_allowed = true
			break
		}
	}
	if !scheme_allowed {
		return errors.new_literal(err_unsupported_scheme, .unsupported, 'uri scheme not in allowed_schemes')
	}
	rest_start := sep + 3
	mut auth_end := uri.len
	for i := rest_start; i < uri.len; i++ {
		if uri[i] == `/` || uri[i] == `?` || uri[i] == `#` {
			auth_end = i
			break
		}
	}
	if auth_end <= rest_start {
		return errors.new_literal(err_invalid_uri, .invalid_input, 'uri authority must not be empty')
	}
	for i := rest_start; i < auth_end; i++ {
		if uri[i] == `@` {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'uri userinfo credentials forbidden')
		}
	}
	mut host_start := rest_start
	mut host_end := auth_end
	mut port_start := -1
	if uri[rest_start] == `[` {
		mut close_br := -1
		for i := rest_start + 1; i < auth_end; i++ {
			if uri[i] == `]` {
				close_br = i
				break
			}
		}
		if close_br <= rest_start + 1 {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'invalid ipv6 host in uri')
		}
		mut has_colon := false
		for i := rest_start + 1; i < close_br; i++ {
			b := uri[i]
			is_hex := (b >= `0` && b <= `9`) || (b >= `a` && b <= `f`) || (b >= `A` && b <= `F`)
			if b == `:` {
				has_colon = true
			} else if !is_hex && b != `.` {
				return errors.new_literal(err_invalid_uri, .invalid_input, 'invalid character in ipv6 literal')
			}
		}
		if !has_colon {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'ipv6 literal must contain colon')
		}
		host_end = close_br + 1
		if host_end < auth_end {
			if uri[host_end] != `:` {
				return errors.new_literal(err_invalid_uri, .invalid_input, 'invalid authority after ipv6 literal')
			}
			port_start = host_end + 1
		}
	} else {
		mut colon_idx := -1
		for i := rest_start; i < auth_end; i++ {
			b := uri[i]
			if b == `[` || b == `]` || b == `\\` {
				return errors.new_literal(err_invalid_uri, .invalid_input, 'invalid delimiter in uri host')
			}
			if b == `:` {
				if colon_idx >= 0 {
					return errors.new_literal(err_invalid_uri, .invalid_input, 'multiple colons in uri authority')
				}
				colon_idx = i
			}
		}
		if colon_idx >= 0 {
			host_end = colon_idx
			port_start = colon_idx + 1
		}
	}
	if host_end <= host_start {
		return errors.new_literal(err_invalid_uri, .invalid_input, 'uri host must not be empty')
	}
	mut port := u16(0)
	if port_start >= 0 {
		if port_start >= auth_end || auth_end - port_start > 5 {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'invalid uri port')
		}
		mut val := u32(0)
		for i := port_start; i < auth_end; i++ {
			b := uri[i]
			if b < `0` || b > `9` {
				return errors.new_literal(err_invalid_uri, .invalid_input, 'non-digit in uri port')
			}
			val = val * 10 + u32(b - `0`)
		}
		if val == 0 || val > 65535 {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'uri port out of range 1..65535')
		}
		port = u16(val)
	} else {
		port = default_port_for_scheme(scheme)
		if port == 0 {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'uri requires explicit port for scheme')
		}
	}
	if auth_end < uri.len {
		if uri[auth_end] != `/` {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'uri path must start with /')
		}
		if has_dotdot_segment(uri, auth_end, uri.len) {
			return errors.new_literal(err_invalid_uri, .invalid_input, 'uri path traversal forbidden')
		}
		path = uri[auth_end..uri.len]
	} else {
		path = '/'.clone()
	}
	host = uri[host_start..host_end]
	transport := transport_for_scheme(scheme)
	ok = true
	return Endpoint{
		scheme:      scheme
		host:        host
		port:        port
		path:        path
		transport:   transport
		initialized: true
	}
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

// is_secure_scheme_name reports whether raw_scheme names an encrypted transport scheme
// using ASCII case-insensitive comparison.
pub fn is_secure_scheme_name(raw_scheme string) bool {
	return ascii_eq_ci(raw_scheme, 'https') || ascii_eq_ci(raw_scheme, 'mqtts')
		|| ascii_eq_ci(raw_scheme, 'coaps') || ascii_eq_ci(raw_scheme, 'tls')
		|| ascii_eq_ci(raw_scheme, 'dtls') || ascii_eq_ci(raw_scheme, 'wss')
		|| ascii_eq_ci(raw_scheme, 'grpcs') || ascii_eq_ci(raw_scheme, 'opc.tls')
}

// clone_owned allocates an independent owned copy of e. Caller must call destroy() under -gc none.
pub fn (e &Endpoint) clone_owned() !Endpoint {
	e.validate()!
	return Endpoint{
		scheme:      clone_str(e.scheme)
		host:        clone_str(e.host)
		port:        e.port
		path:        clone_str(e.path)
		transport:   e.transport
		initialized: true
	}
}

// format_into writes canonical "scheme://host:portpath" into dst without modifying dst on error.
pub fn (e &Endpoint) format_into(mut dst []u8) !int {
	e.validate()!
	mut port_buf := [5]u8{}
	mut p := e.port
	mut plen := 0
	for {
		port_buf[plen] = u8(`0` + (p % 10))
		plen++
		p /= 10
		if p == 0 {
			break
		}
	}
	total_len := e.scheme.len + 3 + e.host.len + 1 + plen + e.path.len
	if dst.len < total_len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for endpoint')
	}
	mut pos := 0
	if e.scheme.len > 0 {
		unsafe { vmemcpy(&dst[pos], e.scheme.str, e.scheme.len) }
		pos += e.scheme.len
	}
	dst[pos] = `:`
	dst[pos + 1] = `/`
	dst[pos + 2] = `/`
	pos += 3
	if e.host.len > 0 {
		unsafe { vmemcpy(&dst[pos], e.host.str, e.host.len) }
		pos += e.host.len
	}
	dst[pos] = `:`
	pos++
	for i := plen - 1; i >= 0; i-- {
		dst[pos] = port_buf[i]
		pos++
	}
	if e.path.len > 0 {
		unsafe { vmemcpy(&dst[pos], e.path.str, e.path.len) }
		pos += e.path.len
	}
	return total_len
}

// authorize_egress checks live egress authority via security.capabilities.NetworkEgressCapability.
pub fn (e &Endpoint) authorize_egress(mut reg capabilities.CapabilityRegistry, cap &capabilities.NetworkEgressCapability) ! {
	e.validate()!
	if cap == unsafe { nil } {
		return errors.new_literal(err_egress_denied, .conflict, 'network egress capability must not be nil')
	}
	cap.authorize_destination(mut reg, e.scheme, e.host, e.port) or {
		errors.destroy_error(err)
		return errors.new_literal(err_egress_denied, .conflict, 'network egress denied for endpoint')
	}
}

// destroy releases owned Endpoint strings idempotently under -gc none.
pub fn (mut e Endpoint) destroy() {
	if !e.initialized {
		return
	}
	e.initialized = false
	free_str_only(e.scheme)
	free_str_only(e.host)
	free_str_only(e.path)
	e = Endpoint{}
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
	return Frame{
		kind:     kind
		flags:    flags
		sequence: sequence
		payload:  clone_bytes(payload)
		owned:    true
	}
}

// destroy releases owned payload bytes idempotently under -gc none.
pub fn (mut f Frame) destroy() {
	if !f.owned {
		return
	}
	f.owned = false
	if f.payload.cap > 0 {
		unsafe { f.payload.free() }
	}
	f = Frame{}
}

// encode_wire_frame_into encodes frame with codec framing into dst.
// Checks limits and dst.len before writing any byte (error-atomic).
pub fn encode_wire_frame_into(frame Frame, mut dst []u8, checksum codec.ChecksumPolicy, limits FrameLimits) !int {
	limits.validate()!
	if checksum == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'checksum policy must not be unset')
	}
	inner_size := u64(frame.payload.len) + 12
	if inner_size > limits.max_frame_bytes || inner_size > u64(max_u32)
		|| inner_size > u64(max_int - codec.frame_header_bytes - codec.frame_checksum_bytes) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'wire frame exceeds max_frame_bytes')
	}
	inner_len := int(inner_size)
	has_crc := checksum == .crc32c
	trailer_len := if has_crc { codec.frame_checksum_bytes } else { 0 }
	inner_at := codec.frame_header_bytes
	trailer_at := inner_at + inner_len
	total_len := trailer_at + trailer_len
	if dst.len < total_len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for wire frame')
	}
	// Move the payload before writing headers so a payload backed by dst is safe.
	if frame.payload.len > 0 {
		copy(mut dst[inner_at + 12..trailer_at], frame.payload)
	}
	dst[inner_at] = u8(frame.kind >> 8)
	dst[inner_at + 1] = u8(frame.kind & 0xff)
	dst[inner_at + 2] = u8(frame.flags >> 8)
	dst[inner_at + 3] = u8(frame.flags & 0xff)
	for i := 0; i < 8; i++ {
		dst[inner_at + 4 + i] = u8((frame.sequence >> ((7 - i) * 8)) & 0xff)
	}
	// codec.encode_frame_into rejects overlap; write its v1 envelope in place.
	for i := 0; i < codec.frame_magic.len; i++ {
		dst[i] = codec.frame_magic[i]
	}
	dst[4] = 1
	dst[5] = if has_crc { u8(1) } else { u8(0) }
	dst[6] = 0
	dst[7] = 0
	for i := 0; i < 4; i++ {
		dst[8 + i] = u8((u32(inner_len) >> (8 * i)) & 0xff)
	}
	if has_crc {
		crc := bits.crc32c(dst[..trailer_at])
		for i := 0; i < codec.frame_checksum_bytes; i++ {
			dst[trailer_at + i] = u8((crc >> (8 * i)) & 0xff)
		}
	}
	return total_len
}

// decode_wire_frame verifies limits and checksum before allocating an owned Frame.
pub fn decode_wire_frame(src []u8, checksum codec.ChecksumPolicy, limits FrameLimits) !(Frame, int) {
	limits.validate()!
	if checksum == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'checksum policy must not be unset')
	}
	codec_limits := codec.Limits{
		max_frame_bytes:   limits.max_frame_bytes
		max_nesting_depth: 1
		max_elements:      1
		max_string_bytes:  limits.max_frame_bytes
	}
	view, consumed := codec.decode_frame(src, checksum, codec_limits) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == codec.err_limit_exceeded {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'wire frame exceeds max_frame_bytes')
		}
		return errors.new_literal(err_corrupt_frame, .corrupt, 'corrupt wire frame')
	}
	if view.payload.len < 12 {
		return errors.new_literal(err_corrupt_frame, .corrupt, 'wire frame subheader truncated')
	}
	kind := (u16(view.payload[0]) << 8) | u16(view.payload[1])
	flags := (u16(view.payload[2]) << 8) | u16(view.payload[3])
	mut seq := u64(0)
	for i := 0; i < 8; i++ {
		seq = (seq << 8) | u64(view.payload[4 + i])
	}
	payload := clone_bytes(view.payload[12..])
	return Frame{
		kind:     kind
		flags:    flags
		sequence: seq
		payload:  payload
		owned:    true
	}, consumed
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
// Deep-clones cfg.endpoint and cfg.tls on construction.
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
	cfg.validate()!
	provider.validate()!
	ctx.check() or { return map_ctx_err(err) }
	if cfg.tls.mode == .verify_strict && !provider.supports_tls {
		return errors.new_literal(err_tls_required, .conflict, 'strict tls policy requires tls-capable transport provider')
	}
	mut ep_copy := Endpoint{
		scheme:      clone_str(cfg.endpoint.scheme)
		host:        clone_str(cfg.endpoint.host)
		port:        cfg.endpoint.port
		path:        clone_str(cfg.endpoint.path)
		transport:   cfg.endpoint.transport
		initialized: true
	}
	mut ep_box := &Endpoint{
		scheme:      ep_copy.scheme
		host:        ep_copy.host
		port:        ep_copy.port
		path:        ep_copy.path
		transport:   ep_copy.transport
		initialized: ep_copy.initialized
	}
	mut tls_copy := cfg.tls.clone_owned()
	tls_box := &TlsPolicy{
		...tls_copy
	}
	provider.connect_fn(provider.self, mut ctx, ep_box, tls_box) or {
		tls_copy.destroy()
		unsafe {
			free(ep_box)
			free(tls_box)
		}
		ep_copy.destroy()
		if is_terminal_tls_error(errors.code_of(err)) {
			return err
		}
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'transport provider connect failed')
	}
	unsafe {
		free(ep_box)
		free(tls_box)
	}
	mut mtx := &sync.Mutex{}
	mtx.init()
	return Connection{
		cfg:         SessionConfig{
			endpoint:  ep_copy
			tls:       tls_copy
			limits:    cfg.limits
			reconnect: cfg.reconnect
			clock:     cfg.clock
		}
		provider:    provider
		cur_state:   .connected
		mtx:         mtx
		initialized: true
	}
}

// send validates frame limits and ctx before transmitting frame through the transport provider.
// Note: local limit/context rejections leave session state unchanged; provider I/O failures are indeterminate.
pub fn (mut c Connection) send(mut ctx bctx.Context, frame Frame) !int {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized connection')
	}
	ctx.check() or { return map_ctx_err(err) }
	c.mtx.lock()
	if c.cur_state == .closed {
		c.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'connection is closed')
	}
	if c.cur_state != .connected {
		c.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'connection is not connected')
	}
	if u64(frame.payload.len) + 12 > c.cfg.limits.max_frame_bytes {
		c.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'frame exceeds max_frame_bytes')
	}
	provider := c.provider
	c.mtx.unlock()
	mut frame_box := &Frame{
		kind:     frame.kind
		flags:    frame.flags
		sequence: frame.sequence
		payload:  frame.payload
		owned:    frame.owned
	}
	defer {
		unsafe { free(frame_box) }
	}
	sent := provider.send_fn(provider.self, mut ctx, frame_box) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'transport provider send failed')
	}
	c.mtx.lock()
	c.sent_count++
	c.mtx.unlock()
	return sent
}

// receive checks ctx and enforces FrameLimits on frames returned by the transport provider.
pub fn (mut c Connection) receive(mut ctx bctx.Context) !Frame {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized connection')
	}
	ctx.check() or { return map_ctx_err(err) }
	c.mtx.lock()
	if c.cur_state == .closed {
		c.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'connection is closed')
	}
	if c.cur_state != .connected {
		c.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'connection is not connected')
	}
	provider := c.provider
	limits := c.cfg.limits
	c.mtx.unlock()
	mut frame := provider.recv_fn(provider.self, mut ctx, limits) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'transport provider receive failed')
	}
	if u64(frame.payload.len) + 12 > limits.max_frame_bytes {
		frame.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'received frame exceeds max_frame_bytes')
	}
	c.mtx.lock()
	c.recv_count++
	c.mtx.unlock()
	return frame
}

// reconnect makes one attempt to re-establish a disconnected session through the provider.
// Stop caller-managed retry on terminal TLS errors.
pub fn (mut c Connection) reconnect(mut ctx bctx.Context) ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized connection')
	}
	ctx.check() or { return map_ctx_err(err) }
	c.mtx.lock()
	if c.cur_state == .closed {
		c.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'connection is closed')
	}
	if c.cfg.reconnect.mode != .backoff {
		c.mtx.unlock()
		return errors.new_literal(err_reconnect_forbidden, .conflict, 'reconnect forbidden under ReconnectMode.never')
	}
	if c.cur_state != .disconnected {
		c.mtx.unlock()
		return errors.new_literal(err_invalid_config, .invalid_input, 'connection must be disconnected to reconnect')
	}
	c.cur_state = .reconnecting
	provider := c.provider
	ep := &c.cfg.endpoint
	tls := &c.cfg.tls
	c.mtx.unlock()
	provider.connect_fn(provider.self, mut ctx, ep, tls) or {
		c.mtx.lock()
		if c.cur_state == .reconnecting {
			c.cur_state = .disconnected
		}
		c.mtx.unlock()
		if is_terminal_tls_error(errors.code_of(err)) {
			return err
		}
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'transport provider reconnect failed')
	}
	c.mtx.lock()
	if c.cur_state == .closed {
		c.mtx.unlock()
		provider.close_fn(provider.self) or { errors.destroy_error(err) }
		return errors.new_literal(err_closed, .closed, 'connection is closed')
	}
	if c.cur_state == .reconnecting {
		c.cur_state = .connected
	}
	c.mtx.unlock()
}

// next_reconnect_delay_ns computes deterministic reconnect backoff via tasks.resilience.
// Fails closed with err_reconnect_forbidden when ReconnectMode is .never.
pub fn (mut c Connection) next_reconnect_delay_ns(attempt int, rng_state u64) !(u64, u64) {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized connection')
	}
	c.mtx.lock()
	mode := c.cfg.reconnect.mode
	retry := c.cfg.reconnect.retry
	c.mtx.unlock()
	if mode != .backoff {
		return errors.new_literal(err_reconnect_forbidden, .conflict, 'reconnect forbidden under ReconnectMode.never')
	}
	return resilience.compute_backoff_ns(retry, attempt, rng_state) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid reconnect attempt or policy')
	}
}

// state returns the current SessionState of c under lock.
pub fn (mut c Connection) state() SessionState {
	if !c.initialized || c.mtx == unsafe { nil } {
		return .unset
	}
	c.mtx.lock()
	st := c.cur_state
	c.mtx.unlock()
	return st
}

// frames_sent returns the total frames successfully sent on c under lock.
pub fn (mut c Connection) frames_sent() u64 {
	if !c.initialized || c.mtx == unsafe { nil } {
		return 0
	}
	c.mtx.lock()
	cnt := c.sent_count
	c.mtx.unlock()
	return cnt
}

// frames_received returns the total frames successfully received on c under lock.
pub fn (mut c Connection) frames_received() u64 {
	if !c.initialized || c.mtx == unsafe { nil } {
		return 0
	}
	c.mtx.lock()
	cnt := c.recv_count
	c.mtx.unlock()
	return cnt
}

// close transitions c to .closed and invokes provider.close_fn once.
pub fn (mut c Connection) close() ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized connection')
	}
	c.mtx.lock()
	if c.cur_state == .closed {
		c.mtx.unlock()
		return
	}
	c.cur_state = .closed
	provider := c.provider
	c.mtx.unlock()
	provider.close_fn(provider.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'transport provider close failed')
	}
}

// destroy releases owned Connection state and mutex idempotently under -gc none.
pub fn (mut c Connection) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	c.cfg.endpoint.destroy()
	c.cfg.tls.destroy()
	if c.mtx != unsafe { nil } {
		c.mtx.destroy()
		unsafe { free(c.mtx) }
		c.mtx = unsafe { nil }
	}
	c = Connection{}
}
