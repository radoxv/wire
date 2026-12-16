// Module coap implements an RFC 7252 Constrained Application Protocol binary
// packet codec, RFC 7641 §3.4 24-bit Observe ordering (fixed 128s rule) and
// representation freshness tracking, and a DTLS-gated CoAP client adapter over
// CoapTransportRef (V6 surface: net.coap).
module coap

import base.context as bctx
import base.errors
import observe
import sync
import wire

// RFC 7252 protocol version, hard token ceiling, and RFC 7641 §3.4 fixed 128-second ordering exception.
pub const coap_version = u8(1)
pub const max_rfc_token_bytes = 8
pub const observe_reorder_window_ns = u64(128_000_000_000)

// Standard RFC 7252 CoAP response codes (class.detail encoded as (class<<5)|detail).
pub const code_created = u8(0x41)
pub const code_deleted = u8(0x42)
pub const code_valid = u8(0x43)
pub const code_changed = u8(0x44)
pub const code_content = u8(0x45)
pub const code_bad_request = u8(0x80)
pub const code_unauthorized = u8(0x81)
pub const code_not_found = u8(0x84)
pub const code_method_not_allowed = u8(0x85)
pub const code_entity_too_large = u8(0x8d)
pub const code_internal_error = u8(0xa0)
pub const code_service_unavailable = u8(0xa3)

// Disjoint stable error codes for module wire.coap (130500..130599).
pub const err_invalid_config = 130501
pub const err_uninitialized = 130502
pub const err_malformed_packet = 130503
pub const err_invalid_token = 130504
pub const err_limit_exceeded = 130505
pub const err_buffer_too_small = 130506
pub const err_security_required = 130507
pub const err_stale_observe = 130508
pub const err_canceled = 130509
pub const err_deadline_exceeded = 130510
pub const err_provider_failed = 130511

// MessageType enumerates RFC 7252 CoAP message types. Zero value .unset fails closed.
pub enum MessageType {
	unset
	confirmable
	non_confirmable
	acknowledgement
	reset
}

// ObserveAction selects RFC 7641 Observe option behavior on a CoAP Request.
// Zero value .unset fails closed.
pub enum ObserveAction {
	unset
	none_observe
	register
	deregister
}

// SecurityTransportPolicy selects mandatory DTLS vs explicit plaintext opt-in for coap://.
// Zero value .unset fails closed; coaps:// always requires strict DTLS regardless of this policy.
pub enum SecurityTransportPolicy {
	unset
	require_dtls
	allow_insecure_coap
}

// MethodCode enumerates RFC 7252 CoAP request methods. Zero value .unset fails closed.
pub enum MethodCode {
	unset
	get
	post
	put
	delete
}

// wire_code returns the RFC 7252 8-bit method code (0.01..0.04) or 0 for .unset.
pub fn (m MethodCode) wire_code() u8 {
	return match m {
		.unset { u8(0) }
		.get { u8(1) }
		.post { u8(2) }
		.put { u8(3) }
		.delete { u8(4) }
	}
}

// CoapLimits caps token length, option count/length, and payload bytes prior to decode allocation.
// Zero value CoapLimits{} fails closed.
pub struct CoapLimits {
pub:
	max_payload_bytes int
	max_options       int
	max_option_bytes  int
	max_token_bytes   int
}

// validate enforces positive bounds and RFC 7252 max_token_bytes <= 8.
pub fn (l CoapLimits) validate() ! {
	if l.max_payload_bytes <= 0 || l.max_options <= 0 || l.max_option_bytes <= 0
		|| l.max_token_bytes < 0 || l.max_token_bytes > max_rfc_token_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid coap limits')
	}
}

// CoapOption represents one CoAP option (option number and raw value bytes).
// Call destroy() on owned CoapOptions under -gc none.
pub struct CoapOption {
pub:
	number u16
	value  []u8
mut:
	owned bool
}

// destroy releases owned value bytes idempotently under -gc none.
pub fn (mut o CoapOption) destroy() {
	if !o.owned {
		return
	}
	unsafe {
		if o.value.len > 0 || o.value.data != nil {
			o.value.free()
		}
	}
	o.owned = false
}

// Packet is a decoded or constructed RFC 7252 CoAP wire packet.
// Call destroy() on owned Packets under -gc none.
pub struct Packet {
pub:
	msg_type   MessageType
	code       u8
	message_id u16
	token      []u8
	options    []CoapOption
	payload    []u8
mut:
	owned bool
}

// destroy releases owned token, options, and payload idempotently under -gc none.
pub fn (mut p Packet) destroy() {
	if !p.owned {
		return
	}
	unsafe {
		if p.token.len > 0 || p.token.data != nil {
			p.token.free()
		}
		for i := 0; i < p.options.len; i++ {
			p.options[i].destroy()
		}
		if p.options.len > 0 || p.options.data != nil {
			p.options.free()
		}
		if p.payload.len > 0 || p.payload.data != nil {
			p.payload.free()
		}
	}
	p.owned = false
}

fn msg_type_to_wire(t MessageType) !u8 {
	return match t {
		.confirmable { u8(0) }
		.non_confirmable { u8(1) }
		.acknowledgement { u8(2) }
		.reset { u8(3) }
		.unset {
			errors.new_literal(err_malformed_packet, .corrupt, 'coap message type must not be unset')
		}
	}
}

fn msg_type_from_wire(bits u8) MessageType {
	return match bits {
		0 { .confirmable }
		1 { .non_confirmable }
		2 { .acknowledgement }
		else { .reset }
	}
}

fn clone_bytes(src []u8) []u8 {
	if src.len == 0 {
		return []u8{}
	}
	mut out := []u8{len: src.len}
	for i := 0; i < src.len; i++ {
		out[i] = src[i]
	}
	return out
}

fn bytes_equal(a []u8, b []u8) bool {
	if a.len != b.len {
		return false
	}
	for i := 0; i < a.len; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// encode_packet_into serializes pkt into RFC 7252 wire bytes inside dst.
// Checks all limits and dst.len before writing any byte (error-atomic).
pub fn encode_packet_into(pkt &Packet, mut dst []u8, limits CoapLimits) !int {
	limits.validate()!
	if pkt == unsafe { nil } {
		return errors.new_literal(err_malformed_packet, .corrupt, 'nil coap packet')
	}
	type_bits := msg_type_to_wire(pkt.msg_type)!
	if pkt.code == 0
		&& (pkt.token.len != 0 || pkt.options.len != 0 || pkt.payload.len != 0) {
		return errors.new_literal(err_malformed_packet, .corrupt, 'rfc 7252 empty message must have no token, options, or payload')
	}
	if pkt.token.len > limits.max_token_bytes || pkt.token.len > max_rfc_token_bytes {
		return errors.new_literal(err_invalid_token, .invalid_input, 'coap token exceeds max_token_bytes')
	}
	if pkt.options.len > limits.max_options {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap options count exceeds limit')
	}
	if pkt.payload.len > limits.max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap payload exceeds limit')
	}
	mut total := 4 + pkt.token.len
	mut prev_num := u16(0)
	for i := 0; i < pkt.options.len; i++ {
		opt := pkt.options[i]
		if i > 0 && opt.number < prev_num {
			return errors.new_literal(err_malformed_packet, .corrupt, 'coap options must be in non-decreasing order')
		}
		if opt.value.len > limits.max_option_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap option value exceeds limit')
		}
		if opt.value.len > 65804 {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap option value exceeds rfc 7252 extended length')
		}
		delta := int(opt.number) - int(prev_num)
		prev_num = opt.number
		ext_delta := if delta < 13 {
			0
		} else if delta < 269 {
			1
		} else {
			2
		}
		ext_len := if opt.value.len < 13 {
			0
		} else if opt.value.len < 269 {
			1
		} else {
			2
		}
		total += 1 + ext_delta + ext_len + opt.value.len
	}
	if pkt.payload.len > 0 {
		total += 1 + pkt.payload.len
	}
	if dst.len < total {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for coap packet')
	}

	dst[0] = (coap_version << 6) | (type_bits << 4) | u8(pkt.token.len & 0x0f)
	dst[1] = pkt.code
	dst[2] = u8(pkt.message_id >> 8)
	dst[3] = u8(pkt.message_id & 0xff)
	mut pos := 4
	for i := 0; i < pkt.token.len; i++ {
		dst[pos] = pkt.token[i]
		pos++
	}
	prev_num = 0
	for i := 0; i < pkt.options.len; i++ {
		opt := pkt.options[i]
		delta := int(opt.number) - int(prev_num)
		prev_num = opt.number
		vlen := opt.value.len
		d_nib := if delta < 13 {
			u8(delta)
		} else if delta < 269 {
			u8(13)
		} else {
			u8(14)
		}
		l_nib := if vlen < 13 {
			u8(vlen)
		} else if vlen < 269 {
			u8(13)
		} else {
			u8(14)
		}
		dst[pos] = (d_nib << 4) | l_nib
		pos++
		if delta >= 13 && delta < 269 {
			dst[pos] = u8(delta - 13)
			pos++
		} else if delta >= 269 {
			ed := delta - 269
			dst[pos] = u8(ed >> 8)
			dst[pos + 1] = u8(ed & 0xff)
			pos += 2
		}
		if vlen >= 13 && vlen < 269 {
			dst[pos] = u8(vlen - 13)
			pos++
		} else if vlen >= 269 {
			el := vlen - 269
			dst[pos] = u8(el >> 8)
			dst[pos + 1] = u8(el & 0xff)
			pos += 2
		}
		for j := 0; j < vlen; j++ {
			dst[pos] = opt.value[j]
			pos++
		}
	}
	if pkt.payload.len > 0 {
		dst[pos] = u8(0xff)
		pos++
		for i := 0; i < pkt.payload.len; i++ {
			dst[pos] = pkt.payload[i]
			pos++
		}
	}
	return pos
}

// decode_packet parses an RFC 7252 binary packet validating header, TKL, options, and limits before allocation.
pub fn decode_packet(src []u8, limits CoapLimits) !Packet {
	limits.validate()!
	if src.len < 4 {
		return errors.new_literal(err_malformed_packet, .corrupt, 'truncated coap header')
	}
	ver := (src[0] >> 6) & 0x03
	if ver != coap_version {
		return errors.new_literal(err_malformed_packet, .corrupt, 'unsupported coap version')
	}
	msg_type := msg_type_from_wire((src[0] >> 4) & 0x03)
	tkl := int(src[0] & 0x0f)
	if tkl > max_rfc_token_bytes {
		return errors.new_literal(err_malformed_packet, .corrupt, 'coap tkl exceeds 8')
	}
	if tkl > limits.max_token_bytes {
		return errors.new_literal(err_invalid_token, .invalid_input, 'coap token exceeds max_token_bytes')
	}
	if src.len - 4 < tkl {
		return errors.new_literal(err_malformed_packet, .corrupt, 'truncated coap token')
	}
	code := src[1]
	message_id := (u16(src[2]) << 8) | u16(src[3])
	if code == 0 && (tkl != 0 || src.len != 4) {
		return errors.new_literal(err_malformed_packet, .corrupt, 'rfc 7252 empty message must have tkl=0 and no options or payload')
	}

	// Pass 1: validate every option, payload marker, and limit before allocating.
	mut pos := 4 + tkl
	mut opt_count := 0
	mut cur_num := u32(0)
	mut has_payload := false
	mut payload_start := src.len
	for pos < src.len {
		b := src[pos]
		if b == u8(0xff) {
			pos++
			if pos >= src.len {
				return errors.new_literal(err_malformed_packet, .corrupt, 'bare coap payload marker without payload')
			}
			has_payload = true
			payload_start = pos
			if (src.len - payload_start) > limits.max_payload_bytes {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap payload exceeds limit')
			}
			break
		}
		d_nib := int((b >> 4) & 0x0f)
		l_nib := int(b & 0x0f)
		if d_nib == 15 || l_nib == 15 {
			return errors.new_literal(err_malformed_packet, .corrupt, 'reserved coap option nibble 15')
		}
		pos++
		mut delta := d_nib
		if d_nib == 13 {
			if pos >= src.len {
				return errors.new_literal(err_malformed_packet, .corrupt, 'truncated coap option extended delta')
			}
			delta = 13 + int(src[pos])
			pos++
		} else if d_nib == 14 {
			if pos + 1 >= src.len {
				return errors.new_literal(err_malformed_packet, .corrupt, 'truncated coap option 16-bit delta')
			}
			delta = 269 + (int(src[pos]) << 8) + int(src[pos + 1])
			pos += 2
		}
		cur_num += u32(delta)
		if cur_num > u32(0xffff) {
			return errors.new_literal(err_malformed_packet, .corrupt, 'coap option number overflow')
		}
		mut opt_len := l_nib
		if l_nib == 13 {
			if pos >= src.len {
				return errors.new_literal(err_malformed_packet, .corrupt, 'truncated coap option extended length')
			}
			opt_len = 13 + int(src[pos])
			pos++
		} else if l_nib == 14 {
			if pos + 1 >= src.len {
				return errors.new_literal(err_malformed_packet, .corrupt, 'truncated coap option 16-bit length')
			}
			opt_len = 269 + (int(src[pos]) << 8) + int(src[pos + 1])
			pos += 2
		}
		opt_count++
		if opt_count > limits.max_options {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap options count exceeds limit')
		}
		if opt_len > limits.max_option_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap option value exceeds limit')
		}
		if opt_len > src.len - pos {
			return errors.new_literal(err_malformed_packet, .corrupt, 'truncated coap option value')
		}
		pos += opt_len
	}

	// Pass 2: allocate owned Packet, CoapOptions, token, and payload.
	token := clone_bytes(src[4..4 + tkl])
	mut options := if opt_count == 0 { []CoapOption{} } else { []CoapOption{len: opt_count} }
	pos = 4 + tkl
	cur_num = 0
	for idx := 0; idx < opt_count; idx++ {
		b := src[pos]
		d_nib := int((b >> 4) & 0x0f)
		l_nib := int(b & 0x0f)
		pos++
		mut delta := d_nib
		if d_nib == 13 {
			delta = 13 + int(src[pos])
			pos++
		} else if d_nib == 14 {
			delta = 269 + (int(src[pos]) << 8) + int(src[pos + 1])
			pos += 2
		}
		cur_num += u32(delta)
		mut opt_len := l_nib
		if l_nib == 13 {
			opt_len = 13 + int(src[pos])
			pos++
		} else if l_nib == 14 {
			opt_len = 269 + (int(src[pos]) << 8) + int(src[pos + 1])
			pos += 2
		}
		val := clone_bytes(src[pos..pos + opt_len])
		options[idx] = CoapOption{
			number: u16(cur_num)
			value:  val
			owned:  true
		}
		pos += opt_len
	}
	payload := if has_payload { clone_bytes(src[payload_start..]) } else { []u8{} }
	return Packet{
		msg_type:   msg_type
		code:       code
		message_id: message_id
		token:      token
		options:    options
		payload:    payload
		owned:      true
	}
}

// ObserveState tracks the last accepted RFC 7641 24-bit observe sequence and monotonic timestamp.
pub struct ObserveState {
pub:
	last_seq     u32
	last_mono_ns u64
	has_value    bool
}

// is_newer_observe_seq implements the exact RFC 7641 §3.4 24-bit modular ordering rule
// with the fixed strictly-greater-than 128s (observe_reorder_window_ns) timestamp exception.
pub fn is_newer_observe_seq(prev_seq u32, prev_mono_ns u64, next_seq u32, next_mono_ns u64) bool {
	if next_mono_ns < prev_mono_ns {
		return false
	}
	if (next_mono_ns - prev_mono_ns) > observe_reorder_window_ns {
		return true
	}
	v1 := prev_seq & u32(0x00ffffff)
	v2 := next_seq & u32(0x00ffffff)
	return (v1 < v2 && (v2 - v1) < u32(1 << 23))
		|| (v1 > v2 && (v1 - v2) > u32(1 << 23))
}

// is_representation_fresh reports whether an observed representation is still within max_age_ns.
pub fn is_representation_fresh(observed_mono_ns u64, now_mono_ns u64, max_age_ns u64) bool {
	if max_age_ns == 0 || now_mono_ns < observed_mono_ns {
		return false
	}
	return (now_mono_ns - observed_mono_ns) <= max_age_ns
}

// Request describes a CoAP client request bound to a resource URI path, options, observe action, and token.
// Call destroy() on owned Requests under -gc none.
pub struct Request {
pub:
	msg_type       MessageType
	method         MethodCode
	message_id     u16
	token          []u8
	uri_path       string
	options        []CoapOption
	observe_action ObserveAction
	payload        []u8
mut:
	owned bool
}

// destroy releases owned Request buffers idempotently under -gc none.
pub fn (mut r Request) destroy() {
	if !r.owned {
		return
	}
	unsafe {
		if r.token.len > 0 || r.token.data != nil {
			r.token.free()
		}
		if r.uri_path != '' {
			r.uri_path.free()
		}
		for i := 0; i < r.options.len; i++ {
			r.options[i].destroy()
		}
		if r.options.len > 0 || r.options.data != nil {
			r.options.free()
		}
		if r.payload.len > 0 || r.payload.data != nil {
			r.payload.free()
		}
	}
	r.owned = false
}

// Response describes a validated CoAP server response with matched token and bounded payload.
// External transports construct owned values via new_response. Call destroy() under -gc none.
pub struct Response {
pub:
	msg_type    MessageType
	code        u8
	message_id  u16
	token       []u8
	payload     []u8
	observe_seq u32
	has_observe bool
mut:
	owned bool
}

// new_response constructs an owned CoAP Response cloning token and payload bytes.
pub fn new_response(msg_type MessageType, code u8, message_id u16, token []u8, payload []u8, observe_seq u32, has_observe bool) !Response {
	if msg_type == .unset {
		return errors.new_literal(err_malformed_packet, .corrupt, 'coap response msg_type must not be unset')
	}
	if token.len > max_rfc_token_bytes {
		return errors.new_literal(err_invalid_token, .invalid_input, 'coap response token exceeds 8 bytes')
	}
	return Response{
		msg_type:    msg_type
		code:        code
		message_id:  message_id
		token:       clone_bytes(token)
		payload:     clone_bytes(payload)
		observe_seq: observe_seq & u32(0x00ffffff)
		has_observe: has_observe
		owned:       true
	}
}

// is_success reports true iff response code class is 2.xx (0x40..0x5F).
pub fn (r &Response) is_success() bool {
	return (r.code >> 5) == 2
}

// destroy releases owned Response buffers idempotently under -gc none.
pub fn (mut r Response) destroy() {
	if !r.owned {
		return
	}
	unsafe {
		if r.token.len > 0 || r.token.data != nil {
			r.token.free()
		}
		if r.payload.len > 0 || r.payload.data != nil {
			r.payload.free()
		}
	}
	r.owned = false
}

// ObserveHandle tracks RFC 7641 sequence ordering and representation freshness for one Observe token.
// Single owner; call destroy() idempotently under -gc none.
pub struct ObserveHandle {
pub:
	uri_path   string
	token      []u8
	max_age_ns u64
mut:
	state       ObserveState
	initialized bool
}

// accept_notification validates token match and RFC 7641 §3.4 ordering, updating state atomically.
pub fn (mut h ObserveHandle) accept_notification(resp &Response, now_mono_ns u64) ! {
	if !h.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'observe handle not initialized')
	}
	if resp == unsafe { nil } {
		return errors.new_literal(err_malformed_packet, .corrupt, 'nil coap response')
	}
	if !bytes_equal(h.token, resp.token) {
		return errors.new_literal(err_invalid_token, .invalid_input, 'coap observe notification token mismatch')
	}
	if !resp.has_observe {
		return errors.new_literal(err_stale_observe, .conflict, 'coap observe notification missing observe option')
	}
	if h.state.has_value
		&& !is_newer_observe_seq(h.state.last_seq, h.state.last_mono_ns, resp.observe_seq, now_mono_ns) {
		return errors.new_literal(err_stale_observe, .conflict, 'stale coap observe notification')
	}
	h.state = ObserveState{
		last_seq:     resp.observe_seq & u32(0x00ffffff)
		last_mono_ns: now_mono_ns
		has_value:    true
	}
}

// is_fresh reports whether the last accepted notification is within h.max_age_ns at now_mono_ns.
pub fn (h &ObserveHandle) is_fresh(now_mono_ns u64) bool {
	if !h.initialized || !h.state.has_value {
		return false
	}
	return is_representation_fresh(h.state.last_mono_ns, now_mono_ns, h.max_age_ns)
}

// destroy releases owned ObserveHandle strings and token idempotently under -gc none.
pub fn (mut h ObserveHandle) destroy() {
	if !h.initialized {
		return
	}
	unsafe {
		if h.uri_path != '' {
			h.uri_path.free()
		}
		if h.token.len > 0 || h.token.data != nil {
			h.token.free()
		}
	}
	h.state = ObserveState{}
	h.initialized = false
}

// CoapExchangeFn is the CoapTransportRef callback executing one CoAP request/response exchange
// bound to the configured peer endpoint and DTLS/TLS policy.
pub type CoapExchangeFn = fn (voidptr, mut bctx.Context, &wire.Endpoint, &wire.TlsPolicy, &Request, CoapLimits) !Response

// CoapTransportRef is a non-owning vtable bridging coap.Client to a UDP/DTLS stack.
// Zero value CoapTransportRef{} fails closed.
pub struct CoapTransportRef {
pub:
	self          voidptr
	exchange_fn   CoapExchangeFn = unsafe { nil }
	supports_dtls bool
	name          string
}

// validate verifies CoapTransportRef callback and name.
pub fn (t CoapTransportRef) validate() ! {
	if t.exchange_fn == unsafe { nil } || t.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid coap transport ref')
	}
}

// ClientConfig configures endpoint, DTLS policy, security transport policy, limits, observe max-age, and clock.
// Zero value ClientConfig{} fails closed.
pub struct ClientConfig {
pub:
	endpoint           wire.Endpoint
	tls                wire.TlsPolicy
	security_policy    SecurityTransportPolicy
	limits             CoapLimits
	observe_max_age_ns u64
	clock              observe.ClockRef
}

// validate checks every CoAP ClientConfig field and enforces strict DTLS on coaps:// schemes.
pub fn (c ClientConfig) validate() ! {
	c.endpoint.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid coap endpoint')
	}
	c.tls.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid coap tls policy')
	}
	c.limits.validate()!
	if c.security_policy == .unset || c.observe_max_age_ns == 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid coap security policy, observe age, or clock')
	}
	if c.endpoint.is_secure_scheme() && c.tls.mode != .verify_strict {
		return errors.new_literal(err_security_required, .conflict, 'coaps endpoint scheme always requires strict dtls verification')
	}
	if c.security_policy == .require_dtls
		&& (!c.endpoint.is_secure_scheme() || c.tls.mode != .verify_strict) {
		return errors.new_literal(err_security_required, .conflict, 'dtls security required by security_policy')
	}
}

// Client executes bounded, token-verified CoAP requests over CoapTransportRef.
// Deep-clones cfg.endpoint on construction. Single owner; call destroy() idempotently under -gc none.
pub struct Client {
mut:
	cfg         ClientConfig
	transport   CoapTransportRef
	next_msg_id u16
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

fn check_coap_ctx(ctx &bctx.Context) ! {
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
		}
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'context canceled')
		}
		return errors.new_literal(err_invalid_config, .invalid_input, 'uninitialized context')
	}
}

fn map_coap_transport_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == err_canceled || code == bctx.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'coap operation canceled')
	}
	if code == err_deadline_exceeded || code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'coap operation deadline exceeded')
	}
	if code == err_invalid_token {
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid coap token')
	}
	if code == err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap limit exceeded')
	}
	if code == err_security_required {
		return errors.new_literal(err_security_required, .conflict, 'coap security required')
	}
	if code == err_malformed_packet {
		return errors.new_literal(err_malformed_packet, .corrupt, 'malformed coap packet')
	}
	return errors.new_literal(err_provider_failed, .unavailable, 'coap transport failed')
}

fn (mut c Client) next_message_id() u16 {
	c.mtx.lock()
	defer {
		c.mtx.unlock()
	}
	if !c.initialized {
		return 0
	}
	id := c.next_msg_id
	c.next_msg_id = if c.next_msg_id == u16(0xffff) { u16(1) } else { c.next_msg_id + 1 }
	return id
}

fn try_clone_endpoint(e wire.Endpoint, mut out wire.Endpoint) bool {
	cloned := e.clone_owned() or {
		errors.destroy_error(err)
		return false
	}
	out = cloned
	return true
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

// new_client validates cfg and transport (rejecting strict DTLS when !transport.supports_dtls).
pub fn new_client(cfg ClientConfig, transport CoapTransportRef) !Client {
	cfg.validate()!
	transport.validate()!
	if cfg.tls.mode == .verify_strict && !transport.supports_dtls {
		return errors.new_literal(err_security_required, .conflict, 'coap transport does not support dtls')
	}
	mut ep := wire.Endpoint{}
	if !try_clone_endpoint(cfg.endpoint, mut ep) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to clone coap endpoint')
	}
	return Client{
		cfg:         ClientConfig{
			endpoint:           ep
			tls:                wire.TlsPolicy{
				mode:                cfg.tls.mode
				min_version:         cfg.tls.min_version
				verify_hostname:     cfg.tls.verify_hostname
				require_client_cert: cfg.tls.require_client_cert
				trust_store_id:      clone_str(cfg.tls.trust_store_id)
			}
			security_policy:    cfg.security_policy
			limits:             cfg.limits
			observe_max_age_ns: cfg.observe_max_age_ns
			clock:              cfg.clock
		}
		transport:   transport
		next_msg_id: 1
		mtx:         sync.new_mutex()
		initialized: true
	}
}

fn call_coap_exchange(t CoapTransportRef, mut ctx bctx.Context, ep &wire.Endpoint, tls &wire.TlsPolicy, req Request, limits CoapLimits, mut out Response) ?IError {
	resp := t.exchange_fn(t.self, mut ctx, ep, tls, &req, limits) or { return err }
	out = resp
	return none
}

fn (mut c Client) send_fields(mut ctx bctx.Context, msg_type MessageType, method MethodCode, message_id u16, token []u8, uri_path string, options []CoapOption, observe_action ObserveAction, payload []u8) !Response {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'coap client not initialized')
	}
	check_coap_ctx(&ctx)!
	if msg_type == .unset || method == .unset || observe_action == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid coap request')
	}
	c.mtx.lock()
	if !c.initialized {
		c.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'coap client not initialized')
	}
	tr := c.transport
	limits := c.cfg.limits
	c.mtx.unlock()
	if token.len > limits.max_token_bytes || token.len > max_rfc_token_bytes {
		return errors.new_literal(err_invalid_token, .invalid_input, 'coap request token exceeds limit')
	}
	if options.len > limits.max_options {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap request options exceed limit')
	}
	for i := 0; i < options.len; i++ {
		if options[i].value.len > limits.max_option_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap request option value exceeds limit')
		}
	}
	if payload.len > limits.max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap request payload exceeds limit')
	}
	req := Request{
		msg_type:       msg_type
		method:         method
		message_id:     message_id
		token:          token
		uri_path:       uri_path
		options:        options
		observe_action: observe_action
		payload:        payload
	}
	mut resp := Response{}
	if ex_err := call_coap_exchange(tr, mut ctx, &c.cfg.endpoint, &c.cfg.tls, req, limits, mut resp) {
		return map_coap_transport_err(ex_err)
	}
	if resp.msg_type == .unset {
		resp.destroy()
		return errors.new_literal(err_malformed_packet, .corrupt, 'coap response msg_type must not be unset')
	}
	if !bytes_equal(token, resp.token) {
		resp.destroy()
		return errors.new_literal(err_invalid_token, .invalid_input, 'coap response token mismatch')
	}
	if resp.payload.len > limits.max_payload_bytes {
		resp.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'coap response payload exceeds limit')
	}
	return resp
}

// send validates ctx and req, delegates to transport, and verifies response token and payload bounds.
pub fn (mut c Client) send(mut ctx bctx.Context, req &Request) !Response {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'coap client not initialized')
	}
	check_coap_ctx(&ctx)!
	if req == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid coap request')
	}
	return c.send_fields(mut ctx, req.msg_type, req.method, req.message_id, req.token,
		req.uri_path, req.options, req.observe_action, req.payload)
}

// get issues a confirmable CoAP GET request (observe_action: .none_observe) to uri_path with token.
pub fn (mut c Client) get(mut ctx bctx.Context, uri_path string, token []u8) !Response {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'coap client not initialized')
	}
	check_coap_ctx(&ctx)!
	if uri_path == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'coap uri_path must not be empty')
	}
	if token.len > c.cfg.limits.max_token_bytes || token.len > max_rfc_token_bytes {
		return errors.new_literal(err_invalid_token, .invalid_input, 'coap request token exceeds limit')
	}
	msg_id := c.next_message_id()
	return c.send_fields(mut ctx, .confirmable, .get, msg_id, token, uri_path, []CoapOption{},
		.none_observe, []u8{})
}

fn build_observe_handle(uri_path string, token []u8, max_age_ns u64, clock observe.ClockRef, resp_ok bool, resp_has_observe bool, resp_observe_seq u32) !ObserveHandle {
	if !resp_ok {
		return errors.new_literal(err_provider_failed, .unavailable, 'coap observe registration rejected')
	}
	now_ns := clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'coap clock failed')
	}
	mut state := ObserveState{}
	if resp_has_observe {
		state = ObserveState{
			last_seq:     resp_observe_seq & u32(0x00ffffff)
			last_mono_ns: now_ns
			has_value:    true
		}
	}
	return ObserveHandle{
		uri_path:    uri_path.clone()
		token:       clone_bytes(token)
		max_age_ns:  max_age_ns
		state:       state
		initialized: true
	}
}

// observe registers an RFC 7641 Observe relationship (observe_action: .register) on uri_path.
pub fn (mut c Client) observe(mut ctx bctx.Context, uri_path string, token []u8) !ObserveHandle {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'coap client not initialized')
	}
	check_coap_ctx(&ctx)!
	if uri_path == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'coap uri_path must not be empty')
	}
	if token.len > c.cfg.limits.max_token_bytes || token.len > max_rfc_token_bytes {
		return errors.new_literal(err_invalid_token, .invalid_input, 'coap request token exceeds limit')
	}
	msg_id := c.next_message_id()
	mut resp := c.send_fields(mut ctx, .confirmable, .get, msg_id, token, uri_path,
		[]CoapOption{}, .register, []u8{})!
	resp_ok := resp.is_success()
	resp_has_obs := resp.has_observe
	resp_obs_seq := resp.observe_seq
	resp.destroy()
	return build_observe_handle(uri_path, token, c.cfg.observe_max_age_ns, c.cfg.clock,
		resp_ok, resp_has_obs, resp_obs_seq)
}

// cancel_observe sends an RFC 7641 deregistration (observe_action: .deregister) for h.
pub fn (mut c Client) cancel_observe(mut ctx bctx.Context, mut h ObserveHandle) ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'coap client not initialized')
	}
	check_coap_ctx(&ctx)!
	if !h.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'observe handle not initialized')
	}
	msg_id := c.next_message_id()
	mut resp := c.send_fields(mut ctx, .confirmable, .get, msg_id, h.token, h.uri_path,
		[]CoapOption{}, .deregister, []u8{})!
	resp.destroy()
	h.destroy()
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	c.cfg.endpoint.destroy()
	free_str_only(c.cfg.tls.trust_store_id)
	if c.mtx != unsafe { nil } {
		c.mtx.destroy()
		unsafe {
			free(c.mtx)
		}
		c.mtx = unsafe { nil }
	}
}
