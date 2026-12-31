// Module http provides explicit-policy HTTP request/response types, strict
// RFC 9110/9112 header validation, anti-downgrade redirect and idempotency-guarded
// retry client adapters, bounded body streaming, and concurrency-bounded server
// dispatch with graceful shutdown (V6 surface: http).
module http

import base.context as bctx
import base.errors
import observe
import sync
import tasks.resilience
import time
import wire

// Disjoint stable error codes for module wire.http (130100..130199).
pub const err_invalid_config = 130101
pub const err_uninitialized = 130102
pub const err_invalid_header = 130103
pub const err_invalid_method = 130104
pub const err_limit_exceeded = 130105
pub const err_redirect_forbidden = 130106
pub const err_too_many_redirects = 130107
pub const err_non_idempotent_retry = 130108
pub const err_tls_required = 130109
pub const err_canceled = 130110
pub const err_deadline_exceeded = 130111
pub const err_server_overloaded = 130112
pub const err_server_shutting_down = 130113
pub const err_route_not_found = 130114
pub const err_route_conflict = 130115
pub const err_buffer_too_small = 130116
pub const err_out_of_bounds = 130117
pub const err_provider_failed = 130118
pub const err_peer_verification_failed = 130119
pub const err_trust_store_unavailable = 130120
pub const err_tls_requirement_unsupported = 130121

// has_builtin_socket_server reports whether wire.http embeds its own socket server.
// Always false: raw socket/TLS I/O is delegated to HttpTransportRef / vlib adapters.
pub fn has_builtin_socket_server() bool {
	return false
}

// Method enumerates standard HTTP request methods. Zero value .unset fails closed.
pub enum Method {
	unset
	get
	head
	post
	put
	patch
	delete
	options
}

// is_idempotent reports whether m is RFC 9110 idempotent (GET, HEAD, PUT, DELETE, OPTIONS).
pub fn (m Method) is_idempotent() bool {
	return m in [.get, .head, .put, .delete, .options]
}

// name returns the canonical uppercase HTTP method token, or '' for .unset.
pub fn (m Method) name() string {
	return match m {
		.unset { '' }
		.get { 'GET' }
		.head { 'HEAD' }
		.post { 'POST' }
		.put { 'PUT' }
		.patch { 'PATCH' }
		.delete { 'DELETE' }
		.options { 'OPTIONS' }
	}
}

// parse_method parses an exact uppercase HTTP method token fail-closed.
pub fn parse_method(raw string) !Method {
	return match raw {
		'GET' { Method.get }
		'HEAD' { Method.head }
		'POST' { Method.post }
		'PUT' { Method.put }
		'PATCH' { Method.patch }
		'DELETE' { Method.delete }
		'OPTIONS' { Method.options }
		else { errors.new_literal(err_invalid_method, .invalid_input, 'invalid http method') }
	}
}

// RedirectPolicy controls client handling of 3xx redirect responses.
// Zero value .unset fails closed.
pub enum RedirectPolicy {
	unset
	forbid
	follow_same_origin
	follow_explicit_limit
}

// PlaintextPolicy controls whether plaintext http:// requests are permitted.
// Zero value .unset fails closed; https:// always requires strict TLS regardless of this policy.
pub enum PlaintextPolicy {
	unset
	forbid_plaintext
	allow_plaintext
}

// RetryMode controls client HTTP retry eligibility. Zero value .unset fails closed.
pub enum RetryMode {
	unset
	disabled
	idempotent_only
	deduplicated_key
}

// HttpLimits caps header counts/sizes, body bytes, URI bytes, and redirect hops.
// Zero value HttpLimits{} fails closed.
pub struct HttpLimits {
pub:
	max_headers      int
	max_header_bytes int
	max_body_bytes   u64
	max_uri_bytes    int
	max_redirects    int
}

// validate rejects non-positive limits fail-closed (max_redirects may be 0 only when redirects are forbidden).
pub fn (l HttpLimits) validate() ! {
	if l.max_headers <= 0 || l.max_header_bytes <= 0 || l.max_body_bytes == 0
		|| l.max_uri_bytes <= 0 || l.max_redirects < 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http limits')
	}
}

// Header represents a validated HTTP name/value pair.
// Call destroy() on owned Headers under -gc none.
pub struct Header {
pub:
	name  string
	value string
mut:
	owned bool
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

fn is_tchar(b u8) bool {
	if (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || (b >= `0` && b <= `9`) {
		return true
	}
	return b in [`!`, `#`, `$`, `%`, `&`, `'`, `*`, `+`, `-`, `.`, `^`, `_`, u8(0x60), `|`, `~`]
}

fn map_ctx_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
	}
	return errors.new_literal(err_canceled, .canceled, 'context canceled')
}

// validate enforces RFC 9110 header token syntax and rejects CR/LF/NUL/CTL injection.
pub fn (h Header) validate() ! {
	if h.name == '' {
		return errors.new_literal(err_invalid_header, .invalid_input, 'header name must not be empty')
	}
	for i := 0; i < h.name.len; i++ {
		if !is_tchar(h.name[i]) {
			return errors.new_literal(err_invalid_header, .invalid_input, 'invalid character in header name')
		}
	}
	for i := 0; i < h.value.len; i++ {
		b := h.value[i]
		if (b < 0x20 && b != 0x09) || b == 0x7f {
			return errors.new_literal(err_invalid_header, .invalid_input, 'invalid control byte in header value')
		}
	}
}

// destroy releases owned Header strings idempotently under -gc none.
pub fn (mut h Header) destroy() {
	if !h.owned {
		return
	}
	h.owned = false
	free_str_only(h.name)
	free_str_only(h.value)
	h = Header{}
}

// Request is a bounded HTTP request with strict header validation and owned body storage.
// Single owner; call destroy() idempotently under -gc none.
pub struct Request {
pub:
	method Method
	uri    string
mut:
	headers     []Header
	body        []u8
	limits      HttpLimits
	initialized bool
}

fn validate_header_set(headers []Header, limits HttpLimits) !(bool, u64) {
	if headers.len > limits.max_headers {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'headers exceed max_headers')
	}
	mut total_bytes := 0
	mut seen_cl := false
	mut cl_num := u64(0)
	mut seen_te := false
	for h in headers {
		h.validate()!
		total_bytes += h.name.len + h.value.len
		if total_bytes > limits.max_header_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'headers exceed max_header_bytes')
		}
		if ascii_eq_ci(h.name, 'Content-Length') {
			if seen_cl || seen_te {
				return errors.new_literal(err_invalid_header, .invalid_input, 'conflicting Content-Length header')
			}
			cl_num = parse_content_length(h.value)!
			seen_cl = true
		} else if ascii_eq_ci(h.name, 'Transfer-Encoding') {
			if seen_cl {
				return errors.new_literal(err_invalid_header, .invalid_input, 'conflicting Content-Length and Transfer-Encoding headers')
			}
			seen_te = true
		}
	}
	return seen_cl, cl_num
}

fn clone_headers_owned(headers []Header) []Header {
	mut out := []Header{cap: headers.len}
	unsafe { out.flags.set(.noslices) }
	for h in headers {
		out << Header{
			name:  clone_str(h.name)
			value: clone_str(h.value)
			owned: true
		}
	}
	return out
}

// new_request constructs a validated Request against limits.
pub fn new_request(method Method, uri string, limits HttpLimits) !Request {
	if method == .unset {
		return errors.new_literal(err_invalid_method, .invalid_input, 'http method must not be unset')
	}
	limits.validate()!
	if uri == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'http request uri must not be empty')
	}
	if uri.len > limits.max_uri_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'http request uri exceeds max_uri_bytes')
	}
	for i := 0; i < uri.len; i++ {
		if uri[i] <= 0x20 || uri[i] >= 0x7f {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid byte in http request uri')
		}
	}
	h_cap := if limits.max_headers < 64 { limits.max_headers } else { 64 }
	mut headers := []Header{cap: h_cap}
	unsafe { headers.flags.set(.noslices) }
	return Request{
		method:      method
		uri:         clone_str(uri)
		headers:     headers
		limits:      limits
		initialized: true
	}
}

fn parse_content_length(val string) !u64 {
	if val == '' {
		return errors.new_literal(err_invalid_header, .invalid_input, 'empty Content-Length header')
	}
	mut n := u64(0)
	max_val := ~u64(0)
	for i := 0; i < val.len; i++ {
		b := val[i]
		if b < `0` || b > `9` {
			return errors.new_literal(err_invalid_header, .invalid_input, 'invalid character in Content-Length header')
		}
		d := u64(b - `0`)
		if n > (max_val - d) / 10 {
			return errors.new_literal(err_invalid_header, .invalid_input, 'Content-Length header overflows u64')
		}
		n = n * 10 + d
	}
	return n
}

fn response_allows_bodyless_content_length(req_method Method, status_code u16) bool {
	return req_method == .head || status_code == 304 || status_code < 200 || status_code == 204
}

fn validate_and_cap_response(mut resp Response, req_method Method, limits HttpLimits) ! {
	if !resp.initialized || resp.status_code < 100 || resp.status_code > 599 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid response from provider or handler')
	}
	has_cl, cl_num := validate_header_set(resp.headers, limits)!
	if u64(resp.body.len) > limits.max_body_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'response body exceeds max_body_bytes')
	}
	bodyless_ok := response_allows_bodyless_content_length(req_method, resp.status_code)
	if !resp.has_stream {
		if has_cl && (resp.body.len > 0 || !bodyless_ok) && cl_num != u64(resp.body.len) {
			return errors.new_literal(err_invalid_header, .invalid_input, 'Content-Length does not match response body length')
		}
	} else if bodyless_ok {
		resp.has_content_length = true
		resp.content_length = 0
	} else {
		resp.has_content_length = has_cl
		resp.content_length = cl_num
		if has_cl && cl_num > limits.max_body_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'streaming response Content-Length exceeds max_body_bytes')
		}
	}
	if resp.max_body_bytes > limits.max_body_bytes {
		resp.max_body_bytes = limits.max_body_bytes
	}
}

// with_header validates and appends header (name, value) atomically.
// Rejects CR/LF/NUL, duplicate Content-Length, and Content-Length + Transfer-Encoding smuggling.
pub fn (mut r Request) with_header(name string, value string) ! {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http request')
	}
	h := Header{
		name:  name
		value: value
	}
	h.validate()!
	is_cl := ascii_eq_ci(name, 'Content-Length')
	if is_cl {
		_ := parse_content_length(value)!
	}
	if r.headers.len >= r.limits.max_headers {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'http headers exceed max_headers')
	}
	mut total_bytes := name.len + value.len
	is_te := ascii_eq_ci(name, 'Transfer-Encoding')
	for existing in r.headers {
		total_bytes += existing.name.len + existing.value.len
		if total_bytes > r.limits.max_header_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'http headers exceed max_header_bytes')
		}
		if is_cl && (ascii_eq_ci(existing.name, 'Content-Length')
			|| ascii_eq_ci(existing.name, 'Transfer-Encoding')) {
			return errors.new_literal(err_invalid_header, .invalid_input, 'conflicting Content-Length header')
		}
		if is_te && ascii_eq_ci(existing.name, 'Content-Length') {
			return errors.new_literal(err_invalid_header, .invalid_input, 'conflicting Content-Length and Transfer-Encoding headers')
		}
	}
	if total_bytes > r.limits.max_header_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'http headers exceed max_header_bytes')
	}
	r.headers << Header{
		name:  clone_str(name)
		value: clone_str(value)
		owned: true
	}
}

// set_body replaces the request body with a bounded copy of data atomically.
pub fn (mut r Request) set_body(data []u8) ! {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http request')
	}
	if u64(data.len) > r.limits.max_body_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'request body exceeds max_body_bytes')
	}
	cloned := clone_bytes(data)
	if r.body.cap > 0 {
		unsafe { r.body.free() }
	}
	r.body = cloned
}

// header_value performs case-insensitive lookup of the first matching header value.
pub fn (r &Request) header_value(name string) ?string {
	if !r.initialized {
		return none
	}
	for h in r.headers {
		if ascii_eq_ci(h.name, name) {
			return h.value
		}
	}
	return none
}

// headers_count returns the number of headers attached to r.
pub fn (r &Request) headers_count() int {
	return r.headers.len
}

// header_at returns a borrowed Header view (owned == false) at index, valid while r lives.
pub fn (r &Request) header_at(index int) !Header {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http request')
	}
	if index < 0 || index >= r.headers.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'http request header index out of bounds')
	}
	h := r.headers[index]
	return Header{
		name:  h.name
		value: h.value
		owned: false
	}
}

// body_bytes returns a borrowed view of the request body.
pub fn (r &Request) body_bytes() []u8 {
	return r.body
}

// validate checks r against limits without mutating r.
pub fn (r &Request) validate(limits HttpLimits) ! {
	limits.validate()!
	if !r.initialized || r.method == .unset || r.uri == '' {
		return errors.new_literal(err_uninitialized, .invalid_input, 'invalid or uninitialized http request')
	}
	if r.uri.len > limits.max_uri_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'http request uri exceeds max_uri_bytes')
	}
	for i := 0; i < r.uri.len; i++ {
		if r.uri[i] <= 0x20 || r.uri[i] >= 0x7f {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid byte in http request uri')
		}
	}
	has_cl, cl_num := validate_header_set(r.headers, limits)!
	if u64(r.body.len) > limits.max_body_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'request body exceeds max_body_bytes')
	}
	if has_cl && cl_num != u64(r.body.len) {
		return errors.new_literal(err_invalid_header, .invalid_input, 'Content-Length does not match request body length')
	}
}

// destroy releases owned Request storage idempotently under -gc none.
pub fn (mut r Request) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	free_str_only(r.uri)
	for mut h in r.headers {
		h.destroy()
	}
	if r.headers.cap > 0 {
		unsafe { r.headers.free() }
	}
	if r.body.cap > 0 {
		unsafe { r.body.free() }
	}
	r = Request{}
}

// BodyReadFn is a cancellable streaming body reader callback.
// Returns (bytes_written, eof); must respect ctx cancellation/deadline.
pub type BodyReadFn = fn (voidptr, mut bctx.Context, mut []u8) !(int, bool)

// BodyReaderRef is a non-owning vtable for cancellable HTTP streaming response bodies.
// Zero value BodyReaderRef{} fails closed.
pub struct BodyReaderRef {
pub:
	self    voidptr
	read_fn BodyReadFn = unsafe { nil }
}

// validate verifies that read_fn is non-nil.
pub fn (b BodyReaderRef) validate() ! {
	if b.read_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http body reader ref')
	}
}

// Response is a bounded HTTP response supporting cancellable streaming reads via read_body_into.
// Single owner; call destroy() idempotently under -gc none.
pub struct Response {
pub:
	status_code u16
mut:
	headers            []Header
	body               []u8
	stream_reader      BodyReaderRef
	has_stream         bool
	has_content_length bool
	content_length     u64
	read_offset        int
	max_body_bytes     u64
	bytes_read         u64
	initialized        bool
}

// new_response constructs a validated in-memory owned Response against limits.
pub fn new_response(status_code u16, headers []Header, body []u8, limits HttpLimits) !Response {
	limits.validate()!
	if status_code < 100 || status_code > 599 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http status code')
	}
	has_cl, cl_num := validate_header_set(headers, limits)!
	if u64(body.len) > limits.max_body_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'response body exceeds max_body_bytes')
	}
	if body.len > 0 && has_cl && cl_num != u64(body.len) {
		return errors.new_literal(err_invalid_header, .invalid_input, 'Content-Length does not match response body length')
	}
	return Response{
		status_code:        status_code
		headers:            clone_headers_owned(headers)
		body:               clone_bytes(body)
		has_content_length: has_cl
		content_length:     cl_num
		max_body_bytes:     limits.max_body_bytes
		initialized:        true
	}
}

// new_streaming_response constructs an owned Response backed by a cancellable BodyReaderRef bounded by limits.
pub fn new_streaming_response(status_code u16, headers []Header, reader BodyReaderRef, limits HttpLimits) !Response {
	limits.validate()!
	reader.validate()!
	if status_code < 100 || status_code > 599 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http status code')
	}
	has_cl, cl_num := validate_header_set(headers, limits)!
	bodyless_status := status_code == 304 || status_code < 200 || status_code == 204
	return Response{
		status_code:        status_code
		headers:            clone_headers_owned(headers)
		stream_reader:      reader
		has_stream:         true
		has_content_length: if bodyless_status { true } else { has_cl }
		content_length:     if bodyless_status { u64(0) } else { cl_num }
		max_body_bytes:     limits.max_body_bytes
		initialized:        true
	}
}

// is_redirect reports whether status_code is a standard HTTP redirect (301/302/303/307/308).
pub fn (r &Response) is_redirect() bool {
	return r.status_code in [u16(301), 302, 303, 307, 308]
}

// headers_count returns the number of response headers attached to r.
pub fn (r &Response) headers_count() int {
	return r.headers.len
}

// header_at returns a borrowed Header view (owned == false) at index, valid while r lives.
pub fn (r &Response) header_at(index int) !Header {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http response')
	}
	if index < 0 || index >= r.headers.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'http response header index out of bounds')
	}
	h := r.headers[index]
	return Header{
		name:  h.name
		value: h.value
		owned: false
	}
}

// header_value performs case-insensitive lookup of the first matching response header.
pub fn (r &Response) header_value(name string) ?string {
	if !r.initialized {
		return none
	}
	for h in r.headers {
		if ascii_eq_ci(h.name, name) {
			return h.value
		}
	}
	return none
}

// read_body_into reads up to dst.len bytes respecting ctx cancellation and max_body_bytes.
// Returns (bytes_read, eof). Pre-I/O rejections leave dst untouched; streaming reads are staged
// so limit overflow does not corrupt dst.
pub fn (mut r Response) read_body_into(mut ctx bctx.Context, mut dst []u8) !(int, bool) {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http response')
	}
	ctx.check() or { return map_ctx_err(err) }
	if dst.len == 0 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer must not be empty')
	}
	if !r.has_stream {
		if r.read_offset >= r.body.len {
			return 0, true
		}
		avail := r.body.len - r.read_offset
		to_copy := if avail < dst.len { avail } else { dst.len }
		if r.bytes_read > r.max_body_bytes || u64(to_copy) > r.max_body_bytes - r.bytes_read {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'response body exceeds max_body_bytes')
		}
		unsafe { vmemcpy(dst.data, &r.body[r.read_offset], to_copy) }
		r.read_offset += to_copy
		r.bytes_read += u64(to_copy)
		eof := r.read_offset >= r.body.len
		return to_copy, eof
	}
	remaining_limit := if r.max_body_bytes > r.bytes_read {
		r.max_body_bytes - r.bytes_read
	} else {
		u64(0)
	}
	remaining_cl := if r.has_content_length {
		if r.content_length > r.bytes_read {
			r.content_length - r.bytes_read
		} else {
			u64(0)
		}
	} else {
		max_u64
	}
	effective_rem := if remaining_limit < remaining_cl { remaining_limit } else { remaining_cl }
	probe_cap := if effective_rem == max_u64 { max_u64 } else { effective_rem + 1 }
	stage_len := if u64(dst.len) < probe_cap { dst.len } else { int(probe_cap) }
	// vlint:allow(mem-into-direct-alloc): Preserve the variable-sized read/probe while keeping provider errors and length violations from changing dst.
	mut scratch := []u8{len: stage_len}
	defer {
		if scratch.cap > 0 {
			unsafe { scratch.free() }
		}
	}
	n, eof := r.stream_reader.read_fn(r.stream_reader.self, mut ctx, mut scratch) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'stream read canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'stream read deadline exceeded')
		}
		return errors.new_literal(err_provider_failed, .unavailable, 'body stream reader failed')
	}
	if n < 0 || n > stage_len {
		return errors.new_literal(err_provider_failed, .unavailable, 'body stream reader returned invalid byte count')
	}
	if u64(n) > remaining_limit {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'streaming response body exceeds max_body_bytes')
	}
	if r.has_content_length {
		if u64(n) > remaining_cl {
			return errors.new_literal(err_invalid_header, .invalid_input, 'streaming response body exceeds declared Content-Length')
		}
		if eof && (r.bytes_read + u64(n)) != r.content_length {
			return errors.new_literal(err_invalid_header, .invalid_input, 'streaming response ended before declared Content-Length')
		}
	}
	if n > 0 {
		unsafe { vmemcpy(dst.data, scratch.data, n) }
		r.bytes_read += u64(n)
	}
	return n, eof
}

// body_bytes_read returns cumulative body bytes read from r.
pub fn (r &Response) body_bytes_read() u64 {
	return r.bytes_read
}

// destroy releases owned Response storage idempotently under -gc none.
pub fn (mut r Response) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	for mut h in r.headers {
		h.destroy()
	}
	if r.headers.cap > 0 {
		unsafe { r.headers.free() }
	}
	if r.body.cap > 0 {
		unsafe { r.body.free() }
	}
	r = Response{}
}

// MiddlewareFn inspects or transforms an outbound Request before transport dispatch.
// user_data is placed last per V6 Design Standard 0.2.
pub type MiddlewareFn = fn (mut bctx.Context, mut Request, voidptr) !

// RoundTripFn is the HttpTransportRef callback executing a single HTTP hop.
pub type RoundTripFn = fn (voidptr, mut bctx.Context, &Request, &wire.TlsPolicy, HttpLimits) !Response

// HttpTransportRef is a non-owning vtable bridging http.Client to a concrete HTTP transport.
// Zero value HttpTransportRef{} fails closed.
pub struct HttpTransportRef {
pub:
	self          voidptr
	round_trip_fn RoundTripFn = unsafe { nil }
	supports_tls  bool
	name          string
}

// validate verifies round_trip_fn and provider name.
pub fn (t HttpTransportRef) validate() ! {
	if t.round_trip_fn == unsafe { nil } || t.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http transport ref')
	}
}

// ClientConfig defines explicit limits, TLS, redirect, retry, plaintext, and middleware policies.
// Zero value ClientConfig{} fails closed.
pub struct ClientConfig {
pub:
	limits          HttpLimits
	tls             wire.TlsPolicy
	redirect_policy RedirectPolicy
	retry_mode      RetryMode
	retry_policy    resilience.RetryPolicy
	plaintext       PlaintextPolicy
	max_middlewares int
	clock           observe.ClockRef
}

// validate checks every policy fail-closed and maps errors strictly into wire.http codes.
pub fn (c ClientConfig) validate() ! {
	c.limits.validate()!
	c.tls.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http tls policy')
	}
	if c.redirect_policy == .unset || c.retry_mode == .unset || c.plaintext == .unset
		|| c.max_middlewares < 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http client config')
	}
	if c.plaintext == .forbid_plaintext && c.tls.mode != .verify_strict {
		return errors.new_literal(err_tls_required, .conflict, 'strict tls verification required when plaintext http is forbidden')
	}
	if c.redirect_policy != .forbid && c.limits.max_redirects <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'redirect following requires max_redirects > 0')
	}
	if c.retry_mode != .disabled {
		resilience.validate_retry_policy(c.retry_policy) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http retry policy')
		}
		if c.retry_mode == .idempotent_only && c.retry_policy.idempotency != .idempotent_only {
			return errors.new_literal(err_invalid_config, .invalid_input, 'retry_mode idempotent_only requires matching retry_policy.idempotency')
		}
		if c.retry_mode == .deduplicated_key && c.retry_policy.idempotency != .deduplicated_key {
			return errors.new_literal(err_invalid_config, .invalid_input, 'retry_mode deduplicated_key requires matching retry_policy.idempotency')
		}
	}
}

struct MiddlewareEntry {
	func      MiddlewareFn = unsafe { nil }
	user_data voidptr
}

// Client executes policy-checked HTTP requests over HttpTransportRef.
// Single owner; call destroy() idempotently under -gc none.
pub struct Client {
mut:
	cfg         ClientConfig
	transport   HttpTransportRef
	middlewares []MiddlewareEntry
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

fn clone_request_heap(req &Request, limits HttpLimits) !&Request {
	mut cloned := new_request(req.method, req.uri, limits)!
	mut ok := false
	defer {
		if !ok {
			cloned.destroy()
		}
	}
	for h in req.headers {
		cloned.with_header(h.name, h.value)!
	}
	if req.body.len > 0 {
		cloned.set_body(req.body)!
	}
	ok = true
	return &Request{
		method:      cloned.method
		uri:         cloned.uri
		headers:     cloned.headers
		body:        cloned.body
		limits:      cloned.limits
		initialized: cloned.initialized
	}
}

fn free_work_req(mut work_req &Request) {
	work_req.destroy()
	unsafe { free(work_req) }
}

fn strip_cross_origin_headers(mut req Request) {
	for i := req.headers.len - 1; i >= 0; i-- {
		name := req.headers[i].name
		if ascii_eq_ci(name, 'Authorization') || ascii_eq_ci(name, 'Cookie')
			|| ascii_eq_ci(name, 'Proxy-Authorization')
			|| ascii_eq_ci(name, 'Idempotency-Key') {
			mut h := req.headers[i]
			h.destroy()
			req.headers.delete(i)
		}
	}
}

fn strip_303_headers(mut req Request) {
	for i := req.headers.len - 1; i >= 0; i-- {
		name := req.headers[i].name
		if ascii_eq_ci(name, 'Content-Length') || ascii_eq_ci(name, 'Content-Type')
			|| ascii_eq_ci(name, 'Transfer-Encoding') || ascii_eq_ci(name, 'Content-Encoding')
			|| ascii_eq_ci(name, 'Content-Language') || ascii_eq_ci(name, 'Content-Location')
			|| ascii_eq_ci(name, 'Trailer') {
			mut h := req.headers[i]
			h.destroy()
			req.headers.delete(i)
		}
	}
}

fn is_retryable_status(status u16) bool {
	return status in [u16(429), 502, 503, 504]
}

fn terminal_round_trip_error(code int) ?IError {
	match code {
		bctx.err_canceled { return errors.new_literal(err_canceled, .canceled, 'request canceled') }
		bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'request deadline exceeded')
		}
		wire.err_peer_verification_failed, err_peer_verification_failed {
			return errors.new_literal(err_peer_verification_failed, .conflict, 'tls peer verification failed')
		}
		wire.err_trust_store_unavailable, err_trust_store_unavailable {
			return errors.new_literal(err_trust_store_unavailable, .invalid_input, 'tls trust store unavailable')
		}
		wire.err_tls_requirement_unsupported, err_tls_requirement_unsupported {
			return errors.new_literal(err_tls_requirement_unsupported, .unsupported, 'tls requirement unsupported')
		}
		else { return none }
	}
}

// new_client validates cfg and transport before constructing an HTTP Client.
pub fn new_client(cfg ClientConfig, transport HttpTransportRef) !Client {
	cfg.validate()!
	transport.validate()!
	mut mtx := &sync.Mutex{}
	mtx.init()
	mw_cap := if cfg.max_middlewares < 16 { cfg.max_middlewares } else { 16 }
	mut mws := []MiddlewareEntry{cap: mw_cap}
	unsafe { mws.flags.set(.noslices) }
	return Client{
		cfg:         ClientConfig{
			limits:          cfg.limits
			tls:             cfg.tls.clone_owned()
			redirect_policy: cfg.redirect_policy
			retry_mode:      cfg.retry_mode
			retry_policy:    cfg.retry_policy
			plaintext:       cfg.plaintext
			max_middlewares: cfg.max_middlewares
			clock:           cfg.clock
		}
		transport:   HttpTransportRef{
			self:          transport.self
			round_trip_fn: transport.round_trip_fn
			supports_tls:  transport.supports_tls
			name:          clone_str(transport.name)
		}
		middlewares: mws
		mtx:         mtx
		initialized: true
	}
}

// use_middleware appends a bounded middleware callback to c.
pub fn (mut c Client) use_middleware(mw MiddlewareFn, user_data voidptr) ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http client')
	}
	if mw == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'middleware callback must not be nil')
	}
	c.mtx.lock()
	defer {
		c.mtx.unlock()
	}
	if c.middlewares.len >= c.cfg.max_middlewares {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'middleware count exceeds max_middlewares')
	}
	c.middlewares << MiddlewareEntry{
		func:      mw
		user_data: user_data
	}
}

fn validate_request_val(r Request, limits HttpLimits) ! {
	r.validate(limits)!
}

fn find_header_val(headers []Header, name string) ?string {
	for h in headers {
		if ascii_eq_ci(h.name, name) {
			return h.value
		}
	}
	return none
}

fn is_redirect_code(status_code u16) bool {
	return status_code in [u16(301), 302, 303, 307, 308]
}

// send executes req enforcing ctx deadline/cancel, TLS policy, redirects, and idempotent retries.
pub fn (mut c Client) send(mut ctx bctx.Context, req &Request) !Response {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http client')
	}
	ctx.check() or { return map_ctx_err(err) }
	if req == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'nil http request')
	}
	req.validate(c.cfg.limits)!
	c.mtx.lock()
	cfg := c.cfg
	transport := c.transport
	mut mws := []MiddlewareEntry{cap: c.middlewares.len}
	unsafe { mws.flags.set(.noslices) }
	for m in c.middlewares {
		mws << m
	}
	c.mtx.unlock()

	mut work_req := clone_request_heap(req, cfg.limits) or {
		if mws.cap > 0 {
			unsafe { mws.free() }
		}
		return err
	}
	for m in mws {
		m.func(mut ctx, mut work_req, m.user_data) or {
			if mws.cap > 0 {
				unsafe { mws.free() }
			}
			free_work_req(mut work_req)
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == bctx.err_canceled {
				return errors.new_literal(err_canceled, .canceled, 'middleware canceled')
			}
			if code == bctx.err_deadline_exceeded {
				return errors.new_literal(err_deadline_exceeded, .timeout, 'middleware deadline exceeded')
			}
			return errors.new_literal(err_invalid_config, .invalid_input, 'middleware failed')
		}
	}
	if mws.cap > 0 {
		unsafe { mws.free() }
	}
	work_req.validate(cfg.limits) or {
		free_work_req(mut work_req)
		return err
	}

	schemes := ['https', 'http']
	mut redirects := 0
	mut orig_scheme := ''
	mut orig_host := ''
	mut orig_port := u16(0)

	for {
		mut ep := wire.parse_endpoint(work_req.uri, schemes, cfg.limits.max_uri_bytes) or {
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == wire.err_limit_exceeded {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'uri exceeds max_uri_bytes')
			}
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http request uri')
		}
		if ep.scheme == 'http' && cfg.plaintext == .forbid_plaintext {
			ep.destroy()
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return errors.new_literal(err_tls_required, .conflict, 'plaintext http forbidden by policy')
		}
		if ep.scheme == 'https' && (cfg.tls.mode != .verify_strict || !transport.supports_tls) {
			ep.destroy()
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return errors.new_literal(err_tls_required, .conflict, 'https requires strict tls and tls-capable transport')
		}
		if redirects == 0 {
			orig_scheme = clone_str(ep.scheme)
			orig_host = clone_str(ep.host)
			orig_port = ep.port
		}

		max_attempts := if cfg.retry_mode == .disabled { 1 } else { cfg.retry_policy.max_attempts }
		mut rng_state := cfg.retry_policy.seed
		mut resp := Response{}
		mut got_resp := false

		tls_box := &wire.TlsPolicy{
			...cfg.tls
		}
		for attempt := 1; attempt <= max_attempts; attempt++ {
			ctx.check() or {
				unsafe {
					free(tls_box)
					(&array(&schemes)).free()
				}
				ep.destroy()
				orig_scheme = free_str(orig_scheme)
				orig_host = free_str(orig_host)
				free_work_req(mut work_req)
				return map_ctx_err(err)
			}
			mut attempt_resp := transport.round_trip_fn(transport.self, mut ctx, work_req,
				tls_box, cfg.limits) or {
				if terminal := terminal_round_trip_error(errors.code_of(err)) {
					errors.destroy_error(err)
					unsafe {
						free(tls_box)
						(&array(&schemes)).free()
					}
					ep.destroy()
					orig_scheme = free_str(orig_scheme)
					orig_host = free_str(orig_host)
					free_work_req(mut work_req)
					return terminal
				}
				errors.destroy_error(err)
				if cfg.retry_mode != .disabled && attempt < max_attempts {
					if cfg.retry_mode == .idempotent_only && !work_req.method.is_idempotent() {
						unsafe {
							free(tls_box)
							(&array(&schemes)).free()
						}
						ep.destroy()
						orig_scheme = free_str(orig_scheme)
						orig_host = free_str(orig_host)
						free_work_req(mut work_req)
						return errors.new_literal(err_non_idempotent_retry, .conflict, 'cannot retry non-idempotent http method')
					}
					if cfg.retry_mode == .deduplicated_key && !work_req.method.is_idempotent()
						&& find_header_val(work_req.headers, 'Idempotency-Key') == none {
						unsafe {
							free(tls_box)
							(&array(&schemes)).free()
						}
						ep.destroy()
						orig_scheme = free_str(orig_scheme)
						orig_host = free_str(orig_host)
						free_work_req(mut work_req)
						return errors.new_literal(err_non_idempotent_retry, .conflict, 'cannot retry non-idempotent request without Idempotency-Key')
					}
					_, next_rng := resilience.compute_backoff_ns(cfg.retry_policy, attempt,
						rng_state) or {
						errors.destroy_error(err)
						unsafe {
							free(tls_box)
							(&array(&schemes)).free()
						}
						ep.destroy()
						orig_scheme = free_str(orig_scheme)
						orig_host = free_str(orig_host)
						free_work_req(mut work_req)
						return errors.new_literal(err_invalid_config, .invalid_input, 'retry backoff computation failed')
					}
					rng_state = next_rng
					continue
				}
				unsafe {
					free(tls_box)
					(&array(&schemes)).free()
				}
				ep.destroy()
				orig_scheme = free_str(orig_scheme)
				orig_host = free_str(orig_host)
				free_work_req(mut work_req)
				return errors.new_literal(err_provider_failed, .unavailable, 'http transport round trip failed')
			}

			validate_and_cap_response(mut attempt_resp, work_req.method, cfg.limits) or {
				attempt_resp.destroy()
				unsafe {
					free(tls_box)
					(&array(&schemes)).free()
				}
				ep.destroy()
				orig_scheme = free_str(orig_scheme)
				orig_host = free_str(orig_host)
				free_work_req(mut work_req)
				return err
			}

			if is_retryable_status(attempt_resp.status_code) && cfg.retry_mode != .disabled {
				if cfg.retry_mode == .idempotent_only && !work_req.method.is_idempotent() {
					attempt_resp.destroy()
					unsafe {
						free(tls_box)
						(&array(&schemes)).free()
					}
					ep.destroy()
					orig_scheme = free_str(orig_scheme)
					orig_host = free_str(orig_host)
					free_work_req(mut work_req)
					return errors.new_literal(err_non_idempotent_retry, .conflict, 'cannot retry non-idempotent http method')
				}
				if cfg.retry_mode == .deduplicated_key && !work_req.method.is_idempotent()
					&& find_header_val(work_req.headers, 'Idempotency-Key') == none {
					attempt_resp.destroy()
					unsafe {
						free(tls_box)
						(&array(&schemes)).free()
					}
					ep.destroy()
					orig_scheme = free_str(orig_scheme)
					orig_host = free_str(orig_host)
					free_work_req(mut work_req)
					return errors.new_literal(err_non_idempotent_retry, .conflict, 'cannot retry non-idempotent request without Idempotency-Key')
				}
				if attempt < max_attempts {
					attempt_resp.destroy()
					_, next_rng := resilience.compute_backoff_ns(cfg.retry_policy, attempt,
						rng_state) or {
						errors.destroy_error(err)
						unsafe {
							free(tls_box)
							(&array(&schemes)).free()
						}
						ep.destroy()
						orig_scheme = free_str(orig_scheme)
						orig_host = free_str(orig_host)
						free_work_req(mut work_req)
						return errors.new_literal(err_invalid_config, .invalid_input, 'retry backoff computation failed')
					}
					rng_state = next_rng
					continue
				}
			}
			resp = attempt_resp
			got_resp = true
			break
		}
		unsafe {
			free(tls_box)
		}

		if !got_resp {
			ep.destroy()
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return errors.new_literal(err_provider_failed, .unavailable, 'http transport produced no response')
		}

		if !is_redirect_code(resp.status_code) {
			ep.destroy()
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return resp
		}

		if cfg.redirect_policy == .forbid {
			resp.destroy()
			ep.destroy()
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return errors.new_literal(err_redirect_forbidden, .conflict, 'redirects forbidden by policy')
		}
		status_code := resp.status_code
		loc_view := find_header_val(resp.headers, 'Location') or {
			resp.destroy()
			ep.destroy()
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return errors.new_literal(err_redirect_forbidden, .conflict, 'redirect missing Location header')
		}
		mut loc := clone_str(loc_view)
		resp.destroy()

		mut next_ep := wire.parse_endpoint(loc, schemes, cfg.limits.max_uri_bytes) or {
			loc = free_str(loc)
			ep.destroy()
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == wire.err_limit_exceeded {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'redirect uri exceeds max_uri_bytes')
			}
			return errors.new_literal(err_redirect_forbidden, .conflict, 'invalid redirect Location uri')
		}
		is_downgrade := ep.scheme == 'https' && next_ep.scheme == 'http'
		same_origin := next_ep.scheme == orig_scheme && next_ep.host == orig_host
			&& next_ep.port == orig_port
		next_ep.destroy()
		ep.destroy()

		if is_downgrade {
			loc = free_str(loc)
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return errors.new_literal(err_redirect_forbidden, .conflict, 'https to http redirect downgrade forbidden')
		}
		if cfg.redirect_policy == .follow_same_origin && !same_origin {
			loc = free_str(loc)
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return errors.new_literal(err_redirect_forbidden, .conflict, 'cross-origin redirect forbidden')
		}
		if redirects >= cfg.limits.max_redirects {
			loc = free_str(loc)
			unsafe { (&array(&schemes)).free() }
			orig_scheme = free_str(orig_scheme)
			orig_host = free_str(orig_host)
			free_work_req(mut work_req)
			return errors.new_literal(err_too_many_redirects, .limit_exceeded, 'redirect hops exceeded max_redirects')
		}
		redirects++
		if status_code == 303 {
			if work_req.body.cap > 0 {
				unsafe { work_req.body.free() }
			}
			strip_303_headers(mut work_req)
		}
		if !same_origin {
			strip_cross_origin_headers(mut work_req)
		}
		free_str_only(work_req.uri)
		unsafe {
			*work_req = Request{
				method:      if status_code == 303 { Method.get } else { work_req.method }
				uri:         loc
				headers:     work_req.headers
				body:        if status_code == 303 { []u8{} } else { work_req.body }
				limits:      work_req.limits
				initialized: true
			}
		}
	}
	unsafe { (&array(&schemes)).free() }
	orig_scheme = free_str(orig_scheme)
	orig_host = free_str(orig_host)
	free_work_req(mut work_req)
	return errors.new_literal(err_too_many_redirects, .limit_exceeded, 'redirect hops exceeded max_redirects')
}

// get builds and dispatches a GET Request to uri under c's configured limits and policies.
pub fn (mut c Client) get(mut ctx bctx.Context, uri string) !Response {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http client')
	}
	ctx.check() or { return map_ctx_err(err) }
	c.mtx.lock()
	limits := c.cfg.limits
	c.mtx.unlock()
	mut req := new_request(.get, uri, limits)!
	mut req_box := &Request{
		method:      req.method
		uri:         req.uri
		headers:     req.headers
		body:        req.body
		limits:      req.limits
		initialized: req.initialized
	}
	resp := c.send(mut ctx, req_box) or {
		unsafe { free(req_box) }
		req.destroy()
		return err
	}
	unsafe { free(req_box) }
	req.destroy()
	return resp
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	c.cfg.tls.destroy()
	free_str_only(c.transport.name)
	if c.middlewares.cap > 0 {
		unsafe { c.middlewares.free() }
	}
	if c.mtx != unsafe { nil } {
		c.mtx.destroy()
		unsafe { free(c.mtx) }
		c.mtx = unsafe { nil }
	}
	c = Client{}
}

// HandlerFn serves one validated HTTP Request and returns an owned Response.
// user_data is placed last per V6 Design Standard 0.2.
pub type HandlerFn = fn (mut bctx.Context, &Request, voidptr) !Response

// ServerConfig configures bounded HTTP route registration, admission control, and graceful shutdown.
// Zero value ServerConfig{} fails closed.
pub struct ServerConfig {
pub:
	max_concurrent_requests int
	max_routes              int
	limits                  HttpLimits
	shutdown_grace_ns       u64
	clock                   observe.ClockRef
}

// validate checks all ServerConfig bounds fail-closed.
pub fn (c ServerConfig) validate() ! {
	c.limits.validate()!
	if c.max_concurrent_requests <= 0 || c.max_routes <= 0 || c.shutdown_grace_ns == 0
		|| !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid http server config')
	}
}

struct RouteEntry {
	method    Method
	path      string
	handler   HandlerFn = unsafe { nil }
	user_data voidptr
}

// Server dispatches HTTP requests to registered handlers with bounded concurrency and graceful shutdown.
// Single owner; call destroy() idempotently under -gc none.
pub struct Server {
mut:
	cfg           ServerConfig
	routes        []RouteEntry
	active        int
	shutting_down bool
	mtx           &sync.Mutex = unsafe { nil }
	initialized   bool
}

fn extract_route_range(uri string) (int, int) {
	mut start := 0
	if uri != '' && uri[0] != `/` {
		for i := 0; uri.len - i > 2; i++ {
			if uri[i] == `?` || uri[i] == `#` || uri[i] == `/` {
				break
			}
			if uri[i] == `:` && uri[i + 1] == `/` && uri[i + 2] == `/` {
				mut slash := -1
				for j := i + 3; j < uri.len; j++ {
					if uri[j] == `?` || uri[j] == `#` {
						break
					}
					if uri[j] == `/` {
						slash = j
						break
					}
				}
				if slash < 0 {
					return -1, -1
				}
				start = slash
				break
			}
		}
	}
	mut end := uri.len
	for i := start; i < uri.len; i++ {
		if uri[i] == `?` || uri[i] == `#` {
			end = i
			break
		}
	}
	return start, end
}

fn route_path_matches(route_path string, uri string, start int, end int) bool {
	if start < 0 {
		return route_path == '/'
	}
	plen := end - start
	if route_path.len != plen {
		return false
	}
	for i := 0; i < plen; i++ {
		if route_path[i] != uri[start + i] {
			return false
		}
	}
	return true
}

// new_server validates cfg and constructs a bounded HTTP Server.
pub fn new_server(cfg ServerConfig) !Server {
	cfg.validate()!
	mut mtx := &sync.Mutex{}
	mtx.init()
	r_cap := if cfg.max_routes < 64 { cfg.max_routes } else { 64 }
	mut routes := []RouteEntry{cap: r_cap}
	unsafe { routes.flags.set(.noslices) }
	return Server{
		cfg:         cfg
		routes:      routes
		mtx:         mtx
		initialized: true
	}
}

// handle registers handler for exact (method, path); rejects duplicates and capacity overflow atomically.
pub fn (mut s Server) handle(method Method, path string, handler HandlerFn, user_data voidptr) ! {
	if !s.initialized || s.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http server')
	}
	if method == .unset || path == '' || path[0] != `/` || handler == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid route registration')
	}
	s.mtx.lock()
	defer {
		s.mtx.unlock()
	}
	for r in s.routes {
		if r.method == method && r.path == path {
			return errors.new_literal(err_route_conflict, .conflict, 'duplicate route registration')
		}
	}
	if s.routes.len >= s.cfg.max_routes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'server routes exceed max_routes')
	}
	s.routes << RouteEntry{
		method:    method
		path:      clone_str(path)
		handler:   handler
		user_data: user_data
	}
}

// dispatch enforces admission control, shutdown gate, request validation, and route execution.
pub fn (mut s Server) dispatch(mut ctx bctx.Context, req &Request) !Response {
	if !s.initialized || s.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http server')
	}
	ctx.check() or { return map_ctx_err(err) }
	if req == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'nil http request')
	}
	req.validate(s.cfg.limits)!
	r_start, r_end := extract_route_range(req.uri)

	s.mtx.lock()
	if s.shutting_down {
		s.mtx.unlock()
		return errors.new_literal(err_server_shutting_down, .closed, 'http server is shutting down')
	}
	if s.active >= s.cfg.max_concurrent_requests {
		s.mtx.unlock()
		return errors.new_literal(err_server_overloaded, .unavailable, 'http server at max_concurrent_requests')
	}
	mut found := false
	mut matched := RouteEntry{}
	for r in s.routes {
		if r.method == req.method && route_path_matches(r.path, req.uri, r_start, r_end) {
			matched = r
			found = true
			break
		}
	}
	if !found {
		s.mtx.unlock()
		return errors.new_literal(err_route_not_found, .not_found, 'http route not found')
	}
	s.active++
	s.mtx.unlock()
	defer {
		s.mtx.lock()
		s.active--
		s.mtx.unlock()
	}
	mut resp := matched.handler(mut ctx, req, matched.user_data)!
	validate_and_cap_response(mut resp, req.method, s.cfg.limits) or {
		resp.destroy()
		return err
	}
	return resp
}

// shutdown rejects new requests immediately and verifies graceful drain against ctx.
pub fn (mut s Server) shutdown(mut ctx bctx.Context) ! {
	if !s.initialized || s.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized http server')
	}
	start_mono := s.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'clock monotonic time unavailable')
	}
	s.mtx.lock()
	s.shutting_down = true
	mut active := s.active
	s.mtx.unlock()
	for active > 0 {
		ctx.check() or { return map_ctx_err(err) }
		now_mono := s.cfg.clock.now_mono_ns() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'clock monotonic time unavailable')
		}
		if now_mono >= start_mono && (now_mono - start_mono) >= s.cfg.shutdown_grace_ns {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'http server shutdown grace exceeded')
		}
		time.sleep(100 * time.microsecond)
		s.mtx.lock()
		active = s.active
		s.mtx.unlock()
	}
}

// in_flight returns the current count of active requests inside s.
pub fn (mut s Server) in_flight() int {
	if !s.initialized || s.mtx == unsafe { nil } {
		return 0
	}
	s.mtx.lock()
	n := s.active
	s.mtx.unlock()
	return n
}

// is_shutting_down reports whether shutdown has been initiated on s.
pub fn (mut s Server) is_shutting_down() bool {
	if !s.initialized || s.mtx == unsafe { nil } {
		return false
	}
	s.mtx.lock()
	sd := s.shutting_down
	s.mtx.unlock()
	return sd
}

// destroy releases owned Server routes and mutex idempotently under -gc none.
pub fn (mut s Server) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	for r in s.routes {
		free_str_only(r.path)
	}
	if s.routes.cap > 0 {
		unsafe { s.routes.free() }
	}
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
	s = Server{}
}
