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

// validate enforces RFC 9110 header token syntax and rejects CR/LF/NUL/CTL injection.
pub fn (h Header) validate() ! {
	_ = h
	return errors.new_literal(err_invalid_header, .unsupported, 'not implemented')
}

// destroy releases owned Header strings idempotently under -gc none.
pub fn (mut h Header) destroy() {
	if !h.owned {
		return
	}
	h.owned = false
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

// new_request constructs a validated Request against limits.
pub fn new_request(method Method, uri string, limits HttpLimits) !Request {
	_ = method
	_ = uri
	_ = limits
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// with_header validates and appends header (name, value) atomically.
// Rejects CR/LF/NUL, duplicate Content-Length, and Content-Length + Transfer-Encoding smuggling.
pub fn (mut r Request) with_header(name string, value string) ! {
	_ = name
	_ = value
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// set_body replaces the request body with a bounded copy of data atomically.
pub fn (mut r Request) set_body(data []u8) ! {
	_ = data
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// header_value performs case-insensitive lookup of the first matching header value.
pub fn (r &Request) header_value(name string) ?string {
	_ = name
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
	_ = limits
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Request storage idempotently under -gc none.
pub fn (mut r Request) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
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
	headers        []Header
	body           []u8
	stream_reader  BodyReaderRef
	has_stream     bool
	read_offset    int
	max_body_bytes u64
	bytes_read     u64
	initialized    bool
}

// new_response constructs a validated in-memory owned Response against limits.
pub fn new_response(status_code u16, headers []Header, body []u8, limits HttpLimits) !Response {
	_ = status_code
	_ = headers
	_ = body
	_ = limits
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// new_streaming_response constructs an owned Response backed by a cancellable BodyReaderRef bounded by limits.
pub fn new_streaming_response(status_code u16, headers []Header, reader BodyReaderRef, limits HttpLimits) !Response {
	_ = status_code
	_ = headers
	_ = reader
	_ = limits
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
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
	_ = name
	return none
}

// read_body_into reads up to dst.len bytes respecting ctx cancellation and max_body_bytes.
// Returns (bytes_read, eof). Pre-I/O rejections leave dst untouched; streaming reads are staged
// so limit overflow does not corrupt dst.
pub fn (mut r Response) read_body_into(mut ctx bctx.Context, mut dst []u8) !(int, bool) {
	_ = ctx
	_ = dst
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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

// new_client validates cfg and transport before constructing an HTTP Client.
pub fn new_client(cfg ClientConfig, transport HttpTransportRef) !Client {
	_ = cfg
	_ = transport
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// use_middleware appends a bounded middleware callback to c.
pub fn (mut c Client) use_middleware(mw MiddlewareFn, user_data voidptr) ! {
	_ = mw
	_ = user_data
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// send executes req enforcing ctx deadline/cancel, TLS policy, redirects, and idempotent retries.
pub fn (mut c Client) send(mut ctx bctx.Context, req &Request) !Response {
	_ = ctx
	_ = req
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// get builds and dispatches a GET Request to uri under c's configured limits and policies.
pub fn (mut c Client) get(mut ctx bctx.Context, uri string) !Response {
	_ = ctx
	_ = uri
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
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

// new_server validates cfg and constructs a bounded HTTP Server.
pub fn new_server(cfg ServerConfig) !Server {
	_ = cfg
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// handle registers handler for exact (method, path); rejects duplicates and capacity overflow atomically.
pub fn (mut s Server) handle(method Method, path string, handler HandlerFn, user_data voidptr) ! {
	_ = method
	_ = path
	_ = handler
	_ = user_data
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// dispatch enforces admission control, shutdown gate, request validation, and route execution.
pub fn (mut s Server) dispatch(mut ctx bctx.Context, req &Request) !Response {
	_ = ctx
	_ = req
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// shutdown rejects new requests immediately and verifies graceful drain against ctx.
pub fn (mut s Server) shutdown(mut ctx bctx.Context) ! {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// in_flight returns the current count of active requests inside s.
pub fn (mut s Server) in_flight() int {
	return s.active
}

// is_shutting_down reports whether shutdown has been initiated on s.
pub fn (mut s Server) is_shutting_down() bool {
	return s.shutting_down
}

// destroy releases owned Server routes and mutex idempotently under -gc none.
pub fn (mut s Server) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
}
