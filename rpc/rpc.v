// Module rpc provides schema-first typed RPC client/server adapters over
// standard wire bindings (gRPC/HTTP2, Connect/HTTP, JSON-RPC 2.0) with
// deadline propagation, codec.schema compatibility checks, and flow.Channel
// backpressure streaming (V6 surface: rpc).
module rpc

import base.context as bctx
import base.errors
import codec.schema
import flow
import observe
import security.identity
import sync
import wire
import wire.http

// Disjoint stable error codes for module wire.rpc (130200..130299).
pub const err_invalid_config = 130201
pub const err_uninitialized = 130202
pub const err_invalid_method = 130203
pub const err_schema_incompatible = 130204
pub const err_unauthenticated = 130205
pub const err_deadline_required = 130206
pub const err_canceled = 130207
pub const err_deadline_exceeded = 130208
pub const err_limit_exceeded = 130209
pub const err_method_not_found = 130210
pub const err_method_conflict = 130211
pub const err_stream_closed = 130212
pub const err_stream_full = 130213
pub const err_provider_failed = 130214

// WireBinding selects the standard external RPC wire binding. Zero value .unset fails closed.
pub enum WireBinding {
	unset
	grpc_http2
	connect_http
	json_rpc_2
}

// DeadlinePolicy controls whether Client.call requires a context deadline.
// Zero value .unset fails closed.
pub enum DeadlinePolicy {
	unset
	require_deadline
	allow_unbounded
}

// StatusCode defines canonical RPC status outcomes. Zero value .unset fails closed.
pub enum StatusCode {
	unset
	ok
	canceled
	invalid_argument
	deadline_exceeded
	not_found
	already_exists
	permission_denied
	resource_exhausted
	failed_precondition
	unimplemented
	internal_error
	unavailable
	unauthenticated
}

// MethodSpec describes a versioned, bounded RPC method contract.
// Zero value MethodSpec{} fails closed.
pub struct MethodSpec {
pub:
	service            string
	name               string
	schema_version     schema.SchemaVersion
	idempotent         bool
	require_auth       bool
	max_request_bytes  u64
	max_response_bytes u64
mut:
	owned bool
}

fn is_valid_rpc_ident(s string) bool {
	if s == '' || s.len > 128 {
		return false
	}
	for i := 0; i < s.len; i++ {
		b := s[i]
		ok := (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || (b >= `0` && b <= `9`)
			|| b == `.` || b == `_` || b == `-`
		if !ok {
			return false
		}
	}
	return true
}

// validate verifies method naming grammar (no '/' or control bytes), schema version, and positive byte ceilings.
pub fn (m MethodSpec) validate() ! {
	if !is_valid_rpc_ident(m.service) || !is_valid_rpc_ident(m.name) || m.max_request_bytes == 0
		|| m.max_response_bytes == 0 {
		return errors.new_literal(err_invalid_method, .invalid_input, 'invalid rpc method spec')
	}
	m.schema_version.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_method, .invalid_input, 'invalid rpc method schema version')
	}
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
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

fn try_clone_endpoint(e wire.Endpoint, mut out wire.Endpoint) bool {
	cloned := e.clone_owned() or {
		errors.destroy_error(err)
		return false
	}
	out = cloned
	return true
}

fn map_ctx_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'rpc context deadline exceeded')
	}
	return errors.new_literal(err_canceled, .canceled, 'rpc context canceled')
}

fn map_flow_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	return match code {
		flow.err_closed {
			errors.new_literal(err_stream_closed, .closed, 'rpc stream is closed')
		}
		flow.err_full {
			errors.new_literal(err_stream_full, .unavailable, 'rpc stream is full')
		}
		flow.err_deadline_exceeded {
			errors.new_literal(err_deadline_exceeded, .timeout, 'rpc stream deadline exceeded')
		}
		flow.err_canceled {
			errors.new_literal(err_canceled, .canceled, 'rpc stream canceled')
		}
		else {
			errors.new_literal(err_provider_failed, .unavailable, 'rpc stream operation failed')
		}
	}
}

fn ensure_methods_cap(mut methods []RegisteredMethod) {
	if methods.len < methods.cap {
		return
	}
	new_cap := if methods.cap < 16 { 16 } else { methods.cap * 2 }
	mut next := []RegisteredMethod{cap: new_cap}
	unsafe { next.flags.set(.noslices) }
	for m in methods {
		next << m
	}
	if methods.cap > 0 {
		unsafe { methods.free() }
	}
	methods = unsafe { next }
}

// new_method_spec validates and clones a MethodSpec into an owned value.
pub fn new_method_spec(service string, name string, schema_version schema.SchemaVersion, idempotent bool, require_auth bool, max_request_bytes u64, max_response_bytes u64) !MethodSpec {
	tmp := MethodSpec{
		service:            service
		name:               name
		schema_version:     schema_version
		idempotent:         idempotent
		require_auth:       require_auth
		max_request_bytes:  max_request_bytes
		max_response_bytes: max_response_bytes
	}
	tmp.validate()!
	return MethodSpec{
		service:            clone_str(service)
		name:               clone_str(name)
		schema_version:     schema_version
		idempotent:         idempotent
		require_auth:       require_auth
		max_request_bytes:  max_request_bytes
		max_response_bytes: max_response_bytes
		owned:              true
	}
}

// full_name allocates and returns canonical "/service/method". Caller owns returned string under -gc none.
pub fn (m MethodSpec) full_name() !string {
	m.validate()!
	total := 1 + m.service.len + 1 + m.name.len
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	buf[0] = `/`
	unsafe { vmemcpy(&buf[1], m.service.str, m.service.len) }
	buf[1 + m.service.len] = `/`
	unsafe { vmemcpy(&buf[2 + m.service.len], m.name.str, m.name.len) }
	return unsafe { tos(buf.data, total).clone() }
}

// destroy releases owned MethodSpec strings idempotently under -gc none.
pub fn (mut m MethodSpec) destroy() {
	if !m.owned {
		return
	}
	m.owned = false
	free_str_only(m.service)
	free_str_only(m.name)
	m = MethodSpec{}
}

// CallRequest carries a typed RPC request envelope with schema version and optional idempotency key.
// Authenticated peer identity is passed separately via security.identity.Identity (never trusted from request body).
// Call destroy() on owned CallRequests under -gc none.
pub struct CallRequest {
pub:
	service         string
	method          string
	schema_version  schema.SchemaVersion
	idempotency_key string
	payload         []u8
mut:
	owned bool
}

// new_call_request constructs an owned CallRequest cloning strings and payload.
pub fn new_call_request(service string, method string, schema_version schema.SchemaVersion, idempotency_key string, payload []u8) !CallRequest {
	if !is_valid_rpc_ident(service) || !is_valid_rpc_ident(method) {
		return errors.new_literal(err_invalid_method, .invalid_input, 'invalid rpc service or method')
	}
	schema_version.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_schema_incompatible, .conflict, 'invalid rpc request schema version')
	}
	return CallRequest{
		service:         clone_str(service)
		method:          clone_str(method)
		schema_version:  schema_version
		idempotency_key: clone_str(idempotency_key)
		payload:         clone_bytes(payload)
		owned:           true
	}
}

// validate checks req against spec including service/method match, schema major version, and payload cap.
pub fn (r &CallRequest) validate(spec &MethodSpec) ! {
	if r == unsafe { nil } || spec == unsafe { nil } {
		return errors.new_literal(err_invalid_method, .invalid_input, 'nil rpc request or method spec')
	}
	spec.validate()!
	if r.service != spec.service || r.method != spec.name {
		return errors.new_literal(err_invalid_method, .invalid_input, 'rpc request service or method mismatch')
	}
	r.schema_version.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_schema_incompatible, .conflict, 'invalid rpc request schema version')
	}
	if r.schema_version.major != spec.schema_version.major {
		return errors.new_literal(err_schema_incompatible, .conflict, 'rpc request schema major version incompatible')
	}
	if u64(r.payload.len) > spec.max_request_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rpc request payload exceeds max_request_bytes')
	}
}

// destroy releases owned CallRequest fields idempotently under -gc none.
pub fn (mut r CallRequest) destroy() {
	if !r.owned {
		return
	}
	r.owned = false
	free_str_only(r.service)
	free_str_only(r.method)
	free_str_only(r.idempotency_key)
	if r.payload.cap > 0 {
		unsafe { r.payload.free() }
	}
	r = CallRequest{}
}

// CallReply carries an RPC status code, response payload, and safe diagnostic detail.
// External handlers and transports construct owned values via new_call_reply.
// Call destroy() on owned CallReplies under -gc none.
pub struct CallReply {
pub:
	status  StatusCode
	payload []u8
	detail  string
mut:
	owned bool
}

// new_call_reply validates status and deep-clones payload and detail into an owned CallReply.
pub fn new_call_reply(status StatusCode, payload []u8, detail string) !CallReply {
	if status == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'rpc call reply status must not be unset')
	}
	return CallReply{
		status:  status
		payload: clone_bytes(payload)
		detail:  clone_str(detail)
		owned:   true
	}
}

// is_ok reports true iff status == .ok.
pub fn (r &CallReply) is_ok() bool {
	return r.status == .ok
}

// destroy releases owned CallReply fields idempotently under -gc none.
pub fn (mut r CallReply) destroy() {
	if !r.owned {
		return
	}
	r.owned = false
	if r.payload.cap > 0 {
		unsafe { r.payload.free() }
	}
	free_str_only(r.detail)
	r = CallReply{}
}

// RpcCallFn is the RpcTransportRef callback transmitting an RPC call with peer endpoint, TLS policy, and remaining deadline ns.
pub type RpcCallFn = fn (voidptr, mut bctx.Context, &wire.Endpoint, &wire.TlsPolicy, &MethodSpec, &CallRequest, u64) !CallReply

// RpcTransportRef is a non-owning vtable bridging rpc.Client to a gRPC/Connect/JSON-RPC adapter.
// Zero value RpcTransportRef{} fails closed.
pub struct RpcTransportRef {
pub:
	self         voidptr
	call_fn      RpcCallFn = unsafe { nil }
	binding      WireBinding
	supports_tls bool
	name         string
}

// validate verifies RpcTransportRef callbacks and binding.
pub fn (t RpcTransportRef) validate() ! {
	if t.call_fn == unsafe { nil } || t.binding == .unset || t.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rpc transport ref')
	}
}

// ClientConfig configures binding, endpoint, TLS policy, HTTP limits, and explicit deadline policy.
// Zero value ClientConfig{} fails closed.
pub struct ClientConfig {
pub:
	binding         WireBinding
	endpoint        wire.Endpoint
	tls             wire.TlsPolicy
	http_limits     http.HttpLimits
	deadline_policy DeadlinePolicy
	clock           observe.ClockRef
}

// validate checks ClientConfig policies fail-closed and enforces strict TLS on secure schemes.
pub fn (c ClientConfig) validate() ! {
	if c.binding == .unset || c.deadline_policy == .unset || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rpc client config')
	}
	c.endpoint.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rpc endpoint')
	}
	c.tls.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rpc tls policy')
	}
	c.http_limits.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rpc http limits')
	}
	if c.endpoint.is_secure_scheme() && c.tls.mode != .verify_strict {
		return errors.new_literal(err_invalid_config, .conflict, 'secure rpc endpoint requires strict tls policy')
	}
}

// Client invokes typed RPC methods over RpcTransportRef with deadline and limit enforcement.
// Deep-clones cfg.endpoint on construction. Single owner; call destroy() idempotently under -gc none.
pub struct Client {
mut:
	cfg         ClientConfig
	transport   RpcTransportRef
	initialized bool
}

// new_client validates cfg and transport before constructing an rpc.Client.
pub fn new_client(cfg ClientConfig, transport RpcTransportRef) !Client {
	cfg.validate()!
	transport.validate()!
	if cfg.binding != transport.binding {
		return errors.new_literal(err_invalid_config, .invalid_input, 'rpc client binding does not match transport binding')
	}
	if cfg.tls.mode == .verify_strict && !transport.supports_tls {
		return errors.new_literal(err_invalid_config, .invalid_input, 'rpc transport does not support strict tls')
	}
	mut ep := wire.Endpoint{}
	if !try_clone_endpoint(cfg.endpoint, mut ep) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rpc endpoint')
	}
	return Client{
		cfg:         ClientConfig{
			binding:         cfg.binding
			endpoint:        ep
			tls:             wire.TlsPolicy{
				mode:                cfg.tls.mode
				min_version:         cfg.tls.min_version
				verify_hostname:     cfg.tls.verify_hostname
				require_client_cert: cfg.tls.require_client_cert
				trust_store_id:      clone_str(cfg.tls.trust_store_id)
			}
			http_limits:     cfg.http_limits
			deadline_policy: cfg.deadline_policy
			clock:           cfg.clock
		}
		transport:   RpcTransportRef{
			self:         transport.self
			call_fn:      transport.call_fn
			binding:      transport.binding
			supports_tls: transport.supports_tls
			name:         clone_str(transport.name)
		}
		initialized: true
	}
}

// call validates ctx, deadline policy, spec, and req before invoking the transport provider.
pub fn (mut c Client) call(mut ctx bctx.Context, spec &MethodSpec, req &CallRequest) !CallReply {
	if !c.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rpc client')
	}
	ctx.check() or { return map_ctx_err(err) }
	mut rem_ns := u64(0)
	if rem := ctx.remaining() {
		if i64(rem) <= 0 {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'rpc context deadline exceeded')
		}
		rem_ns = u64(i64(rem))
	} else {
		if c.cfg.deadline_policy == .require_deadline {
			return errors.new_literal(err_deadline_required, .invalid_input, 'rpc client requires context deadline')
		}
	}
	req.validate(spec)!
	mut reply := c.transport.call_fn(c.transport.self, mut ctx, &c.cfg.endpoint, &c.cfg.tls,
		spec, req, rem_ns) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'rpc transport call failed')
	}
	if reply.status == .unset {
		reply.destroy()
		return errors.new_literal(err_provider_failed, .unavailable, 'rpc transport returned unset status')
	}
	if u64(reply.payload.len) > spec.max_response_bytes {
		reply.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rpc response exceeds max_response_bytes')
	}
	return reply
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	c.cfg.endpoint.destroy()
	free_str_only(c.cfg.tls.trust_store_id)
	free_str_only(c.transport.name)
	c = Client{}
}

// RpcHandlerFn handles one validated CallRequest alongside its transport-verified peer Identity.
// user_data is placed last per V6 Design Standard 0.2.
pub type RpcHandlerFn = fn (mut bctx.Context, &identity.Identity, &CallRequest, voidptr) !CallReply

// ServerConfig configures bounded RPC method registration and schema compatibility policy.
// Zero value ServerConfig{} fails closed.
pub struct ServerConfig {
pub:
	binding          WireBinding
	max_methods      int
	compat_direction schema.CompatibilityDirection
	type_evolution   schema.TypeEvolutionPolicy
	clock            observe.ClockRef
}

// validate checks all ServerConfig bounds and policies fail-closed.
pub fn (c ServerConfig) validate() ! {
	if c.binding == .unset || c.max_methods <= 0 || c.compat_direction == .unset
		|| c.type_evolution == .unset || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rpc server config')
	}
}

struct RegisteredMethod {
	spec      MethodSpec
	handler   RpcHandlerFn = unsafe { nil }
	user_data voidptr
}

// Server routes validated CallRequests to registered typed handlers.
// Single owner; call destroy() idempotently under -gc none.
pub struct Server {
mut:
	cfg         ServerConfig
	methods     []RegisteredMethod
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

// new_server validates cfg and creates an rpc.Server.
pub fn new_server(cfg ServerConfig) !Server {
	cfg.validate()!
	mut mtx := &sync.Mutex{}
	mtx.init()
	init_cap := if cfg.max_methods < 64 { cfg.max_methods } else { 64 }
	mut methods := []RegisteredMethod{cap: init_cap}
	unsafe { methods.flags.set(.noslices) }
	return Server{
		cfg:         cfg
		methods:     methods
		mtx:         mtx
		initialized: true
	}
}

// register binds spec and handler to s, verifying req_schema is initialized and rejecting duplicates.
pub fn (mut s Server) register(spec MethodSpec, req_schema &schema.Schema, handler RpcHandlerFn, user_data voidptr) ! {
	if !s.initialized || s.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rpc server')
	}
	spec.validate()!
	if req_schema == unsafe { nil } || !req_schema.is_valid() {
		return errors.new_literal(err_schema_incompatible, .conflict, 'invalid request schema for rpc method')
	}
	if handler == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'rpc handler must not be nil')
	}
	mut owned_spec := new_method_spec(spec.service, spec.name, spec.schema_version, spec.idempotent,
		spec.require_auth, spec.max_request_bytes, spec.max_response_bytes)!
	s.mtx.lock()
	for m in s.methods {
		if m.spec.service == owned_spec.service && m.spec.name == owned_spec.name {
			s.mtx.unlock()
			owned_spec.destroy()
			return errors.new_literal(err_method_conflict, .conflict, 'duplicate rpc method registration')
		}
	}
	if s.methods.len >= s.cfg.max_methods {
		s.mtx.unlock()
		owned_spec.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rpc server max_methods exceeded')
	}
	ensure_methods_cap(mut s.methods)
	s.methods << RegisteredMethod{
		spec:      owned_spec
		handler:   handler
		user_data: user_data
	}
	s.mtx.unlock()
}

// check_schema_evolution checks candidate against baseline using s's configured codec.schema policy.
pub fn (s &Server) check_schema_evolution(candidate &schema.Schema, baseline &schema.Schema) ! {
	if !s.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rpc server')
	}
	if candidate == unsafe { nil } || baseline == unsafe { nil } || !candidate.is_valid()
		|| !baseline.is_valid() {
		return errors.new_literal(err_schema_incompatible, .conflict, 'invalid schema for evolution check')
	}
	mut rep := candidate.compatible(baseline, s.cfg.compat_direction, s.cfg.type_evolution) or {
		errors.destroy_error(err)
		return errors.new_literal(err_schema_incompatible, .conflict, 'rpc schema compatibility check failed')
	}
	defer {
		rep.destroy()
	}
	if !rep.is_compatible() {
		return errors.new_literal(err_schema_incompatible, .conflict, 'rpc schema evolution incompatible')
	}
}

// dispatch validates ctx, routes req, enforces verified peer identity when require_auth is true,
// validates schema version and payload limits, and invokes the handler outside the lock.
pub fn (mut s Server) dispatch(mut ctx bctx.Context, peer &identity.Identity, req &CallRequest) !CallReply {
	if !s.initialized || s.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rpc server')
	}
	ctx.check() or { return map_ctx_err(err) }
	if req == unsafe { nil } {
		return errors.new_literal(err_invalid_method, .invalid_input, 'nil rpc call request')
	}
	mut found := false
	mut spec_copy := MethodSpec{}
	mut handler := RpcHandlerFn(unsafe { nil })
	mut user_data := unsafe { nil }
	s.mtx.lock()
	for m in s.methods {
		if m.spec.service == req.service && m.spec.name == req.method {
			found = true
			spec_copy = MethodSpec{
				service:            m.spec.service
				name:               m.spec.name
				schema_version:     m.spec.schema_version
				idempotent:         m.spec.idempotent
				require_auth:       m.spec.require_auth
				max_request_bytes:  m.spec.max_request_bytes
				max_response_bytes: m.spec.max_response_bytes
				owned:              false
			}
			handler = m.handler
			user_data = m.user_data
			break
		}
	}
	s.mtx.unlock()
	if !found || handler == unsafe { nil } {
		return errors.new_literal(err_method_not_found, .not_found, 'rpc method not found')
	}
	if spec_copy.require_auth && (peer == unsafe { nil } || !peer.is_valid()) {
		return errors.new_literal(err_unauthenticated, .conflict, 'unauthenticated rpc request')
	}
	req.validate(&spec_copy)!
	mut reply := handler(mut ctx, peer, req, user_data) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'rpc handler failed')
	}
	if reply.status == .unset {
		reply.destroy()
		return errors.new_literal(err_provider_failed, .unavailable, 'rpc handler returned unset status')
	}
	if u64(reply.payload.len) > spec_copy.max_response_bytes {
		reply.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rpc handler response exceeds max_response_bytes')
	}
	return reply
}

// method_count returns the number of registered RPC methods.
pub fn (mut s Server) method_count() int {
	if !s.initialized || s.mtx == unsafe { nil } {
		return 0
	}
	s.mtx.lock()
	n := s.methods.len
	s.mtx.unlock()
	return n
}

// destroy releases owned Server methods and mutex idempotently under -gc none.
pub fn (mut s Server) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	if s.mtx != unsafe { nil } {
		s.mtx.lock()
		for mut m in s.methods {
			m.spec.destroy()
		}
		if s.methods.cap > 0 {
			unsafe { s.methods.free() }
		}
		s.mtx.unlock()
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
	s = Server{}
}

// StreamConfig configures a flow.Channel-backed RPC message stream.
// Zero value StreamConfig{} fails closed.
pub struct StreamConfig {
pub:
	capacity          int
	max_message_bytes u64
	backpressure      flow.BackpressurePolicy
}

// validate checks StreamConfig capacity, payload cap, and backpressure policy.
pub fn (c StreamConfig) validate() ! {
	if c.capacity <= 0 || c.max_message_bytes == 0 || c.backpressure == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rpc stream config')
	}
}

// StreamMessage is an owned payload frame delivered through an rpc.Stream.
// Call destroy() idempotently under -gc none.
pub struct StreamMessage {
pub:
	sequence u64
	payload  []u8
mut:
	owned bool
}

// destroy releases owned payload bytes idempotently under -gc none.
pub fn (mut m StreamMessage) destroy() {
	if !m.owned {
		return
	}
	m.owned = false
	if m.payload.cap > 0 {
		unsafe { m.payload.free() }
	}
	m = StreamMessage{}
}

// Stream provides bounded flow-controlled RPC streaming backed by flow.Channel.
// Single owner; call destroy() idempotently under -gc none.
pub struct Stream {
mut:
	cfg         StreamConfig
	ch          flow.Channel[StreamMessage]
	seq_mtx     &sync.Mutex = unsafe { nil }
	next_seq    u64
	initialized bool
}

// new_stream constructs a bounded rpc.Stream backed by flow.Channel.
pub fn new_stream(cfg StreamConfig) !Stream {
	cfg.validate()!
	ch := flow.new_channel[StreamMessage](flow.ChannelConfig{
		capacity:     cfg.capacity
		backpressure: cfg.backpressure
	}) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to create rpc stream channel')
	}
	mut seq_mtx := &sync.Mutex{}
	seq_mtx.init()
	return Stream{
		cfg:         cfg
		ch:          ch
		seq_mtx:     seq_mtx
		next_seq:    1
		initialized: true
	}
}

// send pushes an owned copy of payload into st respecting ctx cancellation and backpressure.
pub fn (mut st Stream) send(mut ctx bctx.Context, payload []u8) !u64 {
	if !st.initialized || st.seq_mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rpc stream')
	}
	ctx.check() or { return map_ctx_err(err) }
	if u64(payload.len) > st.cfg.max_message_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rpc stream message exceeds max_message_bytes')
	}
	st.seq_mtx.lock()
	seq := st.next_seq
	st.next_seq++
	st.seq_mtx.unlock()
	msg := StreamMessage{
		sequence: seq
		payload:  clone_bytes(payload)
		owned:    true
	}
	if res := st.ch.send(mut ctx, msg) {
		if res.status == .dropped_newest {
			mut tmp := msg
			tmp.destroy()
		} else if res.status == .dropped_oldest && res.has_evicted {
			mut ev := res.evicted
			ev.destroy()
		}
		return seq
	} else {
		mut tmp := msg
		tmp.destroy()
		return map_flow_err(err)
	}
}

// try_send attempts a non-blocking send into st, returning false when full.
pub fn (mut st Stream) try_send(payload []u8) !bool {
	if !st.initialized || st.seq_mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rpc stream')
	}
	if u64(payload.len) > st.cfg.max_message_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rpc stream message exceeds max_message_bytes')
	}
	st.seq_mtx.lock()
	seq := st.next_seq
	st.next_seq++
	st.seq_mtx.unlock()
	msg := StreamMessage{
		sequence: seq
		payload:  clone_bytes(payload)
		owned:    true
	}
	if sent := st.ch.try_send(msg) {
		if !sent {
			mut tmp := msg
			tmp.destroy()
			return false
		}
		return true
	} else {
		mut tmp := msg
		tmp.destroy()
		return map_flow_err(err)
	}
}

// receive pops the next StreamMessage from st, returning (msg, false) when closed and drained.
pub fn (mut st Stream) receive(mut ctx bctx.Context) !(StreamMessage, bool) {
	if !st.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rpc stream')
	}
	msg, ok := st.ch.recv(mut ctx) or { return map_flow_err(err) }
	return msg, ok
}

// close closes st for future sends while allowing buffered messages to drain.
pub fn (mut st Stream) close() {
	if !st.initialized {
		return
	}
	st.ch.close()
}

// len returns the current buffered message count in st.
pub fn (st &Stream) len() int {
	if !st.initialized {
		return 0
	}
	return st.ch.len()
}

// cap returns the configured message capacity of st.
pub fn (st &Stream) cap() int {
	if !st.initialized {
		return 0
	}
	return st.ch.cap()
}

// destroy drains and frees all buffered StreamMessages and closes the channel idempotently.
pub fn (mut st Stream) destroy() {
	if !st.initialized {
		return
	}
	st.initialized = false
	st.ch.close()
	for {
		r := st.ch.try_recv() or {
			errors.destroy_error(err)
			break
		}
		if r.status != .item {
			break
		}
		mut m := r.value
		m.destroy()
	}
	st.ch.destroy()
	if st.seq_mtx != unsafe { nil } {
		st.seq_mtx.destroy()
		unsafe { free(st.seq_mtx) }
		st.seq_mtx = unsafe { nil }
	}
	st = Stream{}
}
