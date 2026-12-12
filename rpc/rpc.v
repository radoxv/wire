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

// new_method_spec validates and clones a MethodSpec into an owned value.
pub fn new_method_spec(service string, name string, schema_version schema.SchemaVersion, idempotent bool, require_auth bool, max_request_bytes u64, max_response_bytes u64) !MethodSpec {
	_ = service
	_ = name
	_ = schema_version
	_ = idempotent
	_ = require_auth
	_ = max_request_bytes
	_ = max_response_bytes
	return errors.new_literal(err_invalid_method, .unsupported, 'not implemented')
}

// full_name allocates and returns canonical "/service/method". Caller owns returned string under -gc none.
pub fn (m MethodSpec) full_name() !string {
	m.validate()!
	return errors.new_literal(err_invalid_method, .unsupported, 'not implemented')
}

// destroy releases owned MethodSpec strings idempotently under -gc none.
pub fn (mut m MethodSpec) destroy() {
	if !m.owned {
		return
	}
	m.owned = false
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
	_ = service
	_ = method
	_ = schema_version
	_ = idempotency_key
	_ = payload
	return errors.new_literal(err_invalid_method, .unsupported, 'not implemented')
}

// validate checks req against spec including service/method match, schema major version, and payload cap.
pub fn (r &CallRequest) validate(spec &MethodSpec) ! {
	_ = spec
	return errors.new_literal(err_invalid_method, .unsupported, 'not implemented')
}

// destroy releases owned CallRequest fields idempotently under -gc none.
pub fn (mut r CallRequest) destroy() {
	if !r.owned {
		return
	}
	r.owned = false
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
	_ = status
	_ = payload
	_ = detail
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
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
	_ = cfg
	_ = transport
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// call validates ctx, deadline policy, spec, and req before invoking the transport provider.
pub fn (mut c Client) call(mut ctx bctx.Context, spec &MethodSpec, req &CallRequest) !CallReply {
	_ = ctx
	_ = spec
	_ = req
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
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
	_ = cfg
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// register binds spec and handler to s, verifying req_schema is initialized and rejecting duplicates.
pub fn (mut s Server) register(spec MethodSpec, req_schema &schema.Schema, handler RpcHandlerFn, user_data voidptr) ! {
	_ = spec
	_ = req_schema
	_ = handler
	_ = user_data
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// check_schema_evolution checks candidate against baseline using s's configured codec.schema policy.
pub fn (s &Server) check_schema_evolution(candidate &schema.Schema, baseline &schema.Schema) ! {
	_ = candidate
	_ = baseline
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// dispatch validates ctx, routes req, enforces verified peer identity when require_auth is true,
// validates schema version and payload limits, and invokes the handler outside the lock.
pub fn (mut s Server) dispatch(mut ctx bctx.Context, peer &identity.Identity, req &CallRequest) !CallReply {
	_ = ctx
	_ = peer
	_ = req
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// method_count returns the number of registered RPC methods.
pub fn (mut s Server) method_count() int {
	return s.methods.len
}

// destroy releases owned Server methods and mutex idempotently under -gc none.
pub fn (mut s Server) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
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
}

// Stream provides bounded flow-controlled RPC streaming backed by flow.Channel.
// Single owner; call destroy() idempotently under -gc none.
pub struct Stream {
mut:
	cfg         StreamConfig
	ch          flow.Channel[StreamMessage]
	next_seq    u64
	initialized bool
}

// new_stream constructs a bounded rpc.Stream backed by flow.Channel.
pub fn new_stream(cfg StreamConfig) !Stream {
	_ = cfg
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// send pushes an owned copy of payload into st respecting ctx cancellation and backpressure.
pub fn (mut st Stream) send(mut ctx bctx.Context, payload []u8) !u64 {
	_ = ctx
	_ = payload
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// try_send attempts a non-blocking send into st, returning false when full.
pub fn (mut st Stream) try_send(payload []u8) !bool {
	_ = payload
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// receive pops the next StreamMessage from st, returning (msg, false) when closed and drained.
pub fn (mut st Stream) receive(mut ctx bctx.Context) !(StreamMessage, bool) {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
}
