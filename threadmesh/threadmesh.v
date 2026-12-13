// Module threadmesh provides an adapter boundary for certifiable Thread IPv6 mesh
// stacks (e.g. OpenThread) with opaque DatasetRef handles that never expose raw
// master keys and freshness-checked NodeInfo status (V6 surface: net.thread).
// Named threadmesh (not thread) to avoid V 0.5.3 parser/vfmt collisions with
// V's built-in `thread` type keyword in module-qualified type references.
module threadmesh

import base.context as bctx
import base.errors
import inspect
import observe
import sync

// Valid IEEE 802.15.4 2.4 GHz Thread channel bounds.
pub const min_channel = u8(11)
pub const max_channel = u8(26)

// Disjoint stable error codes for module wire.thread (130700..130799).
pub const err_invalid_config = 130701
pub const err_uninitialized = 130702
pub const err_invalid_dataset = 130703
pub const err_uncertified_stack = 130704
pub const err_invalid_state = 130705
pub const err_stale_status = 130706
pub const err_canceled = 130707
pub const err_deadline_exceeded = 130708
pub const err_provider_failed = 130709

// implements_mesh_routing reports whether wire.thread implements Thread mesh routing.
// Always false: delegates exclusively to an external stack via ThreadProviderRef.
pub fn implements_mesh_routing() bool {
	return false
}

// DeviceRole represents the observed Thread MLE device role. Zero value .unset fails closed.
pub enum DeviceRole {
	unset
	disabled
	detached
	child
	router
	leader
}

// NetworkState represents the lifecycle state of a Thread Network adapter. Zero value .unset fails closed.
pub enum NetworkState {
	unset
	uncommissioned
	commissioned_offline
	attached
	partitioned
}

// DatasetRef is an opaque reference to a Thread operational dataset.
// Never holds or exposes raw network master keys or PSKc.
// Single owner; call destroy() idempotently under -gc none.
pub struct DatasetRef {
pub:
	dataset_id       string
	channel          u8
	pan_id           u16
	network_name     string
	active_timestamp u64
	key_digest       inspect.Digest
mut:
	initialized bool
}

// new_dataset_ref constructs a validated opaque DatasetRef without raw key material.
pub fn new_dataset_ref(dataset_id string, channel u8, pan_id u16, network_name string, active_timestamp u64, key_digest inspect.Digest) !DatasetRef {
	if !is_valid_thread_label(dataset_id, 64) || !is_valid_thread_label(network_name, 16)
		|| channel < min_channel || channel > max_channel || pan_id == 0
		|| pan_id == u16(0xffff) || !is_nonzero_digest(key_digest) {
		return errors.new_literal(err_invalid_dataset, .invalid_input, 'invalid thread dataset ref')
	}
	return DatasetRef{
		dataset_id:       dataset_id.clone()
		channel:          channel
		pan_id:           pan_id
		network_name:     network_name.clone()
		active_timestamp: active_timestamp
		key_digest:       key_digest
		initialized:      true
	}
}

// CertificationPolicy controls whether an uncertified Thread stack provider is accepted.
// Zero value .unset fails closed.
pub enum CertificationPolicy {
	unset
	require_certified
	allow_uncertified
}

fn is_valid_thread_label(s string, max_len int) bool {
	if s == '' || s.len > max_len {
		return false
	}
	for i := 0; i < s.len; i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

fn is_nonzero_digest(d inspect.Digest) bool {
	if !d.is_valid() {
		return false
	}
	raw := d.bytes()
	for i := 0; i < raw.len; i++ {
		if raw[i] != 0 {
			return true
		}
	}
	return false
}

// validate verifies channel (11..26), non-zero PAN ID, safe UTF-8 ID/name without control bytes, and non-zero key_digest.
pub fn (d &DatasetRef) validate() ! {
	if !d.initialized || !is_valid_thread_label(d.dataset_id, 64)
		|| !is_valid_thread_label(d.network_name, 16) || d.channel < min_channel
		|| d.channel > max_channel || d.pan_id == 0 || d.pan_id == u16(0xffff)
		|| !is_nonzero_digest(d.key_digest) {
		return errors.new_literal(err_invalid_dataset, .invalid_input, 'invalid thread dataset ref')
	}
}

// exposes_raw_key_material reports whether DatasetRef exposes raw master key bytes. Always false.
pub fn (d &DatasetRef) exposes_raw_key_material() bool {
	return false
}

// destroy releases owned DatasetRef strings idempotently under -gc none.
pub fn (mut d DatasetRef) destroy() {
	if !d.initialized {
		return
	}
	unsafe {
		if d.dataset_id != '' {
			d.dataset_id.free()
		}
		if d.network_name != '' {
			d.network_name.free()
		}
	}
	d.initialized = false
}

// NodeInfo captures observed Thread role and link quality with monotonic observation timestamp.
// 0-heap pure value type.
pub struct NodeInfo {
pub:
	rloc16           u16
	role             DeviceRole
	partition_id     u32
	observed_mono_ns u64
	rssi_dbm         i8
	lqi              u8
}

// validate rejects .unset DeviceRole fail-closed.
pub fn (n NodeInfo) validate() ! {
	if n.role == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'node info role must not be unset')
	}
}

// is_fresh reports whether n was observed within max_age_ns of now_mono_ns.
pub fn (n NodeInfo) is_fresh(now_mono_ns u64, max_age_ns u64) bool {
	if n.role == .unset || max_age_ns == 0 || now_mono_ns < n.observed_mono_ns {
		return false
	}
	return (now_mono_ns - n.observed_mono_ns) <= max_age_ns
}

// ThreadAttachFn is the provider callback attaching to a Thread network via opaque DatasetRef.
pub type ThreadAttachFn = fn (voidptr, mut bctx.Context, &DatasetRef) !

// ThreadStatusFn is the provider callback querying observed NodeInfo.
pub type ThreadStatusFn = fn (voidptr, mut bctx.Context) !NodeInfo

// ThreadDetachFn is the provider callback detaching from the Thread mesh.
pub type ThreadDetachFn = fn (voidptr) !

// ThreadProviderRef is a non-owning vtable bridging thread.Network to a Thread stack.
// Zero value ThreadProviderRef{} fails closed.
pub struct ThreadProviderRef {
pub:
	self               voidptr
	attach_fn          ThreadAttachFn = unsafe { nil }
	status_fn          ThreadStatusFn = unsafe { nil }
	detach_fn          ThreadDetachFn = unsafe { nil }
	is_certified_stack bool
	stack_name         string
}

// validate verifies ThreadProviderRef callbacks and stack_name.
pub fn (p ThreadProviderRef) validate() ! {
	if p.attach_fn == unsafe { nil } || p.status_fn == unsafe { nil }
		|| p.detach_fn == unsafe { nil } || p.stack_name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete thread provider ref')
	}
}

// NetworkConfig configures explicit certification policy, status freshness ceiling, and clock.
// Zero value NetworkConfig{} fails closed.
pub struct NetworkConfig {
pub:
	certification_policy CertificationPolicy
	max_status_age_ns    u64
	clock                observe.ClockRef
}

// validate checks NetworkConfig policy, bounds, and clock fail-closed.
pub fn (c NetworkConfig) validate() ! {
	if c.certification_policy == .unset || c.max_status_age_ns == 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid thread network config')
	}
}

// Network manages lifecycle attachment and freshness-checked status over ThreadProviderRef.
// Single owner; call destroy() idempotently under -gc none.
pub struct Network {
mut:
	cfg         NetworkConfig
	provider    ThreadProviderRef
	cur_state   NetworkState
	mtx         &sync.Mutex = unsafe { nil }
	state_mtx   &sync.Mutex = unsafe { nil }
	initialized bool
}

fn check_thread_ctx(ctx &bctx.Context) ! {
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

fn map_thread_provider_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == err_canceled || code == bctx.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'thread operation canceled')
	}
	if code == err_deadline_exceeded || code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'thread operation deadline exceeded')
	}
	if code == err_invalid_dataset {
		return errors.new_literal(err_invalid_dataset, .invalid_input, 'invalid thread dataset')
	}
	if code == err_uncertified_stack {
		return errors.new_literal(err_uncertified_stack, .conflict, 'uncertified thread stack')
	}
	if code == err_invalid_state {
		return errors.new_literal(err_invalid_state, .conflict, 'invalid thread state')
	}
	return errors.new_literal(err_provider_failed, .unavailable, 'thread provider failed')
}

// new_network validates cfg and provider (rejecting uncertified stacks when required).
pub fn new_network(cfg NetworkConfig, provider ThreadProviderRef) !Network {
	cfg.validate()!
	provider.validate()!
	if cfg.certification_policy == .require_certified && !provider.is_certified_stack {
		return errors.new_literal(err_uncertified_stack, .conflict, 'certified thread stack required')
	}
	return Network{
		cfg:         cfg
		provider:    provider
		cur_state:   .uncommissioned
		mtx:         sync.new_mutex()
		state_mtx:   sync.new_mutex()
		initialized: true
	}
}

fn (n &Network) load_state() NetworkState {
	mut sm := n.state_mtx
	sm.lock()
	st := n.cur_state
	sm.unlock()
	return st
}

fn (mut n Network) store_state(st NetworkState) {
	n.state_mtx.lock()
	n.cur_state = st
	n.state_mtx.unlock()
}

// attach validates dataset and attaches to the Thread mesh through provider.
pub fn (mut n Network) attach(mut ctx bctx.Context, dataset &DatasetRef) ! {
	if !n.initialized || n.mtx == unsafe { nil } || n.state_mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'thread network not initialized')
	}
	check_thread_ctx(&ctx)!
	if dataset == unsafe { nil } {
		return errors.new_literal(err_invalid_dataset, .invalid_input, 'nil thread dataset')
	}
	dataset.validate()!
	n.mtx.lock()
	defer {
		n.mtx.unlock()
	}
	if !n.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'thread network not initialized')
	}
	n.provider.attach_fn(n.provider.self, mut ctx, dataset) or {
		return map_thread_provider_err(err)
	}
	n.store_state(.attached)
}

// status queries NodeInfo from provider and fails closed if the sample is stale.
pub fn (mut n Network) status(mut ctx bctx.Context) !NodeInfo {
	if !n.initialized || n.mtx == unsafe { nil } || n.state_mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'thread network not initialized')
	}
	check_thread_ctx(&ctx)!
	n.mtx.lock()
	defer {
		n.mtx.unlock()
	}
	if !n.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'thread network not initialized')
	}
	if n.load_state() != .attached {
		return errors.new_literal(err_invalid_state, .conflict, 'thread network is not attached')
	}
	info := n.provider.status_fn(n.provider.self, mut ctx) or {
		return map_thread_provider_err(err)
	}
	info.validate()!
	now_ns := n.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'thread clock failed')
	}
	if !info.is_fresh(now_ns, n.cfg.max_status_age_ns) {
		return errors.new_literal(err_stale_status, .timeout, 'thread node info is stale')
	}
	return info
}

// detach disconnects from the Thread mesh and transitions to .commissioned_offline.
pub fn (mut n Network) detach() ! {
	if !n.initialized || n.mtx == unsafe { nil } || n.state_mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'thread network not initialized')
	}
	n.mtx.lock()
	defer {
		n.mtx.unlock()
	}
	if !n.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'thread network not initialized')
	}
	if n.load_state() != .attached {
		return errors.new_literal(err_invalid_state, .conflict, 'thread network is not attached')
	}
	n.provider.detach_fn(n.provider.self) or { return map_thread_provider_err(err) }
	n.store_state(.commissioned_offline)
}

// state returns the current NetworkState of n under state_mtx (safe to call from provider callbacks).
pub fn (n &Network) state() NetworkState {
	if !n.initialized || n.state_mtx == unsafe { nil } {
		return .unset
	}
	return n.load_state()
}

// destroy releases owned Network state idempotently under -gc none.
pub fn (mut n Network) destroy() {
	if !n.initialized {
		return
	}
	n.initialized = false
	if n.state_mtx != unsafe { nil } {
		n.state_mtx.destroy()
		unsafe {
			free(n.state_mtx)
		}
		n.state_mtx = unsafe { nil }
	}
	if n.mtx != unsafe { nil } {
		n.mtx.destroy()
		unsafe {
			free(n.mtx)
		}
		n.mtx = unsafe { nil }
	}
	n.cur_state = .unset
}
