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
	_ = dataset_id
	_ = channel
	_ = pan_id
	_ = network_name
	_ = active_timestamp
	_ = key_digest
	return errors.new_literal(err_invalid_dataset, .unsupported, 'not implemented')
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
	raw := d.raw_bytes()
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
	initialized bool
}

// new_network validates cfg and provider (rejecting uncertified stacks when required).
pub fn new_network(cfg NetworkConfig, provider ThreadProviderRef) !Network {
	_ = cfg
	_ = provider
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// attach validates dataset and attaches to the Thread mesh through provider.
pub fn (mut n Network) attach(mut ctx bctx.Context, dataset &DatasetRef) ! {
	_ = ctx
	_ = dataset
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// status queries NodeInfo from provider and fails closed if the sample is stale.
pub fn (mut n Network) status(mut ctx bctx.Context) !NodeInfo {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// detach disconnects from the Thread mesh and transitions to .commissioned_offline.
pub fn (mut n Network) detach() ! {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// state returns the current NetworkState of n.
pub fn (n &Network) state() NetworkState {
	if !n.initialized {
		return .unset
	}
	return n.cur_state
}

// destroy releases owned Network state idempotently under -gc none.
pub fn (mut n Network) destroy() {
	if !n.initialized {
		return
	}
	n.initialized = false
}
