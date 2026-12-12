// Module matter provides a Matter application interoperability adapter enforcing
// Fabric trust scopes, schema-versioned Clusters, typed Attributes with units
// and SampleQuality, and ACL privilege gates over MatterProviderRef
// (V6 surface: net.matter).
module matter

import base.context as bctx
import base.errors
import codec.schema
import embedded.hal
import inspect
import math
import observe
import security
import sync
import wire.threadmesh

// Disjoint stable error codes for module wire.matter (130800..130899).
pub const err_invalid_config = 130801
pub const err_uninitialized = 130802
pub const err_fabric_mismatch = 130803
pub const err_acl_denied = 130804
pub const err_read_only = 130805
pub const err_type_mismatch = 130806
pub const err_schema_mismatch = 130807
pub const err_limit_exceeded = 130808
pub const err_canceled = 130809
pub const err_deadline_exceeded = 130810
pub const err_provider_failed = 130811
pub const err_attribute_not_found = 130812

// AccessPrivilege defines ordered Matter ACL privilege levels. Zero value .unset fails closed.
pub enum AccessPrivilege {
	unset
	view
	operate
	manage
	administer
}

// satisfies reports true iff p meets or exceeds required privilege.
pub fn (p AccessPrivilege) satisfies(required AccessPrivilege) bool {
	if p == .unset || required == .unset {
		return false
	}
	return int(p) >= int(required)
}

// AttributeKind enumerates supported Matter attribute scalar/buffer value types.
// Zero value .unset fails closed.
pub enum AttributeKind {
	unset
	bool_t
	i64_t
	u64_t
	f64_t
	string_t
	bytes_t
}

// Fabric represents a Matter administrative trust domain identified by root CA digest.
// Call destroy() on owned Fabrics under -gc none.
pub struct Fabric {
pub:
	fabric_id      u64
	compressed_id  u64
	label          string
	root_ca_digest inspect.Digest
mut:
	owned bool
}

// validate verifies non-zero fabric_id, compressed_id, label, and root_ca_digest.
pub fn (f &Fabric) validate() ! {
	if f.fabric_id == 0 || f.compressed_id == 0 || f.label == ''
		|| !is_nonzero_digest(f.root_ca_digest) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter fabric')
	}
}

// new_fabric constructs a validated owned Fabric cloning label.
pub fn new_fabric(fabric_id u64, compressed_id u64, label string, root_ca_digest inspect.Digest) !Fabric {
	if fabric_id == 0 || compressed_id == 0 || label == '' || !is_nonzero_digest(root_ca_digest) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter fabric')
	}
	return Fabric{
		fabric_id:      fabric_id
		compressed_id:  compressed_id
		label:          clone_str(label)
		root_ca_digest: root_ca_digest
		owned:          true
	}
}

// clone_owned allocates an independent owned copy of f.
pub fn (f &Fabric) clone_owned() !Fabric {
	f.validate()!
	return new_fabric(f.fabric_id, f.compressed_id, f.label, f.root_ca_digest)
}

// matches reports true iff both numeric fabric_id and root_ca_digest match (prevents cross-root spoofing).
pub fn (f &Fabric) matches(other &Fabric) bool {
	return f.fabric_id != 0 && f.fabric_id == other.fabric_id && is_nonzero_digest(f.root_ca_digest)
		&& is_nonzero_digest(other.root_ca_digest) && f.root_ca_digest.equal(other.root_ca_digest)
}

// destroy releases owned Fabric label idempotently under -gc none.
pub fn (mut f Fabric) destroy() {
	if !f.owned {
		return
	}
	f.owned = false
	free_str_only(f.label)
	f = Fabric{}
}

// Cluster identifies a Matter application cluster and its explicit schema revision.
// Call destroy() on owned Clusters under -gc none.
pub struct Cluster {
pub:
	endpoint_id    u16
	cluster_id     u32
	name           string
	revision       u16
	schema_version schema.SchemaVersion
mut:
	owned bool
}

// validate verifies non-empty name, non-zero revision, and valid SchemaVersion.
pub fn (c &Cluster) validate() ! {
	if c.name == '' || c.revision == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter cluster')
	}
	c.schema_version.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter cluster schema version')
	}
}

// destroy releases owned Cluster name idempotently under -gc none.
pub fn (mut c Cluster) destroy() {
	if !c.owned {
		return
	}
	c.owned = false
	free_str_only(c.name)
	c = Cluster{}
}

// AttributeSpec describes a Matter cluster attribute's type, unit, privilege, and writability.
// Call destroy() on owned AttributeSpecs under -gc none.
pub struct AttributeSpec {
pub:
	cluster_id    u32
	attribute_id  u32
	name          string
	kind          AttributeKind
	unit          string
	min_privilege AccessPrivilege
	writable      bool
mut:
	owned bool
}

// validate verifies name, kind, and minimum ACL privilege fail-closed.
pub fn (a &AttributeSpec) validate() ! {
	if a.name == '' || a.kind == .unset || a.min_privilege == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter attribute spec')
	}
}

// destroy releases owned AttributeSpec strings idempotently under -gc none.
pub fn (mut a AttributeSpec) destroy() {
	if !a.owned {
		return
	}
	a.owned = false
	free_str_only(a.name)
	free_str_only(a.unit)
	a = AttributeSpec{}
}

// AttributeValue holds a typed Matter attribute reading or write payload with unit and SampleQuality.
// External providers construct owned values via new_attribute_value. Call destroy() under -gc none.
pub struct AttributeValue {
pub:
	cluster_id       u32
	attribute_id     u32
	kind             AttributeKind
	bool_v           bool
	i64_v            i64
	u64_v            u64
	f64_v            f64
	string_v         string
	bytes_v          []u8
	unit             string
	quality          hal.SampleQuality
	observed_mono_ns u64
mut:
	owned bool
}

// new_attribute_value validates and deep-clones string_v, bytes_v, and unit into an owned AttributeValue.
pub fn new_attribute_value(val AttributeValue, max_bytes int) !AttributeValue {
	val.validate(max_bytes)!
	return AttributeValue{
		cluster_id:       val.cluster_id
		attribute_id:     val.attribute_id
		kind:             val.kind
		bool_v:           val.bool_v
		i64_v:            val.i64_v
		u64_v:            val.u64_v
		f64_v:            val.f64_v
		string_v:         clone_str(val.string_v)
		bytes_v:          clone_bytes(val.bytes_v)
		unit:             clone_str(val.unit)
		quality:          val.quality
		observed_mono_ns: val.observed_mono_ns
		owned:            true
	}
}

// validate checks kind, SampleQuality, finite float, and string/byte payload ceiling.
pub fn (v &AttributeValue) validate(max_bytes int) ! {
	if v.kind == .unset || v.quality == .unset || max_bytes <= 0 {
		return errors.new_literal(err_type_mismatch, .invalid_input, 'invalid matter attribute value')
	}
	if v.kind == .f64_t && (math.is_nan(v.f64_v) || math.is_inf(v.f64_v, 0)) {
		return errors.new_literal(err_type_mismatch, .invalid_input, 'non-finite matter attribute float')
	}
	if v.bytes_v.len > max_bytes || v.string_v.len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'matter attribute payload exceeds limit')
	}
}

// destroy releases owned AttributeValue buffers idempotently under -gc none.
pub fn (mut v AttributeValue) destroy() {
	if !v.owned {
		return
	}
	v.owned = false
	free_str_only(v.string_v)
	free_str_only(v.unit)
	if v.bytes_v.cap > 0 {
		unsafe { v.bytes_v.free() }
	}
	v = AttributeValue{}
}

// AclEntry binds an authenticated Fabric + principal subject + cluster to a granted AccessPrivilege
// inside Node's trusted ACL table (callers cannot self-assert privilege on read/write/invoke).
pub struct AclEntry {
pub:
	fabric_id      u64
	root_ca_digest inspect.Digest
	subject        string
	cluster_id     u32
	privilege      AccessPrivilege
mut:
	owned bool
}

// validate verifies non-zero fabric_id, valid root_ca_digest, non-empty subject, and non-unset privilege.
pub fn (e AclEntry) validate() ! {
	if e.fabric_id == 0 || !is_nonzero_digest(e.root_ca_digest) || e.subject == ''
		|| e.privilege == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter acl entry')
	}
}

// destroy releases owned AclEntry subject idempotently under -gc none.
pub fn (mut e AclEntry) destroy() {
	if !e.owned {
		return
	}
	e.owned = false
	free_str_only(e.subject)
	e = AclEntry{}
}

// MatterCommissionFn is the provider callback commissioning a Matter node into a Fabric.
// has_thread indicates whether thread_dataset carries a valid Thread dataset (false for Wi-Fi/Ethernet nodes).
pub type MatterCommissionFn = fn (voidptr, mut bctx.Context, &Fabric, u64, bool, &threadmesh.DatasetRef) !

// MatterReadFn is the provider callback reading a cluster attribute for an authorized principal.
pub type MatterReadFn = fn (voidptr, mut bctx.Context, u64, u64, &security.Principal, &Cluster, &AttributeSpec) !AttributeValue

// MatterWriteFn is the provider callback writing a cluster attribute for an authorized principal.
pub type MatterWriteFn = fn (voidptr, mut bctx.Context, u64, u64, &security.Principal, &Cluster, &AttributeSpec, &AttributeValue) !

// MatterInvokeFn is the provider callback invoking a Matter cluster command for an authorized principal.
pub type MatterInvokeFn = fn (voidptr, mut bctx.Context, u64, u64, &security.Principal, &Cluster, u32, []u8) ![]u8

// MatterProviderRef is a non-owning vtable bridging matter.Node to a Matter SDK/controller.
// Zero value MatterProviderRef{} fails closed.
pub struct MatterProviderRef {
pub:
	self          voidptr
	commission_fn MatterCommissionFn = unsafe { nil }
	read_fn       MatterReadFn       = unsafe { nil }
	write_fn      MatterWriteFn      = unsafe { nil }
	invoke_fn     MatterInvokeFn     = unsafe { nil }
	name          string
}

// validate verifies MatterProviderRef callbacks and name.
pub fn (p MatterProviderRef) validate() ! {
	if p.commission_fn == unsafe { nil } || p.read_fn == unsafe { nil }
		|| p.write_fn == unsafe { nil } || p.invoke_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete matter provider ref')
	}
}

// NodeConfig configures Matter node attribute payload bounds, ACL/attribute registry caps, and clock.
// Zero value NodeConfig{} fails closed.
pub struct NodeConfig {
pub:
	max_value_bytes int
	max_acl_entries int
	max_attributes  int
	clock           observe.ClockRef
}

// validate checks NodeConfig bounds and clock fail-closed.
pub fn (c NodeConfig) validate() ! {
	if c.max_value_bytes <= 0 || c.max_acl_entries <= 0 || c.max_attributes <= 0
		|| !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter node config')
	}
}

// Node represents a commissioned Matter node scoped to one Fabric with trusted local ACL and attribute metadata.
// Deep-clones Fabric on construction. Single owner; call destroy() idempotently under -gc none.
pub struct Node {
mut:
	cfg         NodeConfig
	fabric      Fabric
	id          u64
	provider    MatterProviderRef
	acls        []AclEntry
	attrs       []AttributeSpec
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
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

fn check_matter_ctx(ctx &bctx.Context) ! {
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

// commission_node commissions node_id into fabric through provider (optional Thread dataset when has_thread is true).
pub fn commission_node(mut ctx bctx.Context, cfg NodeConfig, fabric &Fabric, node_id u64, has_thread bool, thread_dataset &threadmesh.DatasetRef, provider MatterProviderRef) !Node {
	check_matter_ctx(ctx)!
	cfg.validate()!
	if fabric == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'fabric must not be nil')
	}
	fabric.validate()!
	if node_id == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'node_id must be non-zero')
	}
	provider.validate()!
	if has_thread {
		if thread_dataset == unsafe { nil } {
			return errors.new_literal(err_invalid_config, .invalid_input, 'thread_dataset required when has_thread is true')
		}
		thread_dataset.validate() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid thread dataset')
		}
	}
	provider.commission_fn(provider.self, mut ctx, fabric, node_id, has_thread, thread_dataset) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'matter provider commission failed')
	}
	mut cloned_fabric := fabric.clone_owned()!
	mut ok := false
	defer {
		if !ok {
			cloned_fabric.destroy()
		}
	}
	mut acls := []AclEntry{cap: cfg.max_acl_entries}
	unsafe { acls.flags.set(.noslices) }
	mut attrs := []AttributeSpec{cap: cfg.max_attributes}
	unsafe { attrs.flags.set(.noslices) }
	mtx := sync.new_mutex()
	ok = true
	return Node{
		cfg:         cfg
		fabric:      cloned_fabric
		id:          node_id
		provider:    provider
		acls:        acls
		attrs:       attrs
		mtx:         mtx
		initialized: true
	}
}

// grant_acl registers a trusted ACL entry bound to n's Fabric (rejects cross-fabric entries).
pub fn (mut n Node) grant_acl(entry AclEntry) ! {
	if !n.initialized || n.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized matter node')
	}
	entry.validate()!
	if entry.fabric_id != n.fabric.fabric_id || !entry.root_ca_digest.equal(n.fabric.root_ca_digest) {
		return errors.new_literal(err_fabric_mismatch, .conflict, 'acl entry fabric mismatch')
	}
	n.mtx.lock()
	defer {
		n.mtx.unlock()
	}
	if n.acls.len >= n.cfg.max_acl_entries {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'matter acl table full')
	}
	n.acls << AclEntry{
		fabric_id:      entry.fabric_id
		root_ca_digest: entry.root_ca_digest
		subject:        clone_str(entry.subject)
		cluster_id:     entry.cluster_id
		privilege:      entry.privilege
		owned:          true
	}
}

// register_attribute registers trusted attribute metadata (kind, min_privilege, writable) on n.
pub fn (mut n Node) register_attribute(spec AttributeSpec) ! {
	if !n.initialized || n.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized matter node')
	}
	spec.validate()!
	n.mtx.lock()
	defer {
		n.mtx.unlock()
	}
	if n.attrs.len >= n.cfg.max_attributes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'matter attribute registry full')
	}
	for existing in n.attrs {
		if existing.cluster_id == spec.cluster_id && existing.attribute_id == spec.attribute_id {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate matter attribute')
		}
	}
	n.attrs << AttributeSpec{
		cluster_id:    spec.cluster_id
		attribute_id:  spec.attribute_id
		name:          clone_str(spec.name)
		kind:          spec.kind
		unit:          clone_str(spec.unit)
		min_privilege: spec.min_privilege
		writable:      spec.writable
		owned:         true
	}
}

fn (n &Node) resolve_privilege_locked(principal_subject string, cluster_id u32) AccessPrivilege {
	mut best := AccessPrivilege.unset
	for e in n.acls {
		if e.fabric_id == n.fabric.fabric_id && e.root_ca_digest.equal(n.fabric.root_ca_digest)
			&& e.subject == principal_subject && e.cluster_id == cluster_id {
			if int(e.privilege) > int(best) {
				best = e.privilege
			}
		}
	}
	return best
}

fn (n &Node) find_attr_index_locked(cluster_id u32, attribute_id u32) ?int {
	for i, a in n.attrs {
		if a.cluster_id == cluster_id && a.attribute_id == attribute_id {
			return i
		}
	}
	return none
}

// read verifies caller_fabric (ID + root_ca_digest), resolves privilege from n's trusted ACL for principal,
// resolves attribute metadata from n's registry, and reads via provider only if authorized.
pub fn (mut n Node) read(mut ctx bctx.Context, caller_fabric &Fabric, principal &security.Principal, cluster &Cluster, attribute_id u32) !AttributeValue {
	if !n.initialized || n.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized matter node')
	}
	check_matter_ctx(ctx)!
	if caller_fabric == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'caller_fabric must not be nil')
	}
	caller_fabric.validate()!
	if principal == unsafe { nil } {
		return errors.new_literal(err_acl_denied, .conflict, 'principal must not be nil')
	}
	principal.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_acl_denied, .conflict, 'invalid matter principal')
	}
	if cluster == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'cluster must not be nil')
	}
	cluster.validate()!
	if !n.fabric.matches(caller_fabric) {
		return errors.new_literal(err_fabric_mismatch, .conflict, 'matter fabric mismatch')
	}
	n.mtx.lock()
	idx := n.find_attr_index_locked(cluster.cluster_id, attribute_id) or {
		n.mtx.unlock()
		return errors.new_literal(err_attribute_not_found, .not_found, 'matter attribute not found')
	}
	spec_ptr := &n.attrs[idx]
	granted := n.resolve_privilege_locked(principal.subject, cluster.cluster_id)
	n.mtx.unlock()
	if !granted.satisfies(spec_ptr.min_privilege) {
		return errors.new_literal(err_acl_denied, .conflict, 'matter acl privilege denied')
	}
	mut val := n.provider.read_fn(n.provider.self, mut ctx, n.fabric.fabric_id, n.id,
		principal, cluster, spec_ptr) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'matter provider read failed')
	}
	val.validate(n.cfg.max_value_bytes) or {
		val.destroy()
		return err
	}
	if val.kind != spec_ptr.kind || val.cluster_id != cluster.cluster_id
		|| val.attribute_id != attribute_id {
		val.destroy()
		return errors.new_literal(err_type_mismatch, .invalid_input, 'matter provider attribute type or id mismatch')
	}
	return val
}

// write verifies caller_fabric, resolves trusted ACL privilege & attribute writability/type, and writes via provider.
pub fn (mut n Node) write(mut ctx bctx.Context, caller_fabric &Fabric, principal &security.Principal, cluster &Cluster, attribute_id u32, val &AttributeValue) ! {
	if !n.initialized || n.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized matter node')
	}
	check_matter_ctx(ctx)!
	if caller_fabric == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'caller_fabric must not be nil')
	}
	caller_fabric.validate()!
	if principal == unsafe { nil } {
		return errors.new_literal(err_acl_denied, .conflict, 'principal must not be nil')
	}
	principal.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_acl_denied, .conflict, 'invalid matter principal')
	}
	if cluster == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'cluster must not be nil')
	}
	cluster.validate()!
	if val == unsafe { nil } {
		return errors.new_literal(err_type_mismatch, .invalid_input, 'attribute value must not be nil')
	}
	if !n.fabric.matches(caller_fabric) {
		return errors.new_literal(err_fabric_mismatch, .conflict, 'matter fabric mismatch')
	}
	n.mtx.lock()
	idx := n.find_attr_index_locked(cluster.cluster_id, attribute_id) or {
		n.mtx.unlock()
		return errors.new_literal(err_attribute_not_found, .not_found, 'matter attribute not found')
	}
	spec_ptr := &n.attrs[idx]
	granted := n.resolve_privilege_locked(principal.subject, cluster.cluster_id)
	n.mtx.unlock()
	if !granted.satisfies(spec_ptr.min_privilege) {
		return errors.new_literal(err_acl_denied, .conflict, 'matter acl privilege denied')
	}
	if !spec_ptr.writable {
		return errors.new_literal(err_read_only, .conflict, 'matter attribute is read-only')
	}
	val.validate(n.cfg.max_value_bytes)!
	if val.kind != spec_ptr.kind || val.cluster_id != cluster.cluster_id
		|| val.attribute_id != attribute_id {
		return errors.new_literal(err_type_mismatch, .invalid_input, 'matter attribute write type or id mismatch')
	}
	n.provider.write_fn(n.provider.self, mut ctx, n.fabric.fabric_id, n.id, principal,
		cluster, spec_ptr, val) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'matter provider write failed')
	}
}

// invoke verifies caller_fabric and trusted ACL privilege (>= min_privilege) before executing command_id.
pub fn (mut n Node) invoke(mut ctx bctx.Context, caller_fabric &Fabric, principal &security.Principal, cluster &Cluster, command_id u32, min_privilege AccessPrivilege, payload []u8) ![]u8 {
	if !n.initialized || n.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized matter node')
	}
	check_matter_ctx(ctx)!
	if caller_fabric == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'caller_fabric must not be nil')
	}
	caller_fabric.validate()!
	if principal == unsafe { nil } {
		return errors.new_literal(err_acl_denied, .conflict, 'principal must not be nil')
	}
	principal.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_acl_denied, .conflict, 'invalid matter principal')
	}
	if cluster == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'cluster must not be nil')
	}
	cluster.validate()!
	if min_privilege == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'min_privilege must not be unset')
	}
	if min_privilege == .view {
		return errors.new_literal(err_acl_denied, .conflict, 'matter invoke requires privilege above view')
	}
	if !n.fabric.matches(caller_fabric) {
		return errors.new_literal(err_fabric_mismatch, .conflict, 'matter fabric mismatch')
	}
	n.mtx.lock()
	granted := n.resolve_privilege_locked(principal.subject, cluster.cluster_id)
	n.mtx.unlock()
	if !granted.satisfies(min_privilege) {
		return errors.new_literal(err_acl_denied, .conflict, 'matter acl privilege denied')
	}
	if payload.len > n.cfg.max_value_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'matter command payload exceeds limit')
	}
	mut result := n.provider.invoke_fn(n.provider.self, mut ctx, n.fabric.fabric_id, n.id,
		principal, cluster, command_id, payload) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'matter provider invoke failed')
	}
	if result.len > n.cfg.max_value_bytes {
		unsafe {
			if result.cap > 0 || result.data != nil {
				result.free()
			}
		}
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'matter command response exceeds limit')
	}
	return result
}

// fabric_id returns the Matter fabric identifier bound to n.
pub fn (n &Node) fabric_id() u64 {
	return n.fabric.fabric_id
}

// node_id returns the commissioned Matter node identifier bound to n.
pub fn (n &Node) node_id() u64 {
	return n.id
}

// destroy releases owned Node state idempotently under -gc none.
pub fn (mut n Node) destroy() {
	if !n.initialized {
		return
	}
	n.initialized = false
	for mut e in n.acls {
		e.destroy()
	}
	if n.acls.cap > 0 {
		unsafe { n.acls.free() }
	}
	for mut a in n.attrs {
		a.destroy()
	}
	if n.attrs.cap > 0 {
		unsafe { n.attrs.free() }
	}
	n.fabric.destroy()
	if n.mtx != unsafe { nil } {
		n.mtx.destroy()
		unsafe { free(n.mtx) }
		n.mtx = unsafe { nil }
	}
	n = Node{}
}
