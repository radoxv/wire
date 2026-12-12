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
	if f.fabric_id == 0 || f.compressed_id == 0 || f.label == '' || !f.root_ca_digest.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter fabric')
	}
}

// new_fabric constructs a validated owned Fabric cloning label.
pub fn new_fabric(fabric_id u64, compressed_id u64, label string, root_ca_digest inspect.Digest) !Fabric {
	_ = fabric_id
	_ = compressed_id
	_ = label
	_ = root_ca_digest
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// clone_owned allocates an independent owned copy of f.
pub fn (f &Fabric) clone_owned() !Fabric {
	f.validate()!
	return new_fabric(f.fabric_id, f.compressed_id, f.label, f.root_ca_digest)
}

// matches reports true iff both numeric fabric_id and root_ca_digest match (prevents cross-root spoofing).
pub fn (f &Fabric) matches(other &Fabric) bool {
	return f.fabric_id != 0 && f.fabric_id == other.fabric_id && f.root_ca_digest.is_valid()
		&& other.root_ca_digest.is_valid() && f.root_ca_digest.equal(other.root_ca_digest)
}

// destroy releases owned Fabric label idempotently under -gc none.
pub fn (mut f Fabric) destroy() {
	if !f.owned {
		return
	}
	f.owned = false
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
	_ = val
	_ = max_bytes
	return errors.new_literal(err_type_mismatch, .unsupported, 'not implemented')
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
	if e.fabric_id == 0 || !e.root_ca_digest.is_valid() || e.subject == '' || e.privilege == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid matter acl entry')
	}
}

// destroy releases owned AclEntry subject idempotently under -gc none.
pub fn (mut e AclEntry) destroy() {
	if !e.owned {
		return
	}
	e.owned = false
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

// commission_node commissions node_id into fabric through provider (optional Thread dataset when has_thread is true).
pub fn commission_node(mut ctx bctx.Context, cfg NodeConfig, fabric &Fabric, node_id u64, has_thread bool, thread_dataset &threadmesh.DatasetRef, provider MatterProviderRef) !Node {
	_ = ctx
	_ = cfg
	_ = fabric
	_ = node_id
	_ = has_thread
	_ = thread_dataset
	_ = provider
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// grant_acl registers a trusted ACL entry bound to n's Fabric (rejects cross-fabric entries).
pub fn (mut n Node) grant_acl(entry AclEntry) ! {
	_ = entry
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// register_attribute registers trusted attribute metadata (kind, min_privilege, writable) on n.
pub fn (mut n Node) register_attribute(spec AttributeSpec) ! {
	_ = spec
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// read verifies caller_fabric (ID + root_ca_digest), resolves privilege from n's trusted ACL for principal,
// resolves attribute metadata from n's registry, and reads via provider only if authorized.
pub fn (mut n Node) read(mut ctx bctx.Context, caller_fabric &Fabric, principal &security.Principal, cluster &Cluster, attribute_id u32) !AttributeValue {
	_ = ctx
	_ = caller_fabric
	_ = principal
	_ = cluster
	_ = attribute_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// write verifies caller_fabric, resolves trusted ACL privilege & attribute writability/type, and writes via provider.
pub fn (mut n Node) write(mut ctx bctx.Context, caller_fabric &Fabric, principal &security.Principal, cluster &Cluster, attribute_id u32, val &AttributeValue) ! {
	_ = ctx
	_ = caller_fabric
	_ = principal
	_ = cluster
	_ = attribute_id
	_ = val
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// invoke verifies caller_fabric and trusted ACL privilege (>= min_privilege) before executing command_id.
pub fn (mut n Node) invoke(mut ctx bctx.Context, caller_fabric &Fabric, principal &security.Principal, cluster &Cluster, command_id u32, min_privilege AccessPrivilege, payload []u8) ![]u8 {
	_ = ctx
	_ = caller_fabric
	_ = principal
	_ = cluster
	_ = command_id
	_ = min_privilege
	_ = payload
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
}
