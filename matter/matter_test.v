module matter

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import inspect
import math
import observe
import security
import time
import wire.threadmesh

struct MockMatterProvider {
mut:
	commission_calls int
	read_calls       int
	write_calls      int
	invoke_calls     int
	fail_commission  bool
	fail_read        bool
	fail_write       bool
	fail_invoke      bool
	bad_read_kind    bool
	bad_read_id      bool
	oversized_read   bool
	oversized_invoke bool
	stored_i64       i64 = 2150
}

fn mock_matter_commission(self voidptr, mut ctx bctx.Context, fabric &Fabric, node_id u64, has_thread bool, thread_dataset &threadmesh.DatasetRef) ! {
	_ = ctx
	_ = fabric
	_ = node_id
	_ = has_thread
	_ = thread_dataset
	mut m := unsafe { &MockMatterProvider(self) }
	m.commission_calls++
	if m.fail_commission {
		return errors.new_literal(err_provider_failed, .unavailable, 'commission fail')
	}
}

fn mock_matter_read(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &Cluster, spec &AttributeSpec) !AttributeValue {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	mut m := unsafe { &MockMatterProvider(self) }
	m.read_calls++
	if m.fail_read {
		return errors.new_literal(err_provider_failed, .unavailable, 'read fail')
	}
	if m.bad_read_kind {
		return new_attribute_value(AttributeValue{
			cluster_id:   cluster.cluster_id
			attribute_id: spec.attribute_id
			kind:         .bool_t
			bool_v:       true
			quality:      .valid
		}, 64)
	}
	if m.bad_read_id {
		return new_attribute_value(AttributeValue{
			cluster_id:   cluster.cluster_id + 1
			attribute_id: spec.attribute_id + 1
			kind:         spec.kind
			i64_v:        m.stored_i64
			unit:         spec.unit
			quality:      .valid
		}, 64)
	}
	if m.oversized_read {
		mut big := []u8{len: 128, init: u8(0x41)}
		defer {
			unsafe { big.free() }
		}
		return new_attribute_value(AttributeValue{
			cluster_id:   cluster.cluster_id
			attribute_id: spec.attribute_id
			kind:         .bytes_t
			bytes_v:      big
			quality:      .valid
		}, 256)
	}
	return new_attribute_value(AttributeValue{
		cluster_id:       cluster.cluster_id
		attribute_id:     spec.attribute_id
		kind:             spec.kind
		i64_v:            m.stored_i64
		unit:             spec.unit
		quality:          .valid
		observed_mono_ns: 1000
	}, 64)
}

fn mock_matter_write(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &Cluster, spec &AttributeSpec, val &AttributeValue) ! {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	_ = cluster
	_ = spec
	mut m := unsafe { &MockMatterProvider(self) }
	m.write_calls++
	if m.fail_write {
		return errors.new_literal(err_provider_failed, .unavailable, 'write fail')
	}
	if val.kind == .i64_t {
		m.stored_i64 = val.i64_v
	}
}

fn mock_matter_invoke(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &Cluster, command_id u32, payload []u8) ![]u8 {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	_ = cluster
	_ = command_id
	mut m := unsafe { &MockMatterProvider(self) }
	m.invoke_calls++
	if m.fail_invoke {
		return errors.new_literal(err_provider_failed, .unavailable, 'invoke fail')
	}
	if m.oversized_invoke {
		return []u8{len: 128, init: u8(0x55)}
	}
	mut out := []u8{len: payload.len}
	for i, b in payload {
		out[i] = b ^ u8(0xff)
	}
	return out
}

fn sample_digest_a() inspect.Digest {
	seed := [u8(0x11), 0x22, 0x33]
	defer {
		unsafe { seed.free() }
	}
	return inspect.sha256_bytes(seed)
}

fn sample_digest_b() inspect.Digest {
	seed := [u8(0x44), 0x55, 0x66]
	defer {
		unsafe { seed.free() }
	}
	return inspect.sha256_bytes(seed)
}

fn all_zero_digest() inspect.Digest {
	return inspect.digest_from_hex('0000000000000000000000000000000000000000000000000000000000000000') or {
		panic(err)
	}
}

fn make_provider(mut m MockMatterProvider) MatterProviderRef {
	return MatterProviderRef{
		self:          &m
		commission_fn: mock_matter_commission
		read_fn:       mock_matter_read
		write_fn:      mock_matter_write
		invoke_fn:     mock_matter_invoke
		name:          'mock-matter'
	}
}

fn test_fabric_and_attribute_value_validation() ! {
	da := sample_digest_a()
	db := sample_digest_b()
	mut f1 := new_fabric(1, 0xaa01, 'home', da)!
	defer {
		f1.destroy()
	}
	f1.validate()!
	mut f1_clone := f1.clone_owned()!
	defer {
		f1_clone.destroy()
	}
	assert f1.matches(&f1_clone)

	mut f_diff_root := new_fabric(1, 0xaa01, 'home-evil', db)!
	defer {
		f_diff_root.destroy()
	}
	assert !f1.matches(&f_diff_root)

	if _ := new_fabric(0, 1, 'bad', da) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := new_fabric(1, 1, 'bad', inspect.Digest{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := new_fabric(1, 1, 'bad', all_zero_digest()) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	f1.destroy()
	f1.destroy()

	// AttributeValue validation
	mut av := new_attribute_value(AttributeValue{
		cluster_id:   0x0402
		attribute_id: 0x0000
		kind:         .string_t
		string_v:     'ok'
		unit:         'C'
		quality:      .valid
	}, 16)!
	defer {
		av.destroy()
	}
	av.destroy()
	av.destroy()

	if _ := new_attribute_value(AttributeValue{
		kind:    .f64_t
		f64_v:   math.nan()
		quality: .valid
	}, 16)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_type_mismatch
		errors.destroy_error(err)
	}
	if _ := new_attribute_value(AttributeValue{
		kind:    .f64_t
		f64_v:   math.inf(1)
		quality: .valid
	}, 16)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_type_mismatch
		errors.destroy_error(err)
	}
	mut big := []u8{len: 9, init: u8(1)}
	defer {
		unsafe { big.free() }
	}
	if _ := new_attribute_value(AttributeValue{
		kind:    .bytes_t
		bytes_v: big
		quality: .valid
	}, 8)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_node_commission_acl_read_write_invoke() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	da := sample_digest_a()
	db := sample_digest_b()

	mut f_home := new_fabric(10, 0x1001, 'home', da)!
	defer {
		f_home.destroy()
	}
	mut f_other := new_fabric(20, 0x2001, 'other', db)!
	defer {
		f_other.destroy()
	}
	mut f_spoof := new_fabric(10, 0x1001, 'spoof', db)!
	defer {
		f_spoof.destroy()
	}

	cfg := NodeConfig{
		max_value_bytes: 32
		max_acl_entries: 4
		max_attributes:  4
		clock:           clk
	}
	mut mock := MockMatterProvider{}
	prov := make_provider(mut mock)
	mut root := bctx.background()

	// Thread dataset required when has_thread == true
	if _ := commission_node(mut root, cfg, &f_home, 1, true, unsafe { nil }, prov) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut ds := threadmesh.new_dataset_ref('ds-1', 15, 0x1234, 'HomeThread', 1, da)!
	defer {
		ds.destroy()
	}
	mut node := commission_node(mut root, cfg, &f_home, 42, true, &ds, prov)!
	defer {
		node.destroy()
	}
	assert node.fabric_id() == 10
	assert node.node_id() == 42
	assert mock.commission_calls == 1

	// Register read-only temp attribute (cluster 0x0402, attr 0) and writable setpoint (cluster 0x0201, attr 1)
	node.register_attribute(AttributeSpec{
		cluster_id:    0x0402
		attribute_id:  0
		name:          'measured_value'
		kind:          .i64_t
		unit:          '0.01C'
		min_privilege: .view
		writable:      false
	})!
	node.register_attribute(AttributeSpec{
		cluster_id:    0x0201
		attribute_id:  1
		name:          'occupied_heating_setpoint'
		kind:          .i64_t
		unit:          '0.01C'
		min_privilege: .operate
		writable:      true
	})!

	// Duplicate attribute rejected
	if _ := node.register_attribute(AttributeSpec{
		cluster_id:    0x0402
		attribute_id:  0
		name:          'dup'
		kind:          .i64_t
		min_privilege: .view
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Cross-fabric ACL entry rejected
	if _ := node.grant_acl(AclEntry{
		fabric_id:      20
		root_ca_digest: db
		subject:        'alice'
		cluster_id:     0x0402
		privilege:      .view
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_fabric_mismatch
		errors.destroy_error(err)
	}

	node.grant_acl(AclEntry{
		fabric_id:      10
		root_ca_digest: da
		subject:        'alice'
		cluster_id:     0x0402
		privilege:      .view
	})!
	node.grant_acl(AclEntry{
		fabric_id:      10
		root_ca_digest: da
		subject:        'alice'
		cluster_id:     0x0201
		privilege:      .view
	})!

	roles := ['user']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	mut alice := security.new_owned_principal('alice', 'matter-ca', 'home', roles)!
	defer {
		alice.destroy()
	}

	c_temp := Cluster{
		endpoint_id:    1
		cluster_id:     0x0402
		name:           'TemperatureMeasurement'
		revision:       4
		schema_version: schema.SchemaVersion{
			major: 1
		}
	}
	c_tstat := Cluster{
		endpoint_id:    1
		cluster_id:     0x0201
		name:           'Thermostat'
		revision:       6
		schema_version: schema.SchemaVersion{
			major: 1
		}
	}

	// Authorized read
	mut val := node.read(mut root, &f_home, &alice, &c_temp, 0)!
	assert val.i64_v == 2150
	assert val.quality == .valid
	val.destroy()

	// Cross-fabric & spoofed root CA denied with 0 provider calls
	calls_before := mock.read_calls
	if _ := node.read(mut root, &f_other, &alice, &c_temp, 0) {
		assert false
	} else {
		assert errors.code_of(err) == err_fabric_mismatch
		errors.destroy_error(err)
	}
	if _ := node.read(mut root, &f_spoof, &alice, &c_temp, 0) {
		assert false
	} else {
		assert errors.code_of(err) == err_fabric_mismatch
		errors.destroy_error(err)
	}
	assert mock.read_calls == calls_before

	// Insufficient privilege for thermostat write (.view < .operate)
	mut wval := new_attribute_value(AttributeValue{
		cluster_id:   0x0201
		attribute_id: 1
		kind:         .i64_t
		i64_v:        2200
		quality:      .valid
	}, 32)!
	defer {
		wval.destroy()
	}
	if _ := node.write(mut root, &f_home, &alice, &c_tstat, 1, &wval) {
		assert false
	} else {
		assert errors.code_of(err) == err_acl_denied
		errors.destroy_error(err)
	}
	assert mock.write_calls == 0

	// Grant .operate and write succeeds
	node.grant_acl(AclEntry{
		fabric_id:      10
		root_ca_digest: da
		subject:        'alice'
		cluster_id:     0x0201
		privilege:      .operate
	})!
	node.write(mut root, &f_home, &alice, &c_tstat, 1, &wval)!
	assert mock.write_calls == 1
	assert mock.stored_i64 == 2200

	// Write to read-only attribute rejected
	mut ro_val := new_attribute_value(AttributeValue{
		cluster_id:   0x0402
		attribute_id: 0
		kind:         .i64_t
		i64_v:        100
		quality:      .valid
	}, 32)!
	defer {
		ro_val.destroy()
	}
	if _ := node.write(mut root, &f_home, &alice, &c_temp, 0, &ro_val) {
		assert false
	} else {
		assert errors.code_of(err) == err_read_only
		errors.destroy_error(err)
	}
	assert mock.write_calls == 1

	// Invoke command
	mut cmd_in := [u8(0x01), 0x02]
	defer {
		unsafe { cmd_in.free() }
	}
	mut cmd_out := node.invoke(mut root, &f_home, &alice, &c_tstat, 0x01, .operate,
		cmd_in)!
	assert cmd_out.len == 2
	assert cmd_out[0] == u8(0xfe)
	unsafe { cmd_out.free() }

	// Invoke with .view min_privilege rejected with err_acl_denied and 0 provider calls
	inv_before := mock.invoke_calls
	if _ := node.invoke(mut root, &f_home, &alice, &c_temp, 0x01, .view, cmd_in) {
		assert false
	} else {
		assert errors.code_of(err) == err_acl_denied
		errors.destroy_error(err)
	}
	assert mock.invoke_calls == inv_before

	// Invoke with oversized response rejected with err_limit_exceeded
	mock.oversized_invoke = true
	if _ := node.invoke(mut root, &f_home, &alice, &c_tstat, 0x01, .operate, cmd_in) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	mock.oversized_invoke = false

	// Read with cluster/attribute ID mismatch rejected with err_type_mismatch
	mock.bad_read_id = true
	if _ := node.read(mut root, &f_home, &alice, &c_temp, 0) {
		assert false
	} else {
		assert errors.code_of(err) == err_type_mismatch
		errors.destroy_error(err)
	}
	mock.bad_read_id = false

	node.destroy()
	node.destroy()
}
