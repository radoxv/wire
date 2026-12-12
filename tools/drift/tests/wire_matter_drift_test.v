module main

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import drift_v
import inspect
import math
import observe
import security
import time
import wire.matter
import wire.threadmesh
import x.json2

struct DriftMatterProvider {
mut:
	calls       int
	stored_temp i64 = 2150
}

fn drift_matter_commission(self voidptr, mut ctx bctx.Context, fabric &matter.Fabric, node_id u64, has_thread bool, thread_dataset &threadmesh.DatasetRef) ! {
	_ = self
	_ = ctx
	_ = fabric
	_ = node_id
	_ = has_thread
	_ = thread_dataset
}

fn drift_matter_read(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &matter.Cluster, spec &matter.AttributeSpec) !matter.AttributeValue {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	mut m := unsafe { &DriftMatterProvider(self) }
	m.calls++
	return matter.new_attribute_value(matter.AttributeValue{
		cluster_id:   cluster.cluster_id
		attribute_id: spec.attribute_id
		kind:         spec.kind
		i64_v:        m.stored_temp
		unit:         spec.unit
		quality:      .valid
	}, 64)
}

fn drift_matter_write(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &matter.Cluster, spec &matter.AttributeSpec, val &matter.AttributeValue) ! {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	_ = cluster
	_ = spec
	mut m := unsafe { &DriftMatterProvider(self) }
	m.calls++
	if val.kind == .i64_t {
		m.stored_temp = val.i64_v
	}
}

fn drift_matter_invoke(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &matter.Cluster, command_id u32, payload []u8) ![]u8 {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	_ = cluster
	_ = command_id
	_ = payload
	mut m := unsafe { &DriftMatterProvider(self) }
	m.calls++
	return []u8{}
}

fn run_matter_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	seed_a := [u8(0x11), 0x22]
	seed_b := [u8(0x33), 0x44]
	defer {
		unsafe {
			seed_a.free()
			seed_b.free()
		}
	}
	da := inspect.sha256_bytes(seed_a)
	db := inspect.sha256_bytes(seed_b)

	roles := ['user']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	mut alice := security.new_owned_principal('alice', 'matter-ca', 'home', roles)!
	defer {
		alice.destroy()
	}

	cluster_ro := matter.Cluster{
		endpoint_id:    1
		cluster_id:     0x0402
		name:           'TemperatureMeasurement'
		revision:       1
		schema_version: schema.SchemaVersion{
			major: 1
		}
	}
	cluster_rw := matter.Cluster{
		endpoint_id:    1
		cluster_id:     0x0201
		name:           'Thermostat'
		revision:       1
		schema_version: schema.SchemaVersion{
			major: 1
		}
	}

	mut root := bctx.background()
	mut prov_st := DriftMatterProvider{}
	prov := matter.MatterProviderRef{
		self:          &prov_st
		commission_fn: drift_matter_commission
		read_fn:       drift_matter_read
		write_fn:      drift_matter_write
		invoke_fn:     drift_matter_invoke
		name:          'drift-matter'
	}

	match op {
		'matter_zero_fabric_rejected' {
			if mut f := matter.new_fabric(1, 1, 'bad', inspect.Digest{}) {
				f.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		else {
			max_bytes := if op == 'matter_payload_limit_exceeded' {
				int(ctx.when_int(case_id, 'int_limit')!)
			} else {
				64
			}
			mut f_home := matter.new_fabric(1, 0x101, 'home', da)!
			defer {
				f_home.destroy()
			}
			mut node := matter.commission_node(mut root, matter.NodeConfig{
				max_value_bytes: max_bytes
				max_acl_entries: 8
				max_attributes:  8
				clock:           clk
			}, &f_home, 42, false, unsafe { nil }, prov)!
			defer {
				node.destroy()
			}
			node.register_attribute(matter.AttributeSpec{
				cluster_id:    0x0402
				attribute_id:  0
				name:          'temp'
				kind:          .i64_t
				unit:          '0.01C'
				min_privilege: .view
				writable:      false
			})!
			node.register_attribute(matter.AttributeSpec{
				cluster_id:    0x0201
				attribute_id:  1
				name:          'setpoint'
				kind:          .f64_t
				unit:          'C'
				min_privilege: .operate
				writable:      true
			})!
			node.register_attribute(matter.AttributeSpec{
				cluster_id:    0x0201
				attribute_id:  2
				name:          'blob'
				kind:          .bytes_t
				min_privilege: .operate
				writable:      true
			})!
			node.grant_acl(matter.AclEntry{
				fabric_id:      1
				root_ca_digest: da
				subject:        'alice'
				cluster_id:     0x0402
				privilege:      .view
			})!
			node.grant_acl(matter.AclEntry{
				fabric_id:      1
				root_ca_digest: da
				subject:        'alice'
				cluster_id:     0x0201
				privilege:      if op == 'matter_acl_denied' {
					matter.AccessPrivilege.view
				} else {
					matter.AccessPrivilege.operate
				}
			})!

			match op {
				'matter_commission_and_read' {
					mut av := node.read(mut root, &f_home, &alice, &cluster_ro, 0)!
					int_out = av.i64_v
					bool_out = av.quality == .valid
					av.destroy()
				}
				'matter_cross_fabric_denied' {
					mut f_other := matter.new_fabric(2, 0x202, 'other', db)!
					defer {
						f_other.destroy()
					}
					if mut av := node.read(mut root, &f_other, &alice, &cluster_ro, 0) {
						av.destroy()
						ok = true
					} else {
						ok = false
						err_code = '${errors.code_of(err)}'
						category = errors.code_name(errors.category_of(err))
						errors.destroy_error(err)
					}
				}
				'matter_same_id_diff_root_denied' {
					mut f_spoof := matter.new_fabric(1, 0x101, 'spoof', db)!
					defer {
						f_spoof.destroy()
					}
					if mut av := node.read(mut root, &f_spoof, &alice, &cluster_ro, 0) {
						av.destroy()
						ok = true
					} else {
						ok = false
						err_code = '${errors.code_of(err)}'
						category = errors.code_name(errors.category_of(err))
						errors.destroy_error(err)
					}
					int_out = i64(prov_st.calls)
				}
				'matter_acl_denied' {
					wv := matter.AttributeValue{
						cluster_id:   0x0201
						attribute_id: 1
						kind:         .f64_t
						f64_v:        21.5
						quality:      .valid
					}
					if _ := node.write(mut root, &f_home, &alice, &cluster_rw, 1, &wv) {
						ok = true
					} else {
						ok = false
						err_code = '${errors.code_of(err)}'
						category = errors.code_name(errors.category_of(err))
						errors.destroy_error(err)
					}
				}
				'matter_read_only_rejected' {
					wv := matter.AttributeValue{
						cluster_id:   0x0402
						attribute_id: 0
						kind:         .i64_t
						i64_v:        100
						quality:      .valid
					}
					if _ := node.write(mut root, &f_home, &alice, &cluster_ro, 0, &wv) {
						ok = true
					} else {
						ok = false
						err_code = '${errors.code_of(err)}'
						category = errors.code_name(errors.category_of(err))
						errors.destroy_error(err)
					}
				}
				'matter_type_mismatch' {
					wv := matter.AttributeValue{
						cluster_id:   0x0201
						attribute_id: 1
						kind:         .bool_t
						bool_v:       true
						quality:      .valid
					}
					if _ := node.write(mut root, &f_home, &alice, &cluster_rw, 1, &wv) {
						ok = true
					} else {
						ok = false
						err_code = '${errors.code_of(err)}'
						category = errors.code_name(errors.category_of(err))
						errors.destroy_error(err)
					}
				}
				'matter_nan_rejected' {
					wv := matter.AttributeValue{
						cluster_id:   0x0201
						attribute_id: 1
						kind:         .f64_t
						f64_v:        math.nan()
						quality:      .valid
					}
					if _ := node.write(mut root, &f_home, &alice, &cluster_rw, 1, &wv) {
						ok = true
					} else {
						ok = false
						err_code = '${errors.code_of(err)}'
						category = errors.code_name(errors.category_of(err))
						errors.destroy_error(err)
					}
				}
				'matter_payload_limit_exceeded' {
					mut big := []u8{len: max_bytes + 1, init: u8(0x55)}
					defer {
						unsafe { big.free() }
					}
					wv := matter.AttributeValue{
						cluster_id:   0x0201
						attribute_id: 2
						kind:         .bytes_t
						bytes_v:      big
						quality:      .valid
					}
					if _ := node.write(mut root, &f_home, &alice, &cluster_rw, 2, &wv) {
						ok = true
					} else {
						ok = false
						err_code = '${errors.code_of(err)}'
						category = errors.code_name(errors.category_of(err))
						errors.destroy_error(err)
					}
				}
				else {
					return error('unsupported matter drift op: ${op}')
				}
			}
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_matter_contract() ! {
	cases := [
		'commission-and-authorized-read',
		'cross-fabric-read-rejected',
		'insufficient-acl-privilege-denied',
		'write-to-read-only-attribute-rejected',
		'write-type-mismatch-rejected',
		'write-nan-float-rejected',
		'write-oversized-bytes-rejected',
		'zero-fabric-digest-rejected',
		'same-fabric-id-different-root-ca-denied-zero-calls',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-matter'
		test:     'tools.drift.tests.wire_matter_drift_test#test_wire_matter_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_matter_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
