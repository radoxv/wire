module matter

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import inspect
import observe
import security
import time
import wire.threadmesh

fn law_xorshift64(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

struct LawProviderState {
mut:
	provider_calls int
}

fn law_commission(self voidptr, mut ctx bctx.Context, fabric &Fabric, node_id u64, has_thread bool, thread_dataset &threadmesh.DatasetRef) ! {
	_ = self
	_ = ctx
	_ = fabric
	_ = node_id
	_ = has_thread
	_ = thread_dataset
}

fn law_read(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &Cluster, spec &AttributeSpec) !AttributeValue {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	mut st := unsafe { &LawProviderState(self) }
	st.provider_calls++
	return new_attribute_value(AttributeValue{
		cluster_id:   cluster.cluster_id
		attribute_id: spec.attribute_id
		kind:         .i64_t
		i64_v:        42
		quality:      .valid
	}, 64)
}

fn law_write(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &Cluster, spec &AttributeSpec, val &AttributeValue) ! {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	_ = cluster
	_ = spec
	_ = val
	mut st := unsafe { &LawProviderState(self) }
	st.provider_calls++
}

fn law_invoke(self voidptr, mut ctx bctx.Context, fabric_id u64, node_id u64, principal &security.Principal, cluster &Cluster, command_id u32, payload []u8) ![]u8 {
	_ = ctx
	_ = fabric_id
	_ = node_id
	_ = principal
	_ = cluster
	_ = command_id
	_ = payload
	mut st := unsafe { &LawProviderState(self) }
	st.provider_calls++
	return []u8{}
}

fn test_law_fabric_isolation_and_acl_dominance() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	seed_a := [u8(1), 2, 3]
	seed_b := [u8(4), 5, 6]
	defer {
		unsafe {
			seed_a.free()
			seed_b.free()
		}
	}
	da := inspect.sha256_bytes(seed_a)
	db := inspect.sha256_bytes(seed_b)

	mut f_owner := new_fabric(1, 0x101, 'owner', da)!
	defer {
		f_owner.destroy()
	}
	mut f_foreign := new_fabric(2, 0x202, 'foreign', db)!
	defer {
		f_foreign.destroy()
	}
	mut f_spoof := new_fabric(1, 0x101, 'spoof', db)!
	defer {
		f_spoof.destroy()
	}

	mut pst := LawProviderState{}
	prov := MatterProviderRef{
		self:          &pst
		commission_fn: law_commission
		read_fn:       law_read
		write_fn:      law_write
		invoke_fn:     law_invoke
		name:          'law-matter'
	}
	mut root := bctx.background()
	mut node := commission_node(mut root, NodeConfig{
		max_value_bytes: 64
		max_acl_entries: 16
		max_attributes:  8
		clock:           clk
	}, &f_owner, 7, false, unsafe { nil }, prov)!
	defer {
		node.destroy()
	}

	// Register attributes with varying min_privilege and writability
	// attr 0: .view, read-only
	// attr 1: .operate, writable
	// attr 2: .manage, writable
	node.register_attribute(AttributeSpec{
		cluster_id:    0x0006
		attribute_id:  0
		name:          'ro_view'
		kind:          .i64_t
		min_privilege: .view
		writable:      false
	})!
	node.register_attribute(AttributeSpec{
		cluster_id:    0x0006
		attribute_id:  1
		name:          'rw_operate'
		kind:          .i64_t
		min_privilege: .operate
		writable:      true
	})!
	node.register_attribute(AttributeSpec{
		cluster_id:    0x0006
		attribute_id:  2
		name:          'rw_manage'
		kind:          .i64_t
		min_privilege: .manage
		writable:      true
	})!

	// Principals with fixed privileges: none(0), view(1), operate(2), manage(3), administer(4)
	node.grant_acl(AclEntry{
		fabric_id:      1
		root_ca_digest: da
		subject:        'p_view'
		cluster_id:     0x0006
		privilege:      .view
	})!
	node.grant_acl(AclEntry{
		fabric_id:      1
		root_ca_digest: da
		subject:        'p_operate'
		cluster_id:     0x0006
		privilege:      .operate
	})!
	node.grant_acl(AclEntry{
		fabric_id:      1
		root_ca_digest: da
		subject:        'p_manage'
		cluster_id:     0x0006
		privilege:      .manage
	})!

	roles := ['role']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	mut p_none := security.new_owned_principal('p_none', 'ca', 't', roles)!
	defer {
		p_none.destroy()
	}
	mut p_view := security.new_owned_principal('p_view', 'ca', 't', roles)!
	defer {
		p_view.destroy()
	}
	mut p_operate := security.new_owned_principal('p_operate', 'ca', 't', roles)!
	defer {
		p_operate.destroy()
	}
	mut p_manage := security.new_owned_principal('p_manage', 'ca', 't', roles)!
	defer {
		p_manage.destroy()
	}

	cluster := Cluster{
		endpoint_id:    1
		cluster_id:     0x0006
		name:           'OnOff'
		revision:       1
		schema_version: schema.SchemaVersion{
			major: 1
		}
	}

	mut rng := u64(0x517cc1b727220a95)
	for step in 0 .. 120 {
		rng = law_xorshift64(rng)
		fab_sel := int(rng % 3)
		prin_sel := int((rng >> 3) % 4)
		attr_sel := u32((rng >> 6) % 3)
		is_write := ((rng >> 9) & 1) == 1

		caller_fab := match fab_sel {
			0 { &f_owner }
			1 { &f_foreign }
			else { &f_spoof }
		}
		prin := match prin_sel {
			0 { &p_none }
			1 { &p_view }
			2 { &p_operate }
			else { &p_manage }
		}
		req_priv := match attr_sel {
			0 { 1 } // .view
			1 { 2 } // .operate
			else { 3 } // .manage
		}
		is_writable := attr_sel != 0

		before_calls := pst.provider_calls
		if is_write {
			mut wv := new_attribute_value(AttributeValue{
				cluster_id:   0x0006
				attribute_id: attr_sel
				kind:         .i64_t
				i64_v:        i64(step)
				quality:      .valid
			}, 64)!
			if _ := node.write(mut root, caller_fab, prin, &cluster, attr_sel, &wv) {
				assert fab_sel == 0
				assert prin_sel >= req_priv
				assert is_writable
				assert pst.provider_calls == before_calls + 1
			} else {
				code := errors.code_of(err)
				errors.destroy_error(err)
				assert pst.provider_calls == before_calls
				if fab_sel != 0 {
					assert code == err_fabric_mismatch
				} else if prin_sel < req_priv {
					assert code == err_acl_denied
				} else {
					assert !is_writable && code == err_read_only
				}
			}
			wv.destroy()
		} else {
			if mut rv := node.read(mut root, caller_fab, prin, &cluster, attr_sel) {
				rv.destroy()
				assert fab_sel == 0
				assert prin_sel >= req_priv
				assert pst.provider_calls == before_calls + 1
			} else {
				code := errors.code_of(err)
				errors.destroy_error(err)
				assert pst.provider_calls == before_calls
				if fab_sel != 0 {
					assert code == err_fabric_mismatch
				} else {
					assert prin_sel < req_priv && code == err_acl_denied
				}
			}
		}
	}
}
