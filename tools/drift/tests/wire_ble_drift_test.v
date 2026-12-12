module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import time
import wire.ble
import x.json2

struct DriftBleProvider {
mut:
	perm     ble.PermissionStatus
	link_sec ble.SecurityRequirement
	read_val []u8
}

fn drift_ble_perm(self voidptr) ble.PermissionStatus {
	p := unsafe { &DriftBleProvider(self) }
	return p.perm
}

fn drift_ble_link_sec(self voidptr, handle u64) !ble.SecurityRequirement {
	_ = handle
	p := unsafe { &DriftBleProvider(self) }
	return p.link_sec
}

fn drift_ble_discover(self voidptr, mut ctx bctx.Context, filter ble.ScanFilter) ![]ble.Peripheral {
	_ = self
	_ = ctx
	_ = filter
	return []ble.Peripheral{}
}

fn drift_ble_read(self voidptr, mut ctx bctx.Context, handle u64, svc ble.Uuid, chr ble.Uuid, mut dst []u8) !int {
	_ = ctx
	_ = handle
	_ = svc
	_ = chr
	p := unsafe { &DriftBleProvider(self) }
	for i := 0; i < p.read_val.len && i < dst.len; i++ {
		dst[i] = p.read_val[i]
	}
	return p.read_val.len
}

fn drift_ble_write(self voidptr, mut ctx bctx.Context, handle u64, svc ble.Uuid, chr ble.Uuid, val []u8) ! {
	_ = self
	_ = ctx
	_ = handle
	_ = svc
	_ = chr
	_ = val
}

fn run_ble_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut hex_out := ''
	observed_writes := []string{}

	match op {
		'ble_uuid_roundtrip' {
			arg := ctx.when_str(case_id, 'text_arg')!
			u := ble.parse_uuid(arg)!
			mut buf := []u8{len: 36}
			defer {
				unsafe { buf.free() }
			}
			n := u.format_hex_into(mut buf)!
			unsafe {
				text_out = tos(buf.data, n).clone()
			}
			u2 := ble.parse_uuid(text_out)!
			bool_out = u.equal(u2)
		}
		'ble_adv_parse_untrusted' {
			raw := [u8(2), 0x01, 0x06, 3, 0x09, `O`, `K`]
			defer {
				unsafe { raw.free() }
			}
			mut fields := ble.parse_advertisement_payload(raw, ble.max_legacy_adv_bytes)!
			defer {
				for i := 0; i < fields.len; i++ {
					fields[i].destroy()
				}
				unsafe { fields.free() }
			}
			int_out = i64(fields.len)
			bool_out = fields[0].trusted || fields[1].trusted
		}
		'ble_adv_truncated_rejected' {
			raw := [u8(5), 0x09, `A`]
			defer {
				unsafe { raw.free() }
			}
			if _ := ble.parse_advertisement_payload(raw, ble.max_legacy_adv_bytes) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ble_rpa_not_stable' {
			p := ble.Peripheral{
				opaque_handle:    1
				address_kind:     .random_resolvable_private
				observed_mono_ns: 100
			}
			bool_out = p.is_address_stable()
			bool_sec = ble.assumes_stable_address()
		}
		'ble_permission_denied' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftBleProvider{
				perm: .denied
			}
			if _ := ble.new_adapter(ble.AdapterConfig{
				max_mtu:     64
				max_adv_len: ble.max_legacy_adv_bytes
				clock:       clk_ref
			}, ble.BleProviderRef{
				self:             &mock
				permission_fn:    drift_ble_perm
				link_security_fn: drift_ble_link_sec
				discover_fn:      drift_ble_discover
				read_char_fn:     drift_ble_read
				write_char_fn:    drift_ble_write
				name:             'drift-ble'
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ble_read_property_denied' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftBleProvider{
				perm:     .granted
				link_sec: .open
			}
			mut adapter := ble.new_adapter(ble.AdapterConfig{
				max_mtu:     64
				max_adv_len: ble.max_legacy_adv_bytes
				clock:       clk_ref
			}, ble.BleProviderRef{
				self:             &mock
				permission_fn:    drift_ble_perm
				link_security_fn: drift_ble_link_sec
				discover_fn:      drift_ble_discover
				read_char_fn:     drift_ble_read
				write_char_fn:    drift_ble_write
				name:             'drift-ble'
			})!
			defer {
				adapter.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			svc := ble.uuid_from_u16(0x180f)!
			chr := ble.Characteristic{
				uuid:            ble.uuid_from_u16(0x2a19)!
				properties:      ble.prop_write
				security:        .open
				max_value_bytes: 16
			}
			mut dst := []u8{len: 8}
			defer {
				unsafe { dst.free() }
			}
			if _ := adapter.read_characteristic_into(mut bctx_val, 1, svc, &chr, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ble_security_level_denied' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftBleProvider{
				perm:     .granted
				link_sec: .open
			}
			mut adapter := ble.new_adapter(ble.AdapterConfig{
				max_mtu:     64
				max_adv_len: ble.max_legacy_adv_bytes
				clock:       clk_ref
			}, ble.BleProviderRef{
				self:             &mock
				permission_fn:    drift_ble_perm
				link_security_fn: drift_ble_link_sec
				discover_fn:      drift_ble_discover
				read_char_fn:     drift_ble_read
				write_char_fn:    drift_ble_write
				name:             'drift-ble'
			})!
			defer {
				adapter.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			svc := ble.uuid_from_u16(0x180f)!
			chr := ble.Characteristic{
				uuid:            ble.uuid_from_u16(0x2a19)!
				properties:      ble.prop_read
				security:        .encrypted
				max_value_bytes: 16
			}
			mut dst := []u8{len: 8}
			defer {
				unsafe { dst.free() }
			}
			if _ := adapter.read_characteristic_into(mut bctx_val, 1, svc, &chr, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ble_read_dst_too_small' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			rval := [u8(0x01), 0x02, 0x03, 0x04]
			defer {
				unsafe { rval.free() }
			}
			mut mock := DriftBleProvider{
				perm:     .granted
				link_sec: .open
				read_val: rval
			}
			mut adapter := ble.new_adapter(ble.AdapterConfig{
				max_mtu:     64
				max_adv_len: ble.max_legacy_adv_bytes
				clock:       clk_ref
			}, ble.BleProviderRef{
				self:             &mock
				permission_fn:    drift_ble_perm
				link_security_fn: drift_ble_link_sec
				discover_fn:      drift_ble_discover
				read_char_fn:     drift_ble_read
				write_char_fn:    drift_ble_write
				name:             'drift-ble'
			})!
			defer {
				adapter.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			svc := ble.uuid_from_u16(0x180f)!
			chr := ble.Characteristic{
				uuid:            ble.uuid_from_u16(0x2a19)!
				properties:      ble.prop_read
				security:        .open
				max_value_bytes: 16
			}
			mut dst := []u8{len: lim, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			if _ := adapter.read_characteristic_into(mut bctx_val, 1, svc, &chr, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := true
			for b in dst {
				if b != u8(0x5a) {
					untouched = false
					break
				}
			}
			bool_out = untouched
		}
		'ble_gatt_spec_mask_0x02_read_only' {
			mask := u8(ctx.when_int(case_id, 'int_input')!)
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftBleProvider{
				perm:     .granted
				link_sec: .open
			}
			mut adapter := ble.new_adapter(ble.AdapterConfig{
				max_mtu:     64
				max_adv_len: ble.max_legacy_adv_bytes
				clock:       clk_ref
			}, ble.BleProviderRef{
				self:             &mock
				permission_fn:    drift_ble_perm
				link_security_fn: drift_ble_link_sec
				discover_fn:      drift_ble_discover
				read_char_fn:     drift_ble_read
				write_char_fn:    drift_ble_write
				name:             'drift-ble'
			})!
			defer {
				adapter.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			svc := ble.uuid_from_u16(0x180f)!
			chr := ble.Characteristic{
				uuid:            ble.uuid_from_u16(0x2a19)!
				properties:      mask
				security:        .open
				max_value_bytes: 16
			}
			wval := [u8(0x01)]
			defer {
				unsafe { wval.free() }
			}
			if _ := adapter.write_characteristic(mut bctx_val, 1, svc, &chr, wval) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(ble.prop_write)
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['hex_output'] = json2.Any(hex_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_ble_contract() ! {
	cases := [
		'uuid-16bit-and-128bit-roundtrip',
		'advertisement-ltv-parsed-untrusted',
		'advertisement-rejects-truncated-length',
		'rpa-address-is-never-stable',
		'adapter-rejects-denied-os-permission',
		'adapter-enforces-characteristic-read-property',
		'adapter-enforces-link-security-level',
		'adapter-read-too-small-dst-atomic',
		'gatt-standard-read-0x02-rejects-write',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-ble'
		test:     'tools.drift.tests.wire_ble_drift_test#test_wire_ble_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_ble_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
