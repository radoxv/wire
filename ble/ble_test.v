module ble

import base.clock
import base.context as bctx
import base.errors
import observe
import time

struct MockBleProvider {
mut:
	perm           PermissionStatus
	link_sec       SecurityRequirement
	peripherals    []Peripheral
	read_data      []u8
	read_override  int
	has_read_ov    bool
	last_written   []u8
	discover_calls int
}

fn mock_ble_perm(self voidptr) PermissionStatus {
	m := unsafe { &MockBleProvider(self) }
	return m.perm
}

fn mock_ble_link_sec(self voidptr, handle u64) !SecurityRequirement {
	_ = handle
	m := unsafe { &MockBleProvider(self) }
	return m.link_sec
}

fn mock_ble_discover(self voidptr, mut ctx bctx.Context, filter ScanFilter) ![]Peripheral {
	_ = ctx
	_ = filter
	mut m := unsafe { &MockBleProvider(self) }
	m.discover_calls++
	mut out := []Peripheral{len: m.peripherals.len}
	for i := 0; i < m.peripherals.len; i++ {
		out[i] = m.peripherals[i]
	}
	return out
}

fn mock_ble_read(self voidptr, mut ctx bctx.Context, handle u64, svc Uuid, chr Uuid, mut dst []u8) !int {
	_ = ctx
	_ = handle
	_ = svc
	_ = chr
	m := unsafe { &MockBleProvider(self) }
	if m.has_read_ov {
		return m.read_override
	}
	for i := 0; i < m.read_data.len && i < dst.len; i++ {
		dst[i] = m.read_data[i]
	}
	return m.read_data.len
}

fn mock_ble_write(self voidptr, mut ctx bctx.Context, handle u64, svc Uuid, chr Uuid, val []u8) ! {
	_ = ctx
	_ = handle
	_ = svc
	_ = chr
	mut m := unsafe { &MockBleProvider(self) }
	unsafe {
		if m.last_written.len > 0 || m.last_written.data != nil {
			m.last_written.free()
		}
	}
	mut cp := []u8{len: val.len}
	for i := 0; i < val.len; i++ {
		cp[i] = val[i]
	}
	m.last_written = cp
}

fn test_invariants_and_uuid_roundtrip() ! {
	assert !assumes_stable_address()
	assert !has_builtin_ble_stack()

	u16_uuid := uuid_from_u16(0x180f)!
	u_parsed := parse_uuid('180f')!
	assert u16_uuid.equal(u_parsed)

	mut buf := []u8{len: 36}
	defer {
		unsafe { buf.free() }
	}
	n := u16_uuid.format_hex_into(mut buf)!
	assert n == 36
	mut s := ''
	unsafe {
		s = tos(buf.data, n).clone()
	}
	defer {
		unsafe { s.free() }
	}
	assert s == '0000180f-0000-1000-8000-00805f9b34fb'
	u_full := parse_uuid(s)!
	assert u16_uuid.equal(u_full)

	if _ := uuid_from_u16(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_uuid
		errors.destroy_error(err)
	}
	if _ := parse_uuid('00000000-0000-0000-0000-000000000000') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_uuid
		errors.destroy_error(err)
	}
	mut small := []u8{len: 10, init: u8(0x33)}
	defer {
		unsafe { small.free() }
	}
	if _ := u16_uuid.format_hex_into(mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x33)
	}
}

fn test_advertisement_ltv_parsing_and_rejections() ! {
	raw := [u8(2), 0x01, 0x06, 4, 0x09, `B`, `L`, `E`]
	defer {
		unsafe { raw.free() }
	}
	mut fields := parse_advertisement_payload(raw, max_legacy_adv_bytes)!
	defer {
		for i := 0; i < fields.len; i++ {
			fields[i].destroy()
		}
		unsafe { fields.free() }
	}
	assert fields.len == 2
	assert fields[0].ad_type == 0x01 && !fields[0].trusted
	assert fields[1].ad_type == 0x09 && !fields[1].trusted && fields[1].data.len == 3

	// Truncated LTV rejected
	trunc := [u8(5), 0x09, `A`, `B`]
	defer {
		unsafe { trunc.free() }
	}
	if _ := parse_advertisement_payload(trunc, max_legacy_adv_bytes) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_advertisement
		errors.destroy_error(err)
	}
	// Zero AD type rejected
	zero_type := [u8(2), 0x00, 0x01]
	defer {
		unsafe { zero_type.free() }
	}
	if _ := parse_advertisement_payload(zero_type, max_legacy_adv_bytes) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_advertisement
		errors.destroy_error(err)
	}
}

fn test_peripheral_address_stability_and_freshness() {
	pub_p := Peripheral{
		opaque_handle:    1
		address_kind:     .public_addr
		observed_mono_ns: 100
		quality:          .valid
	}
	rpa_p := Peripheral{
		opaque_handle:    2
		address_kind:     .random_resolvable_private
		observed_mono_ns: 100
		quality:          .valid
	}
	nrpa_p := Peripheral{
		opaque_handle:    3
		address_kind:     .random_non_resolvable_private
		observed_mono_ns: 100
		quality:          .valid
	}
	assert pub_p.is_address_stable()
	assert !rpa_p.is_address_stable()
	assert !nrpa_p.is_address_stable()
	assert rpa_p.is_fresh(200, 100)
	assert !rpa_p.is_fresh(201, 100)
}

fn test_adapter_permission_discover_read_write() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	cfg := AdapterConfig{
		max_mtu:     64
		max_adv_len: max_legacy_adv_bytes
		clock:       clk_ref
	}

	mut mock := MockBleProvider{
		perm:      .denied
		link_sec:  .open
		read_data: [u8(0x55), 0x66, 0x77]
	}
	defer {
		unsafe {
			if mock.peripherals.len > 0 || mock.peripherals.data != nil {
				mock.peripherals.free()
			}
			if mock.read_data.len > 0 || mock.read_data.data != nil {
				mock.read_data.free()
			}
			if mock.last_written.len > 0 || mock.last_written.data != nil {
				mock.last_written.free()
			}
		}
	}
	prov := BleProviderRef{
		self:             &mock
		permission_fn:    mock_ble_perm
		link_security_fn: mock_ble_link_sec
		discover_fn:      mock_ble_discover
		read_char_fn:     mock_ble_read
		write_char_fn:    mock_ble_write
		name:             'mock-ble'
	}

	if _ := new_adapter(cfg, prov) {
		assert false
	} else {
		assert errors.code_of(err) == err_permission_denied
		errors.destroy_error(err)
	}

	mock.perm = .granted
	mock.peripherals = [
		Peripheral{
			opaque_handle:    10
			address_kind:     .random_resolvable_private
			rssi_dbm:         -55
			observed_mono_ns: 900_000
			quality:          .valid
		},
		Peripheral{
			opaque_handle:    11
			address_kind:     .public_addr
			rssi_dbm:         -90
			observed_mono_ns: 900_000
			quality:          .valid
		},
	]
	mut adapter := new_adapter(cfg, prov)!
	defer {
		adapter.destroy()
	}

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut found := adapter.discover(mut ctx, ScanFilter{
		max_results:  4
		max_age_ns:   500_000
		has_min_rssi: true
		min_rssi_dbm: -70
	})!
	assert found.len == 1
	assert found[0].opaque_handle == 10
	unsafe { found.free() }

	svc_uuid := uuid_from_u16(0x180f)!
	chr_ro := Characteristic{
		uuid:            uuid_from_u16(0x2a19)!
		properties:      prop_read
		security:        .encrypted
		max_value_bytes: 16
	}
	mut dst := []u8{len: 8, init: u8(0xaa)}
	defer {
		unsafe { dst.free() }
	}
	// Insufficient link security
	if _ := adapter.read_characteristic_into(mut ctx, 10, svc_uuid, &chr_ro, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_property_denied
		errors.destroy_error(err)
	}
	// Upgrade link security, test dst too small leaves dst untouched
	mock.link_sec = .encrypted
	mut tiny := []u8{len: 2, init: u8(0xbb)}
	defer {
		unsafe { tiny.free() }
	}
	if _ := adapter.read_characteristic_into(mut ctx, 10, svc_uuid, &chr_ro, mut tiny) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	assert tiny[0] == u8(0xbb) && tiny[1] == u8(0xbb)

	// Valid read
	n := adapter.read_characteristic_into(mut ctx, 10, svc_uuid, &chr_ro, mut dst)!
	assert n == 3 && dst[0] == 0x55 && dst[1] == 0x66 && dst[2] == 0x77

	// Write rejected on read-only characteristic
	wval := [u8(0x01), 0x02]
	defer {
		unsafe { wval.free() }
	}
	if _ := adapter.write_characteristic(mut ctx, 10, svc_uuid, &chr_ro, wval) {
		assert false
	} else {
		assert errors.code_of(err) == err_property_denied
		errors.destroy_error(err)
	}

	// Write succeeds with prop_write_no_resp
	chr_wo := Characteristic{
		uuid:            uuid_from_u16(0x2a1a)!
		properties:      prop_write_no_resp
		security:        .encrypted
		max_value_bytes: 8
	}
	adapter.write_characteristic(mut ctx, 10, svc_uuid, &chr_wo, wval)!
	assert mock.last_written == wval

	adapter.destroy()
	adapter.destroy()
	if _ := adapter.discover(mut ctx, ScanFilter{
		max_results: 1
		max_age_ns:  1000
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_advertisement_zero_padding_vs_trailing_nonzero_rejected() ! {
	padded_ok := [u8(2), 0x01, 0x06, 0x00, 0x00, 0x00]
	defer {
		unsafe { padded_ok.free() }
	}
	mut fields := parse_advertisement_payload(padded_ok, max_legacy_adv_bytes)!
	defer {
		for i := 0; i < fields.len; i++ {
			fields[i].destroy()
		}
		unsafe { fields.free() }
	}
	assert fields.len == 1 && fields[0].ad_type == 0x01

	trailing_garbage := [u8(2), 0x01, 0x06, 0x00, 0xde, 0xad]
	defer {
		unsafe { trailing_garbage.free() }
	}
	if mut bad := parse_advertisement_payload(trailing_garbage, max_legacy_adv_bytes) {
		for i := 0; i < bad.len; i++ {
			bad[i].destroy()
		}
		unsafe { bad.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_advertisement
		errors.destroy_error(err)
	}

	// Only final trailing byte non-zero after zero padding must also be rejected.
	trailing_last_nz := [u8(2), 0x01, 0x06, 0x00, 0x00, 0x01]
	defer {
		unsafe { trailing_last_nz.free() }
	}
	if mut bad2 := parse_advertisement_payload(trailing_last_nz, max_legacy_adv_bytes) {
		for i := 0; i < bad2.len; i++ {
			bad2[i].destroy()
		}
		unsafe { bad2.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_advertisement
		errors.destroy_error(err)
	}
}
