// Module ble provides an explicit-policy Bluetooth Low Energy (BLE) adapter
// enforcing OS permission checks, rotating-address privacy semantics, untrusted
// LTV advertisement parsing, and GATT characteristic capability/security gates
// over BleProviderRef (V6 surface: net.ble).
module ble

import base.context as bctx
import base.errors
import embedded.hal
import observe
import sync

// Bluetooth Core GATT Characteristic Property bitmask flags (exact Core Spec values).
// Zero mask fails closed.
pub const prop_broadcast = u8(0x01)
pub const prop_read = u8(0x02)
pub const prop_write_no_resp = u8(0x04)
pub const prop_write = u8(0x08)
pub const prop_notify = u8(0x10)
pub const prop_indicate = u8(0x20)
pub const prop_all_valid = prop_broadcast | prop_read | prop_write_no_resp | prop_write | prop_notify | prop_indicate

// Legacy and extended BLE advertisement payload byte ceilings.
pub const max_legacy_adv_bytes = 31
pub const max_extended_adv_bytes = 255

// Disjoint stable error codes for module wire.ble (130600..130699).
pub const err_invalid_config = 130601
pub const err_uninitialized = 130602
pub const err_permission_denied = 130603
pub const err_invalid_uuid = 130604
pub const err_malformed_advertisement = 130605
pub const err_limit_exceeded = 130606
pub const err_property_denied = 130607
pub const err_buffer_too_small = 130608
pub const err_canceled = 130609
pub const err_deadline_exceeded = 130610
pub const err_provider_failed = 130611

// assumes_stable_address reports whether wire.ble treats BLE addresses as stable identity.
// Always false: RPA/NRPA addresses rotate for privacy.
pub fn assumes_stable_address() bool {
	return false
}

// has_builtin_ble_stack reports whether wire.ble embeds an HCI/GATT BLE radio stack.
// Always false: delegates to OS/hardware stacks via BleProviderRef.
pub fn has_builtin_ble_stack() bool {
	return false
}

// AddressKind classifies BLE link-layer address privacy semantics. Zero value .unset fails closed.
pub enum AddressKind {
	unset
	public_addr
	random_static
	random_resolvable_private
	random_non_resolvable_private
}

// PermissionStatus records explicit OS Bluetooth permission status. Zero value .unset fails closed.
pub enum PermissionStatus {
	unset
	granted
	denied
	restricted
}

// SecurityRequirement declares minimum GATT link security for a characteristic. Zero value .unset fails closed.
pub enum SecurityRequirement {
	unset
	open
	encrypted
	authenticated_mitm
}

// Uuid is a zero-allocation canonical 128-bit Bluetooth UUID (Base UUID expanded for 16-bit IDs).
// Zero value Uuid{} is invalid (is_valid() == false).
pub struct Uuid {
pub:
	hi u64
	lo u64
}

// uuid_from_u16 expands a non-zero 16-bit Bluetooth SIG UUID into the canonical 128-bit Base UUID.
pub fn uuid_from_u16(short_id u16) !Uuid {
	if short_id == 0 {
		return errors.new_literal(err_invalid_uuid, .invalid_input, 'zero 16-bit ble uuid rejected')
	}
	return Uuid{
		hi: (u64(short_id) << 32) | u64(0x00001000)
		lo: u64(0x800000805f9b34fb)
	}
}

// parse_uuid parses a canonical 4-hex (16-bit) or 36-char hyphenated (128-bit) UUID string.
pub fn parse_uuid(raw string) !Uuid {
	if raw.len == 4 {
		mut short_id := u16(0)
		for i := 0; i < 4; i++ {
			nib := hex_nibble(raw[i]) or {
				return errors.new_literal(err_invalid_uuid, .invalid_input, 'invalid 16-bit ble uuid hex')
			}
			short_id = (short_id << 4) | u16(nib)
		}
		return uuid_from_u16(short_id)
	}
	if raw.len == 36 {
		mut hi := u64(0)
		mut lo := u64(0)
		mut hex_idx := 0
		for i := 0; i < 36; i++ {
			ch := raw[i]
			if i == 8 || i == 13 || i == 18 || i == 23 {
				if ch != `-` {
					return errors.new_literal(err_invalid_uuid, .invalid_input, 'invalid 128-bit ble uuid hyphenation')
				}
				continue
			}
			nib := hex_nibble(ch) or {
				return errors.new_literal(err_invalid_uuid, .invalid_input, 'invalid 128-bit ble uuid hex')
			}
			if hex_idx < 16 {
				hi = (hi << 4) | u64(nib)
			} else {
				lo = (lo << 4) | u64(nib)
			}
			hex_idx++
		}
		if hi == 0 && lo == 0 {
			return errors.new_literal(err_invalid_uuid, .invalid_input, 'zero 128-bit ble uuid rejected')
		}
		return Uuid{
			hi: hi
			lo: lo
		}
	}
	return errors.new_literal(err_invalid_uuid, .invalid_input, 'invalid ble uuid length')
}

fn hex_nibble(b u8) !u8 {
	if b >= `0` && b <= `9` {
		return b - `0`
	}
	if b >= `a` && b <= `f` {
		return b - `a` + 10
	}
	if b >= `A` && b <= `F` {
		return b - `A` + 10
	}
	return error('non-hex')
}

// is_valid reports true iff u is non-zero.
pub fn (u Uuid) is_valid() bool {
	return u.hi != 0 || u.lo != 0
}

// equal reports exact equality between two valid Uuids.
pub fn (u Uuid) equal(other Uuid) bool {
	return u.is_valid() && u.hi == other.hi && u.lo == other.lo
}

// format_hex_into writes canonical lowercase 36-byte hyphenated UUID into dst (error-atomic).
pub fn (u Uuid) format_hex_into(mut dst []u8) !int {
	if !u.is_valid() {
		return errors.new_literal(err_invalid_uuid, .invalid_input, 'invalid zero ble uuid')
	}
	if dst.len < 36 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for ble uuid')
	}
	hex_chars := '0123456789abcdef'
	mut pos := 0
	for nib_idx := 15; nib_idx >= 0; nib_idx-- {
		dst[pos] = hex_chars[int((u.hi >> (nib_idx * 4)) & 0x0f)]
		pos++
		if pos == 8 || pos == 13 {
			dst[pos] = `-`
			pos++
		}
	}
	dst[pos] = `-`
	pos++
	for nib_idx := 15; nib_idx >= 0; nib_idx-- {
		dst[pos] = hex_chars[int((u.lo >> (nib_idx * 4)) & 0x0f)]
		pos++
		if pos == 23 {
			dst[pos] = `-`
			pos++
		}
	}
	return 36
}

// AdField is one parsed BLE Length-Type-Value advertisement record, always marked untrusted.
// Call destroy() idempotently under -gc none.
pub struct AdField {
pub:
	ad_type u8
	data    []u8
	trusted bool
mut:
	owned bool
}

// destroy releases owned data bytes idempotently under -gc none.
pub fn (mut f AdField) destroy() {
	if !f.owned {
		return
	}
	unsafe {
		if f.data.len > 0 || f.data.data != nil {
			f.data.free()
		}
	}
	f.owned = false
}

// parse_advertisement_payload parses untrusted BLE LTV AD structures up to max_len (<= 255).
// Rejects truncated lengths and zero AD types before allocation.
pub fn parse_advertisement_payload(raw []u8, max_len int) ![]AdField {
	if max_len <= 0 || max_len > max_extended_adv_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ble max_len')
	}
	if raw.len > max_len {
		return errors.new_literal(err_malformed_advertisement, .corrupt, 'ble advertisement exceeds max_len')
	}
	mut pos := 0
	mut count := 0
	for pos < raw.len {
		rec_len := int(raw[pos])
		if rec_len == 0 {
			for k := pos + 1; k < raw.len; k++ {
				if raw[k] != 0 {
					return errors.new_literal(err_malformed_advertisement, .corrupt, 'non-zero trailing bytes after ble advertisement terminator')
				}
			}
			break
		}
		pos++
		if rec_len > raw.len - pos {
			return errors.new_literal(err_malformed_advertisement, .corrupt, 'truncated ble advertisement field')
		}
		if raw[pos] == 0 {
			return errors.new_literal(err_malformed_advertisement, .corrupt, 'zero ble advertisement type')
		}
		count++
		pos += rec_len
	}
	if count == 0 {
		return []AdField{}
	}
	mut fields := []AdField{len: count}
	mut out_idx := 0
	pos = 0
	for pos < raw.len && out_idx < count {
		rec_len := int(raw[pos])
		if rec_len == 0 {
			break
		}
		pos++
		ad_type := raw[pos]
		data_len := rec_len - 1
		mut data := []u8{len: data_len}
		for j := 0; j < data_len; j++ {
			data[j] = raw[pos + 1 + j]
		}
		fields[out_idx] = AdField{
			ad_type: ad_type
			data:    data
			trusted: false
			owned:   true
		}
		out_idx++
		pos += rec_len
	}
	return fields
}

// Peripheral describes an observed BLE device without assuming address stability.
// 0-heap pure value type (48-bit address packed into addr_u48).
pub struct Peripheral {
pub:
	opaque_handle    u64
	address_kind     AddressKind
	addr_u48         u64
	rssi_dbm         i8
	observed_mono_ns u64
	quality          hal.SampleQuality
}

// is_address_stable reports false for .unset and rotating private addresses (RPA/NRPA).
pub fn (p Peripheral) is_address_stable() bool {
	return p.address_kind in [.public_addr, .random_static]
}

// is_fresh reports whether p is a valid observation within max_age_ns of now_mono_ns.
pub fn (p Peripheral) is_fresh(now_mono_ns u64, max_age_ns u64) bool {
	if p.address_kind == .unset || p.opaque_handle == 0 || max_age_ns == 0
		|| now_mono_ns < p.observed_mono_ns {
		return false
	}
	return (now_mono_ns - p.observed_mono_ns) <= max_age_ns
}

// Characteristic describes a GATT characteristic's UUID, properties bitmask, security, and value cap.
// Zero value Characteristic{} fails closed.
pub struct Characteristic {
pub:
	uuid            Uuid
	properties      u8
	security        SecurityRequirement
	max_value_bytes int
}

// validate verifies UUID, properties bitmask, security level, and positive value cap.
pub fn (c Characteristic) validate() ! {
	if !c.uuid.is_valid() || c.properties == 0 || (c.properties & ~prop_all_valid) != 0
		|| c.security == .unset || c.max_value_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ble characteristic')
	}
}

// Service groups a GATT service UUID and its declared Characteristics.
// Call destroy() on owned Services under -gc none.
pub struct Service {
pub:
	uuid            Uuid
	primary         bool
	characteristics []Characteristic
mut:
	owned bool
}

// validate verifies service UUID and every declared characteristic.
pub fn (s &Service) validate() ! {
	if !s.uuid.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ble service uuid')
	}
	for ch in s.characteristics {
		ch.validate()!
	}
}

// destroy releases owned characteristics slice idempotently under -gc none.
pub fn (mut s Service) destroy() {
	if !s.owned {
		return
	}
	unsafe {
		if s.characteristics.len > 0 || s.characteristics.data != nil {
			s.characteristics.free()
		}
	}
	s.owned = false
}

// ScanFilter bounds BLE peripheral discovery results, freshness, and optional RSSI floor.
// Zero value ScanFilter{} fails closed.
pub struct ScanFilter {
pub:
	max_results  int
	max_age_ns   u64
	has_min_rssi bool
	min_rssi_dbm i8
}

// validate checks ScanFilter bounds fail-closed (min_rssi_dbm must be <= 0 when enabled).
pub fn (f ScanFilter) validate() ! {
	if f.max_results <= 0 || f.max_age_ns == 0 || (f.has_min_rssi && f.min_rssi_dbm > 0) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ble scan filter')
	}
}

// BlePermissionFn queries live OS Bluetooth permission status from the provider.
pub type BlePermissionFn = fn (voidptr) PermissionStatus

// BleLinkSecurityFn queries the live negotiated SecurityRequirement for a connected peripheral handle.
pub type BleLinkSecurityFn = fn (voidptr, u64) !SecurityRequirement

// BleDiscoverFn is the BleProviderRef callback scanning nearby peripherals.
pub type BleDiscoverFn = fn (voidptr, mut bctx.Context, ScanFilter) ![]Peripheral

// BleReadCharFn is the BleProviderRef callback reading a GATT characteristic into dst.
pub type BleReadCharFn = fn (voidptr, mut bctx.Context, u64, Uuid, Uuid, mut []u8) !int

// BleWriteCharFn is the BleProviderRef callback writing a GATT characteristic value.
pub type BleWriteCharFn = fn (voidptr, mut bctx.Context, u64, Uuid, Uuid, []u8) !

// BleProviderRef is a non-owning vtable bridging ble.Adapter to an OS Bluetooth stack.
// Zero value BleProviderRef{} fails closed.
pub struct BleProviderRef {
pub:
	self             voidptr
	permission_fn    BlePermissionFn   = unsafe { nil }
	link_security_fn BleLinkSecurityFn = unsafe { nil }
	discover_fn      BleDiscoverFn     = unsafe { nil }
	read_char_fn     BleReadCharFn     = unsafe { nil }
	write_char_fn    BleWriteCharFn    = unsafe { nil }
	name             string
}

// validate verifies all BLE provider callbacks and name.
pub fn (p BleProviderRef) validate() ! {
	if p.permission_fn == unsafe { nil } || p.link_security_fn == unsafe { nil }
		|| p.discover_fn == unsafe { nil } || p.read_char_fn == unsafe { nil }
		|| p.write_char_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete ble provider ref')
	}
}

// AdapterConfig configures MTU ceiling, advertisement byte ceiling, and clock.
// OS permission and per-peripheral link security are queried live from BleProviderRef.
// Zero value AdapterConfig{} fails closed.
pub struct AdapterConfig {
pub:
	max_mtu     int
	max_adv_len int
	clock       observe.ClockRef
}

// validate verifies MTU (>= 23 per BLE spec), advertisement cap, and clock.
pub fn (c AdapterConfig) validate() ! {
	if c.max_mtu < 23 || c.max_adv_len <= 0 || c.max_adv_len > max_extended_adv_bytes
		|| !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ble adapter config')
	}
}

// Adapter enforces live OS permission, negotiated link security, and MTU bounds over BleProviderRef.
// Single owner; call destroy() idempotently under -gc none.
pub struct Adapter {
mut:
	cfg         AdapterConfig
	provider    BleProviderRef
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

fn check_ble_ctx(ctx &bctx.Context) ! {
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

fn map_ble_provider_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == err_canceled || code == bctx.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'ble operation canceled')
	}
	if code == err_deadline_exceeded || code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'ble operation deadline exceeded')
	}
	if code == err_permission_denied {
		return errors.new_literal(err_permission_denied, .conflict, 'ble permission denied')
	}
	if code == err_property_denied {
		return errors.new_literal(err_property_denied, .conflict, 'ble property or security denied')
	}
	if code == err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'ble limit exceeded')
	}
	if code == err_buffer_too_small {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'ble buffer too small')
	}
	return errors.new_literal(err_provider_failed, .unavailable, 'ble provider failed')
}

fn security_rank(s SecurityRequirement) int {
	return match s {
		.unset { 0 }
		.open { 1 }
		.encrypted { 2 }
		.authenticated_mitm { 3 }
	}
}

// new_adapter validates cfg and provider and queries live OS permission (failing closed unless .granted).
pub fn new_adapter(cfg AdapterConfig, provider BleProviderRef) !Adapter {
	cfg.validate()!
	provider.validate()!
	if provider.permission_fn(provider.self) != .granted {
		return errors.new_literal(err_permission_denied, .conflict, 'ble os permission denied')
	}
	return Adapter{
		cfg:         cfg
		provider:    provider
		mtx:         sync.new_mutex()
		initialized: true
	}
}

// discover checks live OS permission and scans nearby peripherals enforcing filter bounds and freshness.
pub fn (mut a Adapter) discover(mut ctx bctx.Context, filter ScanFilter) ![]Peripheral {
	if !a.initialized || a.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'ble adapter not initialized')
	}
	check_ble_ctx(&ctx)!
	filter.validate()!
	a.mtx.lock()
	defer {
		a.mtx.unlock()
	}
	if !a.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'ble adapter not initialized')
	}
	if a.provider.permission_fn(a.provider.self) != .granted {
		return errors.new_literal(err_permission_denied, .conflict, 'ble os permission denied')
	}
	raw_list := a.provider.discover_fn(a.provider.self, mut ctx, filter) or {
		return map_ble_provider_err(err)
	}
	defer {
		unsafe {
			if raw_list.len > 0 || raw_list.data != nil {
				raw_list.free()
			}
		}
	}
	now_ns := a.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'ble clock failed')
	}
	mut matched := 0
	for p in raw_list {
		if matched >= filter.max_results {
			break
		}
		if !p.is_fresh(now_ns, filter.max_age_ns) {
			continue
		}
		if filter.has_min_rssi && p.rssi_dbm < filter.min_rssi_dbm {
			continue
		}
		matched++
	}
	if matched == 0 {
		return []Peripheral{}
	}
	mut out := []Peripheral{len: matched}
	mut idx := 0
	for p in raw_list {
		if idx >= matched {
			break
		}
		if !p.is_fresh(now_ns, filter.max_age_ns) {
			continue
		}
		if filter.has_min_rssi && p.rssi_dbm < filter.min_rssi_dbm {
			continue
		}
		out[idx] = p
		idx++
	}
	return out
}

// read_characteristic_into checks live permission, prop_read, negotiated link security, and dst.len before reading.
// Pre-I/O rejections leave dst untouched; provider reads are staged so overflow never mutates dst.
pub fn (mut a Adapter) read_characteristic_into(mut ctx bctx.Context, handle u64, svc Uuid, chr &Characteristic, mut dst []u8) !int {
	if !a.initialized || a.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'ble adapter not initialized')
	}
	check_ble_ctx(&ctx)!
	if handle == 0 || !svc.is_valid() || chr == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ble read arguments')
	}
	chr.validate()!
	if (chr.properties & prop_read) == 0 {
		return errors.new_literal(err_property_denied, .conflict, 'ble characteristic is not readable')
	}
	if dst.len == 0 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer is empty')
	}
	a.mtx.lock()
	defer {
		a.mtx.unlock()
	}
	if !a.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'ble adapter not initialized')
	}
	if a.provider.permission_fn(a.provider.self) != .granted {
		return errors.new_literal(err_permission_denied, .conflict, 'ble os permission denied')
	}
	link_sec := a.provider.link_security_fn(a.provider.self, handle) or {
		return map_ble_provider_err(err)
	}
	if security_rank(link_sec) < security_rank(chr.security) {
		return errors.new_literal(err_property_denied, .conflict, 'ble link security insufficient for read')
	}
	cap_limit := if chr.max_value_bytes < a.cfg.max_mtu {
		chr.max_value_bytes
	} else {
		a.cfg.max_mtu
	}
	if cap_limit <= 0 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'ble read limit is zero')
	}
	// vlint:allow(mem-into-direct-alloc): The provider needs the configured capacity (no fixed upper bound) and may write before failing or reporting a length larger than dst.
	mut stage := []u8{len: cap_limit}
	defer {
		unsafe {
			stage.free()
		}
	}
	n := a.provider.read_char_fn(a.provider.self, mut ctx, handle, svc, chr.uuid, mut stage) or {
		return map_ble_provider_err(err)
	}
	if n < 0 || n > cap_limit {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'ble read exceeded characteristic/mtu cap')
	}
	if n > dst.len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for characteristic value')
	}
	for i := 0; i < n; i++ {
		dst[i] = stage[i]
	}
	return n
}

// write_characteristic checks prop_write/prop_write_no_resp, link security, and MTU before writing value.
pub fn (mut a Adapter) write_characteristic(mut ctx bctx.Context, handle u64, svc Uuid, chr &Characteristic, value []u8) ! {
	if !a.initialized || a.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'ble adapter not initialized')
	}
	check_ble_ctx(&ctx)!
	if handle == 0 || !svc.is_valid() || chr == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ble write arguments')
	}
	chr.validate()!
	if (chr.properties & (prop_write | prop_write_no_resp)) == 0 {
		return errors.new_literal(err_property_denied, .conflict, 'ble characteristic is not writable')
	}
	if value.len > chr.max_value_bytes || value.len > a.cfg.max_mtu {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'ble write value exceeds characteristic/mtu cap')
	}
	a.mtx.lock()
	defer {
		a.mtx.unlock()
	}
	if !a.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'ble adapter not initialized')
	}
	if a.provider.permission_fn(a.provider.self) != .granted {
		return errors.new_literal(err_permission_denied, .conflict, 'ble os permission denied')
	}
	link_sec := a.provider.link_security_fn(a.provider.self, handle) or {
		return map_ble_provider_err(err)
	}
	if security_rank(link_sec) < security_rank(chr.security) {
		return errors.new_literal(err_property_denied, .conflict, 'ble link security insufficient for write')
	}
	a.provider.write_char_fn(a.provider.self, mut ctx, handle, svc, chr.uuid, value) or {
		return map_ble_provider_err(err)
	}
}

// destroy releases owned Adapter state idempotently under -gc none.
pub fn (mut a Adapter) destroy() {
	if !a.initialized {
		return
	}
	if a.mtx != unsafe { nil } {
		a.mtx.destroy()
		unsafe {
			free(a.mtx)
		}
		a.mtx = unsafe { nil }
	}
	a.initialized = false
}
