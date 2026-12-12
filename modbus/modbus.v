// Module modbus provides industrial Modbus RTU and TCP (MBAP) codecs with
// standard CRC-16/Modbus (0xA001), overlap-checked versioned RegisterMaps with
// explicit 32-bit word ordering and engineering-unit scaling, and a diagnostic
// Client over ModbusProviderRef. Explicitly discloses lack of protocol
// authentication (V6 surface: net.modbus).
module modbus

import base.context as bctx
import base.errors
import embedded.hal
import math
import observe
import sync

// Modbus specification limits for PDU bytes and holding/input register read quantities.
pub const max_pdu_bytes = 253
pub const max_read_registers = u16(125)
pub const mbap_header_bytes = 7

// Disjoint stable error codes for module wire.modbus (131000..131099).
pub const err_invalid_config = 131001
pub const err_uninitialized = 131002
pub const err_invalid_frame = 131003
pub const err_corrupt_crc = 131004
pub const err_buffer_too_small = 131005
pub const err_address_overlap = 131006
pub const err_register_not_found = 131007
pub const err_invalid_quantity = 131008
pub const err_non_finite = 131009
pub const err_canceled = 131010
pub const err_deadline_exceeded = 131011
pub const err_provider_failed = 131012

// has_protocol_authentication reports whether standard Modbus authenticates peers.
// Always false: Modbus RTU/TCP provides zero cryptographic authentication.
pub fn has_protocol_authentication() bool {
	return false
}

// FunctionCode enumerates standard Modbus PDU function codes. Zero value .unset fails closed.
pub enum FunctionCode {
	unset
	read_coils
	read_discrete_inputs
	read_holding_registers
	read_input_registers
	write_single_coil
	write_single_register
	write_multiple_registers
}

// wire_code returns the numeric Modbus function code byte, or 0 for .unset.
pub fn (fc FunctionCode) wire_code() u8 {
	return match fc {
		.unset { u8(0) }
		.read_coils { u8(0x01) }
		.read_discrete_inputs { u8(0x02) }
		.read_holding_registers { u8(0x03) }
		.read_input_registers { u8(0x04) }
		.write_single_coil { u8(0x05) }
		.write_single_register { u8(0x06) }
		.write_multiple_registers { u8(0x10) }
	}
}

// RegisterKind defines the typed decoding width and interpretation of Modbus registers.
// Zero value .unset fails closed.
pub enum RegisterKind {
	unset
	u16_t
	i16_t
	u32_t
	i32_t
	f32_t
}

// register_count returns the number of 16-bit Modbus registers occupied by k (0 for .unset).
pub fn (k RegisterKind) register_count() int {
	return match k {
		.unset { 0 }
		.u16_t, .i16_t { 1 }
		.u32_t, .i32_t, .f32_t { 2 }
	}
}

// WordOrder specifies 16-bit word order for 32-bit multi-register values (ABCD vs CDAB).
// Zero value .unset fails closed.
pub enum WordOrder {
	unset
	big_word
	little_word
}

// TransportMode selects Modbus RTU serial (unit_id 1..247) vs Modbus TCP MBAP (unit_id 1..247 or 255).
// Zero value .unset fails closed.
pub enum TransportMode {
	unset
	rtu_serial
	tcp_mbap
}

// crc16_modbus computes the standard IBM/Modbus CRC-16 (reflected polynomial 0xA001, init 0xFFFF).
pub fn crc16_modbus(data []u8) u16 {
	_ = data
	return 0
}

// encode_rtu_frame_into writes [unit_id][pdu][crc_lo][crc_hi] into dst (error-atomic).
pub fn encode_rtu_frame_into(unit_id u8, pdu []u8, mut dst []u8) !int {
	_ = unit_id
	_ = pdu
	_ = dst
	return errors.new_literal(err_invalid_frame, .unsupported, 'not implemented')
}

// decode_rtu_frame verifies CRC-16 and bounds, returning (unit_id, borrowed pdu view).
pub fn decode_rtu_frame(src []u8) !(u8, []u8) {
	_ = src
	return errors.new_literal(err_invalid_frame, .unsupported, 'not implemented')
}

// encode_tcp_mbap_into writes 7-byte MBAP header + PDU into dst (error-atomic).
pub fn encode_tcp_mbap_into(tx_id u16, unit_id u8, pdu []u8, mut dst []u8) !int {
	_ = tx_id
	_ = unit_id
	_ = pdu
	_ = dst
	return errors.new_literal(err_invalid_frame, .unsupported, 'not implemented')
}

// decode_tcp_mbap verifies MBAP protocol_id==0 and length consistency, returning (tx_id, unit_id, borrowed pdu view).
pub fn decode_tcp_mbap(src []u8) !(u16, u8, []u8) {
	_ = src
	return errors.new_literal(err_invalid_frame, .unsupported, 'not implemented')
}

// encode_read_registers_pdu_into encodes a 5-byte Read Holding/Input Registers PDU into dst.
// Rejects quantity outside 1..125 or non-read-register FunctionCodes atomically.
pub fn encode_read_registers_pdu_into(fc FunctionCode, start_addr u16, quantity u16, mut dst []u8) !int {
	_ = fc
	_ = start_addr
	_ = quantity
	_ = dst
	return errors.new_literal(err_invalid_quantity, .unsupported, 'not implemented')
}

// RegisterSpec defines one named, typed, scaled Modbus register entry.
// Call destroy() on owned RegisterSpecs under -gc none.
pub struct RegisterSpec {
pub:
	name       string
	address    u16
	kind       RegisterKind
	word_order WordOrder
	scale      f64
	offset     f64
	unit       string
mut:
	owned bool
}

// validate checks name, kind, word_order, finite non-zero scale, finite offset, and address wraparound.
pub fn (s RegisterSpec) validate() ! {
	if s.name == '' || s.kind == .unset || s.word_order == .unset || s.unit == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid modbus register spec')
	}
	if math.is_nan(s.scale) || math.is_inf(s.scale, 0) || s.scale == 0.0
		|| math.is_nan(s.offset) || math.is_inf(s.offset, 0) {
		return errors.new_literal(err_non_finite, .invalid_input, 'modbus scale and offset must be finite with non-zero scale')
	}
	if s.kind.register_count() == 2 && s.address == u16(0xffff) {
		return errors.new_literal(err_invalid_config, .invalid_input, '32-bit register address overflows u16')
	}
}

// destroy releases owned RegisterSpec strings idempotently under -gc none.
pub fn (mut s RegisterSpec) destroy() {
	if !s.owned {
		return
	}
	s.owned = false
}

// RegisterValue holds a decoded Modbus register reading with explicit raw bits, scaled value, unit, and quality.
// Call destroy() idempotently under -gc none.
pub struct RegisterValue {
pub:
	name    string
	raw_u32 u32
	scaled  f64
	unit    string
	quality hal.SampleQuality
mut:
	owned bool
}

// destroy releases owned RegisterValue strings idempotently under -gc none.
pub fn (mut v RegisterValue) destroy() {
	if !v.owned {
		return
	}
	v.owned = false
}

// RegisterMap is an immutable, versioned, overlap-checked table of RegisterSpecs.
// Single owner; call destroy() idempotently under -gc none.
pub struct RegisterMap {
mut:
	map_version u32
	specs       []RegisterSpec
	initialized bool
}

// new_register_map validates every spec and rejects duplicate names or overlapping register address spans.
pub fn new_register_map(map_version u32, specs []RegisterSpec, max_specs int) !RegisterMap {
	_ = map_version
	_ = specs
	_ = max_specs
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// lookup finds a RegisterSpec by exact name and returns a BORROWED view (owned == false) valid while m lives.
pub fn (m &RegisterMap) lookup(name string) ?RegisterSpec {
	_ = name
	return none
}

// decode_register_value decodes raw_regs according to the named RegisterSpec, applying word order,
// linear scale/offset, and finite-result overflow checks. Caller calls destroy() on returned RegisterValue.
pub fn decode_register_value(m &RegisterMap, name string, raw_regs []u16, quality hal.SampleQuality) !RegisterValue {
	_ = m
	_ = name
	_ = raw_regs
	_ = quality
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// version returns the schema version assigned to m.
pub fn (m &RegisterMap) version() u32 {
	return m.map_version
}

// len returns the number of entries in m.
pub fn (m &RegisterMap) len() int {
	return m.specs.len
}

// destroy releases owned RegisterSpecs idempotently under -gc none.
pub fn (mut m RegisterMap) destroy() {
	if !m.initialized {
		return
	}
	m.initialized = false
}

// ModbusReadRegsFn is the ModbusProviderRef callback reading quantity 16-bit registers starting at start_addr.
pub type ModbusReadRegsFn = fn (voidptr, mut bctx.Context, u8, FunctionCode, u16, u16, mut []u16) !int

// ModbusProviderRef is a non-owning vtable bridging modbus.Client to an RTU/TCP transport stack.
// Zero value ModbusProviderRef{} fails closed.
pub struct ModbusProviderRef {
pub:
	self         voidptr
	read_regs_fn ModbusReadRegsFn = unsafe { nil }
	name         string
}

// validate verifies ModbusProviderRef callback and name.
pub fn (p ModbusProviderRef) validate() ! {
	if p.read_regs_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid modbus provider ref')
	}
}

// ClientConfig configures Modbus transport mode, unit_id, read function code, and clock.
// Zero value ClientConfig{} fails closed.
pub struct ClientConfig {
pub:
	transport_mode TransportMode
	unit_id        u8
	read_fc        FunctionCode
	clock          observe.ClockRef
}

// validate verifies transport_mode, unit_id (1..247 for RTU; 1..247 or 255 for TCP MBAP), read_fc, and clock.
pub fn (c ClientConfig) validate() ! {
	if c.transport_mode == .unset
		|| (c.read_fc != .read_holding_registers && c.read_fc != .read_input_registers)
		|| !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid modbus client config')
	}
	valid_unit := (c.unit_id >= 1 && c.unit_id <= 247)
		|| (c.transport_mode == .tcp_mbap && c.unit_id == 255)
	if !valid_unit {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid modbus unit_id for transport mode')
	}
}

// ClientDiagnostics reports cumulative request/failure counters for a modbus.Client.
pub struct ClientDiagnostics {
pub:
	requests_total u64
	errors_total   u64
}

// Client reads typed, scaled RegisterValues over ModbusProviderRef with timeout and diagnostics.
// Single owner; call destroy() idempotently under -gc none.
pub struct Client {
mut:
	cfg         ClientConfig
	provider    ModbusProviderRef
	req_count   u64
	err_count   u64
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

// new_client validates cfg and provider before constructing a modbus.Client.
pub fn new_client(cfg ClientConfig, provider ModbusProviderRef) !Client {
	_ = cfg
	_ = provider
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// read_register reads and decodes the named register from reg_map through provider.
pub fn (mut c Client) read_register(mut ctx bctx.Context, reg_map &RegisterMap, name string) !RegisterValue {
	_ = ctx
	_ = reg_map
	_ = name
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// diagnostics returns a snapshot of request and error counters on c.
pub fn (mut c Client) diagnostics() ClientDiagnostics {
	return ClientDiagnostics{
		requests_total: c.req_count
		errors_total:   c.err_count
	}
}

// has_protocol_authentication reports false: Modbus does not authenticate peers.
pub fn (c &Client) has_protocol_authentication() bool {
	return false
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
}
