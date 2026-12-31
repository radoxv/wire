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

fn crc16_modbus_step(crc_in u16, b u8) u16 {
	mut crc := crc_in ^ u16(b)
	for _ in 0 .. 8 {
		if (crc & u16(1)) != 0 {
			crc = (crc >> 1) ^ u16(0xa001)
		} else {
			crc >>= 1
		}
	}
	return crc
}

// crc16_modbus computes the standard IBM/Modbus CRC-16 (reflected polynomial 0xA001, init 0xFFFF).
pub fn crc16_modbus(data []u8) u16 {
	mut crc := u16(0xffff)
	for b in data {
		crc = crc16_modbus_step(crc, b)
	}
	return crc
}

// encode_rtu_frame_into writes [unit_id][pdu][crc_lo][crc_hi] into dst (error-atomic).
pub fn encode_rtu_frame_into(unit_id u8, pdu []u8, mut dst []u8) !int {
	if unit_id > 247 || pdu.len < 1 || pdu.len > max_pdu_bytes {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid modbus rtu unit_id or pdu length')
	}
	total := pdu.len + 3
	if dst.len < total {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	mut crc := crc16_modbus_step(u16(0xffff), unit_id)
	dst[0] = unit_id
	for i in 0 .. pdu.len {
		b := pdu[i]
		dst[1 + i] = b
		crc = crc16_modbus_step(crc, b)
	}
	dst[1 + pdu.len] = u8(crc & u16(0xff))
	dst[2 + pdu.len] = u8(crc >> 8)
	return total
}

// decode_rtu_frame verifies CRC-16 and bounds, returning (unit_id, borrowed pdu view).
pub fn decode_rtu_frame(src []u8) !(u8, []u8) {
	if src.len < 4 || src.len - 3 > max_pdu_bytes || src[0] > 247 {
		return errors.new_literal(err_invalid_frame, .corrupt, 'invalid modbus rtu frame')
	}
	payload_end := src.len - 2
	expected_crc := crc16_modbus(src[..payload_end])
	got_crc := u16(src[payload_end]) | (u16(src[payload_end + 1]) << 8)
	if expected_crc != got_crc {
		return errors.new_literal(err_corrupt_crc, .corrupt, 'modbus rtu crc mismatch')
	}
	return src[0], src[1..payload_end]
}

// encode_tcp_mbap_into writes 7-byte MBAP header + PDU into dst (error-atomic).
pub fn encode_tcp_mbap_into(tx_id u16, unit_id u8, pdu []u8, mut dst []u8) !int {
	if pdu.len < 1 || pdu.len > max_pdu_bytes {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid modbus pdu length')
	}
	if dst.len < mbap_header_bytes || dst.len - mbap_header_bytes < pdu.len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	total := mbap_header_bytes + pdu.len
	len_field := u16(pdu.len + 1)
	dst[0] = u8(tx_id >> 8)
	dst[1] = u8(tx_id & u16(0xff))
	dst[2] = 0
	dst[3] = 0
	dst[4] = u8(len_field >> 8)
	dst[5] = u8(len_field & u16(0xff))
	dst[6] = unit_id
	for i in 0 .. pdu.len {
		dst[mbap_header_bytes + i] = pdu[i]
	}
	return total
}

// decode_tcp_mbap verifies MBAP protocol_id==0 and length consistency, returning (tx_id, unit_id, borrowed pdu view).
pub fn decode_tcp_mbap(src []u8) !(u16, u8, []u8) {
	if src.len < mbap_header_bytes + 1 || src.len - mbap_header_bytes > max_pdu_bytes {
		return errors.new_literal(err_invalid_frame, .corrupt, 'invalid modbus mbap frame length')
	}
	proto_id := (u16(src[2]) << 8) | u16(src[3])
	length := (u16(src[4]) << 8) | u16(src[5])
	if proto_id != 0 || length != u16(src.len - 6) {
		return errors.new_literal(err_invalid_frame, .corrupt, 'invalid modbus mbap header')
	}
	tx_id := (u16(src[0]) << 8) | u16(src[1])
	return tx_id, src[6], src[mbap_header_bytes..]
}

// encode_read_registers_pdu_into encodes a 5-byte Read Holding/Input Registers PDU into dst.
// Rejects quantity outside 1..125 or non-read-register FunctionCodes atomically.
pub fn encode_read_registers_pdu_into(fc FunctionCode, start_addr u16, quantity u16, mut dst []u8) !int {
	if fc != .read_holding_registers && fc != .read_input_registers {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid read registers function code')
	}
	if quantity < 1 || quantity > max_read_registers || u32(start_addr) + u32(quantity) > u32(65536) {
		return errors.new_literal(err_invalid_quantity, .invalid_input, 'invalid modbus register read quantity')
	}
	if dst.len < 5 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	dst[0] = fc.wire_code()
	dst[1] = u8(start_addr >> 8)
	dst[2] = u8(start_addr & u16(0xff))
	dst[3] = u8(quantity >> 8)
	dst[4] = u8(quantity & u16(0xff))
	return 5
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
	unsafe {
		mut n := s.name
		mut u := s.unit
		n.free()
		u.free()
	}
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
	unsafe {
		mut n := v.name
		mut u := v.unit
		n.free()
		u.free()
	}
}

// RegisterMap is an immutable, versioned, overlap-checked table of RegisterSpecs.
// Single owner; call destroy() idempotently under -gc none.
pub struct RegisterMap {
mut:
	map_version u32
	specs       []RegisterSpec
	initialized bool
}

fn clone_register_spec(s RegisterSpec) RegisterSpec {
	return RegisterSpec{
		name:       s.name.clone()
		address:    s.address
		kind:       s.kind
		word_order: s.word_order
		scale:      s.scale
		offset:     s.offset
		unit:       s.unit.clone()
		owned:      true
	}
}

// new_register_map validates every spec and rejects duplicate names or overlapping register address spans.
pub fn new_register_map(map_version u32, specs []RegisterSpec, max_specs int) !RegisterMap {
	if map_version == 0 || max_specs <= 0 || specs.len == 0 || specs.len > max_specs {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid modbus register map config')
	}
	mut cloned := []RegisterSpec{cap: specs.len}
	unsafe {
		cloned.flags.set(.noslices)
	}
	mut ok := false
	defer {
		if !ok {
			for i in 0 .. cloned.len {
				cloned[i].destroy()
			}
			unsafe {
				cloned.free()
			}
		}
	}
	for i in 0 .. specs.len {
		s := specs[i]
		s.validate()!
		s_start := u32(s.address)
		s_end := s_start + u32(s.kind.register_count())
		for j in 0 .. i {
			prev := specs[j]
			if s.name == prev.name {
				return errors.new_literal(err_address_overlap, .conflict, 'duplicate modbus register name')
			}
			p_start := u32(prev.address)
			p_end := p_start + u32(prev.kind.register_count())
			if s_start < p_end && p_start < s_end {
				return errors.new_literal(err_address_overlap, .conflict, 'overlapping modbus register address span')
			}
		}
		cloned << clone_register_spec(s)
	}
	ok = true
	return RegisterMap{
		map_version: map_version
		specs:       cloned
		initialized: true
	}
}

// lookup finds a RegisterSpec by exact name and returns a BORROWED view (owned == false) valid while m lives.
pub fn (m &RegisterMap) lookup(name string) ?RegisterSpec {
	if !m.initialized || name == '' {
		return none
	}
	for s in m.specs {
		if s.name == name {
			return RegisterSpec{
				name:       s.name
				address:    s.address
				kind:       s.kind
				word_order: s.word_order
				scale:      s.scale
				offset:     s.offset
				unit:       s.unit
				owned:      false
			}
		}
	}
	return none
}

// decode_register_value decodes raw_regs according to the named RegisterSpec, applying word order,
// linear scale/offset, and finite-result overflow checks. Caller calls destroy() on returned RegisterValue.
pub fn decode_register_value(m &RegisterMap, name string, raw_regs []u16, quality hal.SampleQuality) !RegisterValue {
	if m == unsafe { nil } || !m.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized modbus register map')
	}
	if quality == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'sample quality must not be unset')
	}
	spec := m.lookup(name) or {
		return errors.new_literal(err_register_not_found, .not_found, 'modbus register not found')
	}
	reg_count := spec.kind.register_count()
	if raw_regs.len != reg_count {
		return errors.new_literal(err_invalid_quantity, .invalid_input, 'raw register count mismatch')
	}
	raw_u32 := if reg_count == 1 {
		u32(raw_regs[0])
	} else if spec.word_order == .big_word {
		(u32(raw_regs[0]) << 16) | u32(raw_regs[1])
	} else {
		(u32(raw_regs[1]) << 16) | u32(raw_regs[0])
	}
	val := match spec.kind {
		.u16_t {
			f64(u16(raw_u32))
		}
		.i16_t {
			f64(i16(u16(raw_u32)))
		}
		.u32_t {
			f64(raw_u32)
		}
		.i32_t {
			f64(i32(raw_u32))
		}
		.f32_t {
			fv := math.f32_from_bits(raw_u32)
			if math.is_nan(f64(fv)) || math.is_inf(f64(fv), 0) {
				return errors.new_literal(err_non_finite, .invalid_input, 'decoded f32 register is non-finite')
			}
			f64(fv)
		}
		.unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset register kind')
		}
	}
	scaled := val * spec.scale + spec.offset
	if math.is_nan(scaled) || math.is_inf(scaled, 0) {
		return errors.new_literal(err_non_finite, .invalid_input, 'scaled modbus register value is non-finite')
	}
	return RegisterValue{
		name:    spec.name.clone()
		raw_u32: raw_u32
		scaled:  scaled
		unit:    spec.unit.clone()
		quality: quality
		owned:   true
	}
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
	for i in 0 .. m.specs.len {
		m.specs[i].destroy()
	}
	unsafe {
		m.specs.free()
	}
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
	cfg.validate()!
	provider.validate()!
	return Client{
		cfg:         cfg
		provider:    provider
		mtx:         sync.new_mutex()
		initialized: true
	}
}

// read_register reads and decodes the named register from reg_map through provider.
pub fn (mut c Client) read_register(mut ctx bctx.Context, reg_map &RegisterMap, name string) !RegisterValue {
	if !c.initialized || reg_map == unsafe { nil } || !reg_map.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized modbus client or register map')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'modbus read deadline exceeded')
		}
		return errors.new_literal(err_canceled, .canceled, 'modbus read canceled')
	}
	spec := reg_map.lookup(name) or {
		return errors.new_literal(err_register_not_found, .not_found, 'modbus register not found')
	}
	qty := u16(spec.kind.register_count())
	if qty == 0 || u32(spec.address) + u32(qty) > u32(65536) {
		return errors.new_literal(err_invalid_quantity, .invalid_input, 'modbus register span overflow')
	}
	c.mtx.lock()
	c.req_count++
	c.mtx.unlock()
	mut buf := []u16{len: int(qty)}
	defer {
		unsafe {
			buf.free()
		}
	}
	n := c.provider.read_regs_fn(c.provider.self, mut ctx, c.cfg.unit_id, c.cfg.read_fc,
		spec.address, qty, mut buf) or {
		errors.destroy_error(err)
		c.mtx.lock()
		c.err_count++
		c.mtx.unlock()
		return errors.new_literal(err_provider_failed, .unavailable, 'modbus provider read failed')
	}
	if n != int(qty) {
		c.mtx.lock()
		c.err_count++
		c.mtx.unlock()
		return errors.new_literal(err_invalid_quantity, .invalid_input, 'modbus provider returned wrong register count')
	}
	val := decode_register_value(reg_map, name, buf, .valid) or {
		c.mtx.lock()
		c.err_count++
		c.mtx.unlock()
		return err
	}
	return val
}

// diagnostics returns a snapshot of request and error counters on c.
pub fn (mut c Client) diagnostics() ClientDiagnostics {
	if !c.initialized || c.mtx == unsafe { nil } {
		return ClientDiagnostics{
			requests_total: c.req_count
			errors_total:   c.err_count
		}
	}
	c.mtx.lock()
	defer {
		c.mtx.unlock()
	}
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
	if c.mtx != unsafe { nil } {
		c.mtx.destroy()
		unsafe {
			free(c.mtx)
		}
		c.mtx = unsafe { nil }
	}
}
