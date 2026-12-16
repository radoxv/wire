// Module can provides a CAN 2.0A/B, CAN FD, and CANopen adapter enforcing
// ISO 11898-1 arbitration ID widths, exact DLC-to-length bijection, bus error
// state classification, and CANopen COB-ID derivation over CanProviderRef.
// Explicitly disclaims functional-safety certification (V6 surface: net.can).
module can

import base.context as bctx
import base.errors
import embedded.hal
import observe
import sync

// ISO 11898-1 maximum 11-bit standard and 29-bit extended arbitration IDs.
pub const max_std_id = u32(0x7ff)
pub const max_ext_id = u32(0x1fffffff)
pub const max_classic_data_len = 8
pub const max_fd_data_len = 64

// Disjoint stable error codes for module wire.can (131200..131299).
pub const err_invalid_config = 131201
pub const err_uninitialized = 131202
pub const err_invalid_id = 131203
pub const err_invalid_dlc = 131204
pub const err_invalid_flags = 131205
pub const err_invalid_node = 131206
pub const err_bus_off = 131207
pub const err_fd_unsupported = 131208
pub const err_canceled = 131209
pub const err_deadline_exceeded = 131210
pub const err_provider_failed = 131211

// is_safety_certified reports whether wire.can holds functional-safety certification.
// Always false: no ISO 26262 or IEC 61508 certification is claimed.
pub fn is_safety_certified() bool {
	return false
}

// FrameFormat selects classic CAN vs CAN FD and 11-bit vs 29-bit IDs. Zero value .unset fails closed.
pub enum FrameFormat {
	unset
	classic_std_11
	classic_ext_29
	fd_std_11
	fd_ext_29
}

// BusErrorState classifies ISO 11898-1 CAN controller error states. Zero value .unset fails closed.
pub enum BusErrorState {
	unset
	error_active
	error_passive
	bus_off
}

// CanopenService enumerates standard CiA 301 CANopen pre-defined connection set services.
// Zero value .unset fails closed.
pub enum CanopenService {
	unset
	nmt
	sync
	emcy
	pdo1_tx
	pdo1_rx
	sdo_tx
	sdo_rx
	heartbeat
}

// dlc_from_len maps an exact ISO 11898-1 payload byte length to its 4-bit DLC code.
pub fn dlc_from_len(byte_len int, is_fd bool) !u8 {
	if byte_len < 0 {
		return errors.new_literal(err_invalid_dlc, .invalid_input, 'negative can payload length')
	}
	if !is_fd {
		if byte_len <= max_classic_data_len {
			return u8(byte_len)
		}
		return errors.new_literal(err_invalid_dlc, .invalid_input, 'classic can payload length exceeds 8')
	}
	if byte_len <= 8 {
		return u8(byte_len)
	}
	return match byte_len {
		12 { u8(9) }
		16 { u8(10) }
		20 { u8(11) }
		24 { u8(12) }
		32 { u8(13) }
		48 { u8(14) }
		64 { u8(15) }
		else {
			errors.new_literal(err_invalid_dlc, .invalid_input, 'invalid can fd payload length')
		}
	}
}

// data_len_from_dlc maps an ISO 11898-1 4-bit DLC code to its exact payload byte length.
pub fn data_len_from_dlc(dlc u8, is_fd bool) !int {
	if !is_fd {
		if dlc <= 8 {
			return int(dlc)
		}
		return errors.new_literal(err_invalid_dlc, .invalid_input, 'classic can dlc exceeds 8')
	}
	if dlc <= 8 {
		return int(dlc)
	}
	return match dlc {
		9 { 12 }
		10 { 16 }
		11 { 20 }
		12 { 24 }
		13 { 32 }
		14 { 48 }
		15 { 64 }
		else { errors.new_literal(err_invalid_dlc, .invalid_input, 'invalid can fd dlc') }
	}
}

// classify_bus_error_state maps (tx_err, rx_err) error counters to ISO 11898-1 BusErrorState.
pub fn classify_bus_error_state(tx_err u16, rx_err u16) BusErrorState {
	if tx_err >= 256 {
		return .bus_off
	}
	if tx_err >= 128 || rx_err >= 128 {
		return .error_passive
	}
	return .error_active
}

// Frame holds a validated classic CAN or CAN FD frame with owned data bytes.
// For classic RTR frames (rtr == true), data is empty and requested_dlc holds the requested length (0..8).
// Single owner; call destroy() idempotently under -gc none.
pub struct Frame {
pub:
	format            FrameFormat
	id                u32
	rtr               bool
	brs               bool
	esi               bool
	requested_dlc     u8
	data              []u8
	timestamp_mono_ns u64
mut:
	owned bool
}

fn validate_can_id(format FrameFormat, id u32) ! {
	match format {
		.classic_std_11, .fd_std_11 {
			if id > max_std_id {
				return errors.new_literal(err_invalid_id, .invalid_input, '11-bit standard can id out of range')
			}
		}
		.classic_ext_29, .fd_ext_29 {
			if id > max_ext_id {
				return errors.new_literal(err_invalid_id, .invalid_input, '29-bit extended can id out of range')
			}
		}
		.unset {
			return errors.new_literal(err_invalid_id, .invalid_input, 'can frame format must not be unset')
		}
	}
}

// new_frame validates format, arbitration ID, flags, and ISO 11898-1 DLC length and clones data.
// For classic RTR frames use new_rtr_frame().
pub fn new_frame(format FrameFormat, id u32, rtr bool, brs bool, esi bool, data []u8, timestamp_mono_ns u64) !Frame {
	validate_can_id(format, id)!
	is_fd := format in [.fd_std_11, .fd_ext_29]
	if is_fd {
		if rtr {
			return errors.new_literal(err_invalid_flags, .invalid_input, 'rtr flag is illegal on can fd frame')
		}
	} else {
		if brs || esi {
			return errors.new_literal(err_invalid_flags, .invalid_input, 'brs and esi flags are illegal on classic can frame')
		}
		if rtr && data.len > 0 {
			return errors.new_literal(err_invalid_flags, .invalid_input, 'classic rtr frame must have empty data')
		}
	}
	dlc := dlc_from_len(data.len, is_fd)!
	mut cloned := []u8{len: data.len}
	for i in 0 .. data.len {
		cloned[i] = data[i]
	}
	return Frame{
		format:            format
		id:                id
		rtr:               rtr
		brs:               brs
		esi:               esi
		requested_dlc:     dlc
		data:              cloned
		timestamp_mono_ns: timestamp_mono_ns
		owned:             true
	}
}

// new_rtr_frame constructs a classic CAN 2.0 Remote Transmission Request frame with explicit requested_dlc (0..8) and empty data.
pub fn new_rtr_frame(format FrameFormat, id u32, requested_dlc u8, timestamp_mono_ns u64) !Frame {
	if format !in [.classic_std_11, .classic_ext_29] {
		return errors.new_literal(err_invalid_flags, .invalid_input, 'rtr frame requires classic can format')
	}
	validate_can_id(format, id)!
	if requested_dlc > 8 {
		return errors.new_literal(err_invalid_dlc, .invalid_input, 'classic rtr requested_dlc exceeds 8')
	}
	return Frame{
		format:            format
		id:                id
		rtr:               true
		requested_dlc:     requested_dlc
		data:              []u8{}
		timestamp_mono_ns: timestamp_mono_ns
		owned:             true
	}
}

// is_fd reports true iff format is .fd_std_11 or .fd_ext_29.
pub fn (f &Frame) is_fd() bool {
	return f.format in [.fd_std_11, .fd_ext_29]
}

// validate verifies format, arbitration ID range, flag legality, and exact DLC length.
pub fn (f &Frame) validate() ! {
	validate_can_id(f.format, f.id)!
	if f.is_fd() {
		if f.rtr {
			return errors.new_literal(err_invalid_flags, .invalid_input, 'rtr flag is illegal on can fd frame')
		}
		dlc := dlc_from_len(f.data.len, true)!
		if f.requested_dlc != dlc {
			return errors.new_literal(err_invalid_dlc, .invalid_input, 'can fd requested_dlc mismatch')
		}
		return
	}
	if f.brs || f.esi {
		return errors.new_literal(err_invalid_flags, .invalid_input, 'brs and esi flags are illegal on classic can frame')
	}
	if f.rtr {
		if f.data.len != 0 {
			return errors.new_literal(err_invalid_flags, .invalid_input, 'classic rtr frame must have empty data')
		}
		if f.requested_dlc > 8 {
			return errors.new_literal(err_invalid_dlc, .invalid_input, 'classic rtr requested_dlc exceeds 8')
		}
		return
	}
	dlc := dlc_from_len(f.data.len, false)!
	if f.requested_dlc != dlc {
		return errors.new_literal(err_invalid_dlc, .invalid_input, 'classic can requested_dlc mismatch')
	}
}

// dlc_code returns the ISO 11898-1 4-bit DLC code for f (requested_dlc for classic RTR frames).
pub fn (f &Frame) dlc_code() !u8 {
	f.validate()!
	if f.rtr {
		return f.requested_dlc
	}
	return dlc_from_len(f.data.len, f.is_fd())
}

// destroy releases owned Frame data idempotently under -gc none.
pub fn (mut f Frame) destroy() {
	if !f.owned {
		return
	}
	f.owned = false
	unsafe {
		mut d := f.data
		d.free()
	}
}

// BusStatus reports observable CAN controller error counters, state, dropped frames, and quality.
// 0-heap pure value type.
pub struct BusStatus {
pub:
	state          BusErrorState
	tx_error_count u16
	rx_error_count u16
	dropped_frames u64
	quality        hal.SampleQuality
}

// is_healthy reports true iff state == .error_active and quality == .valid.
pub fn (s BusStatus) is_healthy() bool {
	return s.state == .error_active && s.quality == .valid
}

// NodeRef identifies a CiA 301 CANopen node (node_id 1..127) and device profile.
// 0-heap pure value type.
pub struct NodeRef {
pub:
	node_id        u8
	profile_number u16
	vendor_id      u32
}

// validate enforces CANopen node_id in 1..127 and non-zero profile_number.
pub fn (n NodeRef) validate() ! {
	if n.node_id == 0 || n.node_id > 127 || n.profile_number == 0 {
		return errors.new_literal(err_invalid_node, .invalid_input, 'invalid canopen node ref')
	}
}

// cob_id computes the CiA 301 pre-defined 11-bit COB-ID for service on n.
pub fn (n NodeRef) cob_id(service CanopenService) !u32 {
	n.validate()!
	return match service {
		.unset {
			errors.new_literal(err_invalid_node, .invalid_input, 'canopen service must not be unset')
		}
		.nmt { u32(0x000) }
		.sync { u32(0x080) }
		.emcy { u32(0x080) + u32(n.node_id) }
		.pdo1_tx { u32(0x180) + u32(n.node_id) }
		.pdo1_rx { u32(0x200) + u32(n.node_id) }
		.sdo_tx { u32(0x580) + u32(n.node_id) }
		.sdo_rx { u32(0x600) + u32(n.node_id) }
		.heartbeat { u32(0x700) + u32(n.node_id) }
	}
}

// CanSendFn is the provider callback transmitting one validated Frame.
pub type CanSendFn = fn (voidptr, mut bctx.Context, &Frame) !

// CanRecvFn is the provider callback receiving one Frame.
pub type CanRecvFn = fn (voidptr, mut bctx.Context) !Frame

// CanStatusFn is the provider callback querying observable BusStatus.
pub type CanStatusFn = fn (voidptr) !BusStatus

// CanProviderRef is a non-owning vtable bridging can.Bus to a hardware/SocketCAN controller.
// Zero value CanProviderRef{} fails closed.
pub struct CanProviderRef {
pub:
	self        voidptr
	send_fn     CanSendFn   = unsafe { nil }
	recv_fn     CanRecvFn   = unsafe { nil }
	status_fn   CanStatusFn = unsafe { nil }
	supports_fd bool
	name        string
}

// validate verifies CanProviderRef callbacks and name.
pub fn (p CanProviderRef) validate() ! {
	if p.send_fn == unsafe { nil } || p.recv_fn == unsafe { nil }
		|| p.status_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete can provider ref')
	}
}

// BusConfig configures bitrate, optional CAN FD mode, and clock.
// Zero value BusConfig{} fails closed.
pub struct BusConfig {
pub:
	bitrate_bps      u32
	data_bitrate_bps u32
	enable_fd        bool
	clock            observe.ClockRef
}

// validate checks bitrates and clock fail-closed.
pub fn (c BusConfig) validate() ! {
	if c.bitrate_bps == 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid can bus config')
	}
	if c.enable_fd && c.data_bitrate_bps < c.bitrate_bps {
		return errors.new_literal(err_invalid_config, .invalid_input, 'can fd requires data_bitrate_bps >= bitrate_bps')
	}
}

// Bus provides validated CAN/CAN FD frame I/O and bus diagnostics over CanProviderRef.
// Single owner; call destroy() idempotently under -gc none.
pub struct Bus {
mut:
	cfg         BusConfig
	provider    CanProviderRef
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

fn check_can_ctx(ctx &bctx.Context) ! {
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'can operation deadline exceeded')
		}
		return errors.new_literal(err_canceled, .canceled, 'can operation canceled')
	}
}

// new_bus validates cfg and provider (rejecting enable_fd when !provider.supports_fd).
pub fn new_bus(cfg BusConfig, provider CanProviderRef) !Bus {
	cfg.validate()!
	provider.validate()!
	if cfg.enable_fd && !provider.supports_fd {
		return errors.new_literal(err_fd_unsupported, .unsupported, 'can provider does not support can fd')
	}
	return Bus{
		cfg:         cfg
		provider:    provider
		mtx:         sync.new_mutex()
		initialized: true
	}
}

// send validates ctx, bus health, and frame before transmitting through provider.
pub fn (mut b Bus) send(mut ctx bctx.Context, frame &Frame) ! {
	if !b.initialized || b.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized can bus')
	}
	check_can_ctx(&ctx)!
	if frame == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'nil can frame')
	}
	frame.validate()!
	b.mtx.lock()
	if !b.initialized {
		b.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized can bus')
	}
	enable_fd := b.cfg.enable_fd
	provider := b.provider
	b.mtx.unlock()
	if frame.is_fd() && !enable_fd {
		return errors.new_literal(err_fd_unsupported, .unsupported, 'can fd frame rejected on classic bus')
	}
	st := provider.status_fn(provider.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'can provider status query failed')
	}
	if st.state == .bus_off {
		return errors.new_literal(err_bus_off, .unavailable, 'can bus is in bus_off state')
	}
	provider.send_fn(provider.self, mut ctx, frame) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'can provider send failed')
	}
}

// receive reads and validates the next Frame from provider.
pub fn (mut b Bus) receive(mut ctx bctx.Context) !Frame {
	if !b.initialized || b.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized can bus')
	}
	check_can_ctx(&ctx)!
	b.mtx.lock()
	if !b.initialized {
		b.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized can bus')
	}
	enable_fd := b.cfg.enable_fd
	provider := b.provider
	b.mtx.unlock()
	mut f := provider.recv_fn(provider.self, mut ctx) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'can provider receive failed')
	}
	f.validate() or {
		f.destroy()
		return err
	}
	if f.is_fd() && !enable_fd {
		f.destroy()
		return errors.new_literal(err_fd_unsupported, .unsupported, 'can fd frame received on classic bus')
	}
	return f
}

// status queries observable BusStatus from provider.
pub fn (mut b Bus) status() !BusStatus {
	if !b.initialized || b.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized can bus')
	}
	b.mtx.lock()
	if !b.initialized {
		b.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized can bus')
	}
	provider := b.provider
	b.mtx.unlock()
	return provider.status_fn(provider.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'can provider status query failed')
	}
}

// is_safety_certified reports false: no functional-safety certification is claimed.
pub fn (b &Bus) is_safety_certified() bool {
	return false
}

// destroy releases owned Bus state idempotently under -gc none.
pub fn (mut b Bus) destroy() {
	if !b.initialized {
		return
	}
	b.initialized = false
	if b.mtx != unsafe { nil } {
		b.mtx.destroy()
		unsafe {
			free(b.mtx)
		}
		b.mtx = unsafe { nil }
	}
}
