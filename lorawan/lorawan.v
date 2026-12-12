// Module lorawan provides a LoRaWAN adapter enforcing regional band caps,
// exact integer ppm sliding-window duty-cycle airtime accounting, opaque
// session metadata without raw session keys, FPort validation, and monotonic
// frame-counter replay protection (V6 surface: net.lorawan).
module lorawan

import base.context as bctx
import base.errors
import observe
import sync

// Application FPort inclusive bounds per LoRaWAN Link Layer spec (0 = MAC, 224..255 reserved)
// and maximum duty-cycle sliding window (24h, ensuring exact u64 integer ppm multiplication).
pub const min_app_fport = u8(1)
pub const max_app_fport = u8(223)
pub const max_duty_cycle_window_ns = u64(86_400_000_000_000)
pub const max_allowed_duty_cycle_ppm = u32(100_000)

// is_regulatory_certified reports whether this in-process tracker provides RF regulatory certification.
// Always false: regulatory duty-cycle compliance requires radio-stack/hardware enforcement.
pub fn is_regulatory_certified() bool {
	return false
}

// Disjoint stable error codes for module wire.lorawan (130900..130999).
pub const err_invalid_config = 130901
pub const err_uninitialized = 130902
pub const err_duty_cycle_exceeded = 130903
pub const err_invalid_fport = 130904
pub const err_limit_exceeded = 130905
pub const err_session_inactive = 130906
pub const err_replay_detected = 130907
pub const err_canceled = 130908
pub const err_deadline_exceeded = 130909
pub const err_provider_failed = 130910

// Region selects the LoRaWAN regional parameter band. Zero value .unset fails closed.
pub enum Region {
	unset
	eu868
	us915
	as923
	au915
}

// max_regional_duty_cycle_ppm returns the upper reference ppm ceiling per region
// (EU868 g3 sub-band permits up to 10% = 100_000 ppm; default g1 is 1% = 10_000 ppm; caller passes exact sub-band policy).
// Returns 0 for .unset (fail-closed).
pub fn max_regional_duty_cycle_ppm(region Region) u32 {
	return match region {
		.unset { u32(0) }
		.eu868 { u32(100_000) }
		.us915 { u32(100_000) }
		.as923 { u32(100_000) }
		.au915 { u32(100_000) }
	}
}

// DeviceClass selects the LoRaWAN end-device class (A/B/C). Zero value .unset fails closed.
pub enum DeviceClass {
	unset
	class_a
	class_b
	class_c
}

// SessionStatus represents the observed OTAA/ABP session status. Zero value .unset fails closed.
pub enum SessionStatus {
	unset
	unjoined
	active
	expired
	revoked
}

// DeviceRef identifies a registered LoRaWAN end-device by DevEUI, JoinEUI, DevAddr, and class.
// 0-heap pure value type. Zero value fails closed.
pub struct DeviceRef {
pub:
	dev_eui      u64
	join_eui     u64
	dev_addr     u32
	device_class DeviceClass
}

// validate rejects zero DevEUI or .unset DeviceClass (join_eui == 0 is valid for ABP/zero JoinEUI).
pub fn (d DeviceRef) validate() ! {
	if d.dev_eui == 0 || d.device_class == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid lorawan device ref')
	}
}

// SessionInfo reports LoRaWAN session state and frame counters without exposing raw AppSKey/NwkSKey.
// External providers construct owned values via new_session_info. Call destroy() under -gc none.
pub struct SessionInfo {
pub:
	dev_addr            u32
	status              SessionStatus
	fcnt_up             u32
	fcnt_down           u32
	expires_at_unix_sec i64
	key_ref_id          string
mut:
	owned bool
}

// new_session_info constructs an owned SessionInfo cloning key_ref_id without raw key material.
pub fn new_session_info(dev_addr u32, status SessionStatus, fcnt_up u32, fcnt_down u32, expires_at_unix_sec i64, key_ref_id string) !SessionInfo {
	_ = dev_addr
	_ = status
	_ = fcnt_up
	_ = fcnt_down
	_ = expires_at_unix_sec
	_ = key_ref_id
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// exposes_raw_session_keys reports whether SessionInfo exposes raw AppSKey/NwkSKey. Always false.
pub fn (s &SessionInfo) exposes_raw_session_keys() bool {
	return false
}

// is_expired reports true iff status != .active or now_unix_sec >= expires_at_unix_sec.
pub fn (s &SessionInfo) is_expired(now_unix_sec i64) bool {
	return s.status != .active || now_unix_sec >= s.expires_at_unix_sec
}

// destroy releases owned key_ref_id idempotently under -gc none.
pub fn (mut s SessionInfo) destroy() {
	if !s.owned {
		return
	}
	s.owned = false
}

// Reading holds a received LoRaWAN application payload with timestamps, radio metrics, and FPort.
// External providers construct owned values via new_reading. Call destroy() under -gc none.
pub struct Reading {
pub:
	fport                u8
	fcnt                 u32
	payload              []u8
	acquired_at_unix_sec i64
	observed_mono_ns     u64
	rssi_dbm             i16
	snr_quarter_db       i8
	confirmed            bool
mut:
	owned bool
}

// new_reading constructs an owned Reading cloning payload bytes.
pub fn new_reading(fport u8, fcnt u32, payload []u8, acquired_at_unix_sec i64, observed_mono_ns u64, rssi_dbm i16, snr_quarter_db i8, confirmed bool) !Reading {
	_ = fport
	_ = fcnt
	_ = payload
	_ = acquired_at_unix_sec
	_ = observed_mono_ns
	_ = rssi_dbm
	_ = snr_quarter_db
	_ = confirmed
	return errors.new_literal(err_invalid_fport, .unsupported, 'not implemented')
}

// validate checks FPort (1..223) and payload length ceiling fail-closed.
pub fn (r &Reading) validate(max_payload int) ! {
	if max_payload <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid max payload limit')
	}
	if r.fport < min_app_fport || r.fport > max_app_fport {
		return errors.new_literal(err_invalid_fport, .invalid_input, 'lorawan application fport must be in 1..223')
	}
	if r.payload.len > max_payload {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'lorawan reading payload exceeds ceiling')
	}
}

// destroy releases owned payload bytes idempotently under -gc none.
pub fn (mut r Reading) destroy() {
	if !r.owned {
		return
	}
	r.owned = false
}

// DutyCycleConfig specifies explicit sub-band duty-cycle ppm cap, sliding window (<= 24h), airtime ceiling, and history cap.
// Zero value DutyCycleConfig{} fails closed.
pub struct DutyCycleConfig {
pub:
	region             Region
	max_duty_cycle_ppm u32
	window_ns          u64
	max_payload_bytes  int
	max_airtime_ms     u32
	max_history        int
}

// validate enforces explicit policy bounds and overflow-safe window_ns <= 24h fail-closed.
pub fn (c DutyCycleConfig) validate() ! {
	reg_cap := max_regional_duty_cycle_ppm(c.region)
	if reg_cap == 0 || c.max_duty_cycle_ppm == 0 || c.max_duty_cycle_ppm > reg_cap
		|| c.window_ns < u64(1_000_000) || c.window_ns > max_duty_cycle_window_ns
		|| c.max_payload_bytes <= 0 || c.max_payload_bytes > 242 || c.max_airtime_ms == 0
		|| c.max_history <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid lorawan duty cycle config')
	}
}

struct TxRecord {
	at_mono_ns u64
	airtime_ms u32
}

// DutyCycleTracker tracks cumulative TX airtime in a sliding monotonic window using exact u64 integer ppm math.
// Note: in-process application throttle; shared radio compliance lives in the radio driver.
// Single owner; call destroy() idempotently under -gc none.
pub struct DutyCycleTracker {
mut:
	cfg         DutyCycleConfig
	records     []TxRecord
	mtx         &sync.Mutex = unsafe { nil }
	initialized bool
}

// new_duty_cycle_tracker validates cfg and constructs a sliding-window DutyCycleTracker.
pub fn new_duty_cycle_tracker(cfg DutyCycleConfig) !DutyCycleTracker {
	_ = cfg
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// can_transmit reports whether airtime_ms fits within the remaining budget at now_mono_ns.
pub fn (mut t DutyCycleTracker) can_transmit(airtime_ms u32, now_mono_ns u64) bool {
	_ = airtime_ms
	_ = now_mono_ns
	return false
}

// record_tx atomically checks and records a transmission of airtime_ms at now_mono_ns.
// Leaves history unchanged on rejection.
pub fn (mut t DutyCycleTracker) record_tx(airtime_ms u32, now_mono_ns u64) ! {
	_ = airtime_ms
	_ = now_mono_ns
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// remaining_airtime_ms returns remaining allowable airtime milliseconds (exact u64) at now_mono_ns.
pub fn (mut t DutyCycleTracker) remaining_airtime_ms(now_mono_ns u64) u64 {
	_ = now_mono_ns
	return 0
}

// destroy releases owned DutyCycleTracker state idempotently under -gc none.
pub fn (mut t DutyCycleTracker) destroy() {
	if !t.initialized {
		return
	}
	t.initialized = false
}

// LorawanStatusFn is the provider callback querying opaque SessionInfo.
pub type LorawanStatusFn = fn (voidptr, mut bctx.Context, DeviceRef) !SessionInfo

// LorawanUplinkFn is the provider callback transmitting a validated uplink and returning fcnt_up.
pub type LorawanUplinkFn = fn (voidptr, mut bctx.Context, DeviceRef, u8, []u8, bool) !u32

// LorawanRecvFn is the provider callback receiving the next downlink/uplink Reading.
pub type LorawanRecvFn = fn (voidptr, mut bctx.Context, DeviceRef, int) !Reading

// LorawanProviderRef is a non-owning vtable bridging lorawan.Client to a LoRaWAN radio/network provider.
// Zero value LorawanProviderRef{} fails closed.
pub struct LorawanProviderRef {
pub:
	self      voidptr
	status_fn LorawanStatusFn = unsafe { nil }
	uplink_fn LorawanUplinkFn = unsafe { nil }
	recv_fn   LorawanRecvFn   = unsafe { nil }
	name      string
}

// validate verifies LorawanProviderRef callbacks and name.
pub fn (p LorawanProviderRef) validate() ! {
	if p.status_fn == unsafe { nil } || p.uplink_fn == unsafe { nil }
		|| p.recv_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete lorawan provider ref')
	}
}

// ClientConfig configures DeviceRef, regional DutyCycleConfig, and clock.
// Zero value ClientConfig{} fails closed.
pub struct ClientConfig {
pub:
	device     DeviceRef
	duty_cycle DutyCycleConfig
	clock      observe.ClockRef
}

// validate verifies device, duty_cycle, and clock fail-closed.
pub fn (c ClientConfig) validate() ! {
	c.device.validate()!
	c.duty_cycle.validate()!
	if !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid lorawan client clock')
	}
}

// Client enforces duty-cycle budgets, session validity, FPort bounds, and replay protection over LorawanProviderRef.
// Single owner; call destroy() idempotently under -gc none.
pub struct Client {
mut:
	cfg          ClientConfig
	provider     LorawanProviderRef
	tracker      DutyCycleTracker
	last_rx_fcnt u32
	has_rx_fcnt  bool
	mtx          &sync.Mutex = unsafe { nil }
	initialized  bool
}

// new_client validates cfg and provider before constructing a lorawan.Client.
pub fn new_client(cfg ClientConfig, provider LorawanProviderRef) !Client {
	_ = cfg
	_ = provider
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// status queries opaque SessionInfo from provider without exposing raw keys.
pub fn (mut c Client) status(mut ctx bctx.Context) !SessionInfo {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// uplink checks session status, FPort, payload cap, and duty-cycle budget before transmitting.
pub fn (mut c Client) uplink(mut ctx bctx.Context, fport u8, payload []u8, airtime_ms u32, confirmed bool) !u32 {
	_ = ctx
	_ = fport
	_ = payload
	_ = airtime_ms
	_ = confirmed
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// receive_reading receives a Reading and rejects FPort violations or non-monotonic frame-counter replays.
pub fn (mut c Client) receive_reading(mut ctx bctx.Context) !Reading {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// reset_session_replay resets local receive frame-counter replay tracking after an explicit OTAA rejoin.
pub fn (mut c Client) reset_session_replay() {
	if !c.initialized {
		return
	}
	c.has_rx_fcnt = false
	c.last_rx_fcnt = 0
}

// remaining_airtime_ms returns remaining regional TX budget (u64) at current monotonic time.
pub fn (mut c Client) remaining_airtime_ms() !u64 {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
}
