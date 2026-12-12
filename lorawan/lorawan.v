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
	if status == .unset || key_ref_id == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid lorawan session info')
	}
	return SessionInfo{
		dev_addr:            dev_addr
		status:              status
		fcnt_up:             fcnt_up
		fcnt_down:           fcnt_down
		expires_at_unix_sec: expires_at_unix_sec
		key_ref_id:          key_ref_id.clone()
		owned:               true
	}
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
	unsafe {
		if s.key_ref_id != '' {
			s.key_ref_id.free()
		}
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
	if payload.len > 242 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'lorawan reading payload exceeds 242 bytes')
	}
	mut cloned := []u8{len: payload.len}
	for i := 0; i < payload.len; i++ {
		cloned[i] = payload[i]
	}
	return Reading{
		fport:                fport
		fcnt:                 fcnt
		payload:              cloned
		acquired_at_unix_sec: acquired_at_unix_sec
		observed_mono_ns:     observed_mono_ns
		rssi_dbm:             rssi_dbm
		snr_quarter_db:       snr_quarter_db
		confirmed:            confirmed
		owned:                true
	}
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
	unsafe {
		if r.payload.len > 0 || r.payload.data != nil {
			r.payload.free()
		}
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
	cfg               DutyCycleConfig
	records           []TxRecord
	watermark_mono_ns u64
	mtx               &sync.Mutex = unsafe { nil }
	initialized       bool
}

fn duty_budget_ms(cfg DutyCycleConfig) u64 {
	return (cfg.window_ns / u64(1_000_000)) * u64(cfg.max_duty_cycle_ppm) / u64(1_000_000)
}

fn (t &DutyCycleTracker) is_active_record(rec TxRecord, now_mono_ns u64) bool {
	if rec.at_mono_ns > now_mono_ns {
		return true
	}
	return (now_mono_ns - rec.at_mono_ns) < t.cfg.window_ns
}

fn (t &DutyCycleTracker) used_airtime_ms_locked(now_mono_ns u64) (u64, int) {
	mut used := u64(0)
	mut active := 0
	for i := 0; i < t.records.len; i++ {
		rec := t.records[i]
		if t.is_active_record(rec, now_mono_ns) {
			used += u64(rec.airtime_ms)
			active++
		}
	}
	return used, active
}

fn (mut t DutyCycleTracker) evict_expired_locked(now_mono_ns u64) {
	mut write_idx := 0
	for i := 0; i < t.records.len; i++ {
		rec := t.records[i]
		if t.is_active_record(rec, now_mono_ns) {
			t.records[write_idx] = rec
			write_idx++
		}
	}
	unsafe {
		t.records.trim(write_idx)
	}
	if now_mono_ns > t.watermark_mono_ns {
		t.watermark_mono_ns = now_mono_ns
	}
}

// new_duty_cycle_tracker validates cfg and constructs a sliding-window DutyCycleTracker.
pub fn new_duty_cycle_tracker(cfg DutyCycleConfig) !DutyCycleTracker {
	cfg.validate()!
	init_cap := if cfg.max_history < 256 { cfg.max_history } else { 256 }
	mut records := []TxRecord{cap: init_cap}
	unsafe { records.flags.set(.noslices) }
	return DutyCycleTracker{
		cfg:         cfg
		records:     records
		mtx:         sync.new_mutex()
		initialized: true
	}
}

// can_transmit reports whether airtime_ms fits within the remaining budget at now_mono_ns.
pub fn (mut t DutyCycleTracker) can_transmit(airtime_ms u32, now_mono_ns u64) bool {
	if !t.initialized || t.mtx == unsafe { nil } || airtime_ms == 0
		|| airtime_ms > t.cfg.max_airtime_ms {
		return false
	}
	t.mtx.lock()
	defer {
		t.mtx.unlock()
	}
	if !t.initialized || now_mono_ns < t.watermark_mono_ns {
		return false
	}
	budget := duty_budget_ms(t.cfg)
	used, active := t.used_airtime_ms_locked(now_mono_ns)
	return used <= budget && u64(airtime_ms) <= (budget - used) && active < t.cfg.max_history
}

// record_tx atomically checks and records a transmission of airtime_ms at now_mono_ns.
// Leaves history unchanged on rejection.
pub fn (mut t DutyCycleTracker) record_tx(airtime_ms u32, now_mono_ns u64) ! {
	if !t.initialized || t.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'duty cycle tracker not initialized')
	}
	if airtime_ms == 0 || airtime_ms > t.cfg.max_airtime_ms {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'airtime exceeds max_airtime_ms')
	}
	t.mtx.lock()
	defer {
		t.mtx.unlock()
	}
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'duty cycle tracker not initialized')
	}
	if now_mono_ns < t.watermark_mono_ns {
		return errors.new_literal(err_duty_cycle_exceeded, .limit_exceeded, 'lorawan monotonic clock moved backward')
	}
	budget := duty_budget_ms(t.cfg)
	used, active := t.used_airtime_ms_locked(now_mono_ns)
	if used > budget || u64(airtime_ms) > (budget - used) {
		return errors.new_literal(err_duty_cycle_exceeded, .limit_exceeded, 'lorawan duty cycle budget exceeded')
	}
	if active >= t.cfg.max_history {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'lorawan duty cycle history capacity exceeded')
	}
	t.evict_expired_locked(now_mono_ns)
	if now_mono_ns > t.watermark_mono_ns {
		t.watermark_mono_ns = now_mono_ns
	}
	t.records << TxRecord{
		at_mono_ns: now_mono_ns
		airtime_ms: airtime_ms
	}
}

// remaining_airtime_ms returns remaining allowable airtime milliseconds (exact u64) at now_mono_ns.
pub fn (mut t DutyCycleTracker) remaining_airtime_ms(now_mono_ns u64) u64 {
	if !t.initialized || t.mtx == unsafe { nil } {
		return 0
	}
	t.mtx.lock()
	defer {
		t.mtx.unlock()
	}
	if !t.initialized || now_mono_ns < t.watermark_mono_ns {
		return 0
	}
	budget := duty_budget_ms(t.cfg)
	used, _ := t.used_airtime_ms_locked(now_mono_ns)
	if used >= budget {
		return 0
	}
	return budget - used
}

// destroy releases owned DutyCycleTracker state idempotently under -gc none.
pub fn (mut t DutyCycleTracker) destroy() {
	if !t.initialized {
		return
	}
	unsafe {
		if t.records.len > 0 || t.records.data != nil {
			t.records.free()
		}
	}
	t.records = []TxRecord{}
	if t.mtx != unsafe { nil } {
		t.mtx.destroy()
		unsafe {
			free(t.mtx)
		}
		t.mtx = unsafe { nil }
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

fn check_lora_ctx(ctx &bctx.Context) ! {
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

fn map_lora_provider_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == err_canceled || code == bctx.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'lorawan operation canceled')
	}
	if code == err_deadline_exceeded || code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'lorawan operation deadline exceeded')
	}
	if code == err_session_inactive {
		return errors.new_literal(err_session_inactive, .conflict, 'lorawan session inactive')
	}
	if code == err_invalid_fport {
		return errors.new_literal(err_invalid_fport, .invalid_input, 'invalid lorawan fport')
	}
	if code == err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'lorawan limit exceeded')
	}
	return errors.new_literal(err_provider_failed, .unavailable, 'lorawan provider failed')
}

// new_client validates cfg and provider before constructing a lorawan.Client.
pub fn new_client(cfg ClientConfig, provider LorawanProviderRef) !Client {
	cfg.validate()!
	provider.validate()!
	tracker := new_duty_cycle_tracker(cfg.duty_cycle)!
	return Client{
		cfg:         cfg
		provider:    provider
		tracker:     tracker
		mtx:         sync.new_mutex()
		initialized: true
	}
}

// status queries opaque SessionInfo from provider without exposing raw keys.
pub fn (mut c Client) status(mut ctx bctx.Context) !SessionInfo {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	check_lora_ctx(&ctx)!
	c.mtx.lock()
	if !c.initialized {
		c.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	prov := c.provider
	dev := c.cfg.device
	c.mtx.unlock()
	return prov.status_fn(prov.self, mut ctx, dev) or {
		return map_lora_provider_err(err)
	}
}

fn check_active_session_with(prov LorawanProviderRef, dev DeviceRef, clk observe.ClockRef, mut ctx bctx.Context) ! {
	mut sess := prov.status_fn(prov.self, mut ctx, dev) or {
		return map_lora_provider_err(err)
	}
	now_wall := clk.now_wall() or {
		sess.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'lorawan wall clock failed')
	}
	is_exp := sess.is_expired(now_wall.unix_seconds())
	sess.destroy()
	if is_exp {
		return errors.new_literal(err_session_inactive, .conflict, 'lorawan session is inactive or expired')
	}
}

// uplink checks session status, FPort, payload cap, and duty-cycle budget before transmitting.
pub fn (mut c Client) uplink(mut ctx bctx.Context, fport u8, payload []u8, airtime_ms u32, confirmed bool) !u32 {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	check_lora_ctx(&ctx)!
	if fport < min_app_fport || fport > max_app_fport {
		return errors.new_literal(err_invalid_fport, .invalid_input, 'lorawan application fport must be in 1..223')
	}
	if payload.len > c.cfg.duty_cycle.max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'lorawan uplink payload exceeds ceiling')
	}
	if airtime_ms == 0 || airtime_ms > c.cfg.duty_cycle.max_airtime_ms {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'lorawan airtime exceeds max_airtime_ms')
	}
	c.mtx.lock()
	if !c.initialized {
		c.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	prov := c.provider
	dev := c.cfg.device
	clk := c.cfg.clock
	c.mtx.unlock()
	check_active_session_with(prov, dev, clk, mut ctx)!
	now_mono := clk.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'lorawan mono clock failed')
	}
	c.tracker.record_tx(airtime_ms, now_mono)!
	fcnt_up := prov.uplink_fn(prov.self, mut ctx, dev, fport, payload, confirmed) or {
		return map_lora_provider_err(err)
	}
	return fcnt_up
}

// receive_reading receives a Reading and rejects FPort violations or non-monotonic frame-counter replays.
pub fn (mut c Client) receive_reading(mut ctx bctx.Context) !Reading {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	check_lora_ctx(&ctx)!
	c.mtx.lock()
	if !c.initialized {
		c.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	prov := c.provider
	dev := c.cfg.device
	max_pay := c.cfg.duty_cycle.max_payload_bytes
	c.mtx.unlock()
	mut reading := prov.recv_fn(prov.self, mut ctx, dev, max_pay) or {
		return map_lora_provider_err(err)
	}
	reading.validate(max_pay) or {
		reading.destroy()
		return err
	}
	c.mtx.lock()
	defer {
		c.mtx.unlock()
	}
	if !c.initialized {
		reading.destroy()
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	if c.has_rx_fcnt && reading.fcnt <= c.last_rx_fcnt {
		reading.destroy()
		return errors.new_literal(err_replay_detected, .conflict, 'lorawan frame counter replay detected')
	}
	c.last_rx_fcnt = reading.fcnt
	c.has_rx_fcnt = true
	return reading
}

// reset_session_replay resets local receive frame-counter replay tracking after an explicit OTAA rejoin.
pub fn (mut c Client) reset_session_replay() {
	if !c.initialized || c.mtx == unsafe { nil } {
		return
	}
	c.mtx.lock()
	defer {
		c.mtx.unlock()
	}
	if !c.initialized {
		return
	}
	c.has_rx_fcnt = false
	c.last_rx_fcnt = 0
}

// remaining_airtime_ms returns remaining regional TX budget (u64) at current monotonic time.
pub fn (mut c Client) remaining_airtime_ms() !u64 {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	c.mtx.lock()
	defer {
		c.mtx.unlock()
	}
	if !c.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'lorawan client not initialized')
	}
	now_mono := c.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'lorawan mono clock failed')
	}
	return c.tracker.remaining_airtime_ms(now_mono)
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.tracker.destroy()
	if c.mtx != unsafe { nil } {
		c.mtx.destroy()
		unsafe {
			free(c.mtx)
		}
		c.mtx = unsafe { nil }
	}
	c.initialized = false
}
