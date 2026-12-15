// Module mqtt provides an OASIS MQTT 5.0 adapter featuring canonical Variable
// Byte Integer codecs, §4.7 topic validation and wildcard matching (including
// $-prefix isolation), explicit QoS semantics, and TLS/identity-gated client
// sessions over MqttProviderRef (V6 surface: net.mqtt).
module mqtt

import base.context as bctx
import base.errors
import observe
import security.identity
import sync
import wire
import wire.messaging

// Maximum representable MQTT 5.0 Remaining Length VBI (4 bytes) and UTF-8 topic byte ceiling.
pub const max_vbi_value = u32(268_435_455)
pub const max_mqtt_topic_bytes = 65_535

// Disjoint stable error codes for module wire.mqtt (130400..130499).
pub const err_invalid_config = 130401
pub const err_uninitialized = 130402
pub const err_invalid_topic = 130403
pub const err_invalid_vbi = 130404
pub const err_buffer_too_small = 130405
pub const err_limit_exceeded = 130406
pub const err_tls_required = 130407
pub const err_not_connected = 130408
pub const err_canceled = 130409
pub const err_deadline_exceeded = 130410
pub const err_invalid_identity = 130411
pub const err_provider_failed = 130412
pub const err_not_supported = 130413

// qos_2_guarantees_exactly_once_effects reports whether MQTT QoS 2 alone guarantees
// exactly-once application side-effects. Always false.
pub fn qos_2_guarantees_exactly_once_effects() bool {
	return false
}

// Qos selects the MQTT 5.0 quality-of-service level. Zero value .unset fails closed.
pub enum Qos {
	unset
	at_most_once_0
	at_least_once_1
	exactly_once_protocol_2
}

// delivery_semantics maps an MQTT Qos level to the corresponding wire.messaging.DeliverySemantics.
pub fn (q Qos) delivery_semantics() messaging.DeliverySemantics {
	return match q {
		.unset { messaging.DeliverySemantics.unset }
		.at_most_once_0 { messaging.DeliverySemantics.at_most_once }
		.at_least_once_1, .exactly_once_protocol_2 { messaging.DeliverySemantics.at_least_once }
	}
}

// PacketType enumerates MQTT 5.0 control packet categories. Zero value .unset fails closed.
pub enum PacketType {
	unset
	connect
	connack
	publish
	puback
	subscribe
	suback
	unsubscribe
	pingreq
	pingresp
	disconnect
	pubrec
	pubrel
	pubcomp
	unsuback
	auth
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn clone_bytes(src []u8) []u8 {
	if src.len == 0 {
		return []u8{}
	}
	mut out := []u8{len: src.len}
	unsafe {
		vmemcpy(out.data, src.data, src.len)
	}
	return out
}

fn try_clone_endpoint(e wire.Endpoint, mut out wire.Endpoint) bool {
	cloned := e.clone_owned() or {
		errors.destroy_error(err)
		return false
	}
	out = cloned
	return true
}

fn map_ctx_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'mqtt context deadline exceeded')
	}
	return errors.new_literal(err_canceled, .canceled, 'mqtt context canceled')
}

fn map_provider_err(err IError, fallback_msg string) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	return match code {
		err_invalid_vbi {
			errors.new_literal(err_invalid_vbi, .corrupt, 'mqtt provider reported invalid vbi')
		}
		err_limit_exceeded {
			errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt provider limit exceeded')
		}
		err_canceled, bctx.err_canceled {
			errors.new_literal(err_canceled, .canceled, 'mqtt context canceled')
		}
		err_deadline_exceeded, bctx.err_deadline_exceeded {
			errors.new_literal(err_deadline_exceeded, .timeout, 'mqtt context deadline exceeded')
		}
		err_not_supported {
			errors.new_literal(err_not_supported, .unsupported, 'mqtt provider feature not supported')
		}
		err_not_connected {
			errors.new_literal(err_not_connected, .closed, 'mqtt client not connected')
		}
		else {
			errors.new_literal(err_provider_failed, .unavailable, fallback_msg)
		}
	}
}

fn splitmix64(state u64) (u64, u64) {
	next_state := state + u64(0x9e3779b97f4a7c15)
	mut z := next_state
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	z = z ^ (z >> 31)
	return z, next_state
}

fn ensure_subs_cap(mut subs []Subscription) {
	if subs.len < subs.cap {
		return
	}
	new_cap := if subs.cap < 16 { 16 } else { subs.cap * 2 }
	mut next := []Subscription{cap: new_cap}
	unsafe { next.flags.set(.noslices) }
	for s in subs {
		next << s
	}
	if subs.cap > 0 {
		unsafe { subs.free() }
	}
	subs = unsafe { next }
}

// encode_vbi_into encodes value (0..268_435_455) as a canonical MQTT 5.0 Variable Byte Integer.
// Leaves dst untouched on error.
pub fn encode_vbi_into(value u32, mut dst []u8) !int {
	if value > max_vbi_value {
		return errors.new_literal(err_invalid_vbi, .corrupt, 'vbi value exceeds max_vbi_value')
	}
	needed := if value < 128 {
		1
	} else if value < 16_384 {
		2
	} else if value < 2_097_152 {
		3
	} else {
		4
	}
	if dst.len < needed {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for vbi')
	}
	mut x := value
	for i := 0; i < needed; i++ {
		mut b := u8(x & 0x7f)
		x >>= 7
		if i + 1 < needed {
			b |= 0x80
		}
		dst[i] = b
	}
	return needed
}

// decode_vbi_from decodes a canonical MQTT 5.0 Variable Byte Integer starting at src[start]
// without slicing src (safe for concurrent read-only validation of shared buffers under TSan).
fn decode_vbi_from(src []u8, start int) !(u32, int) {
	if start < 0 || start >= src.len {
		return errors.new_literal(err_invalid_vbi, .corrupt, 'empty vbi input')
	}
	mut val := u32(0)
	for i := 0; i < 4; i++ {
		idx := start + i
		if idx >= src.len {
			return errors.new_literal(err_invalid_vbi, .corrupt, 'truncated vbi input')
		}
		b := src[idx]
		if i > 0 && b == 0 {
			return errors.new_literal(err_invalid_vbi, .corrupt, 'non-canonical overlong vbi encoding')
		}
		val |= u32(b & 0x7f) << u32(7 * i)
		if (b & 0x80) == 0 {
			return val, i + 1
		}
		if i == 3 {
			return errors.new_literal(err_invalid_vbi, .corrupt, 'vbi exceeds 4 bytes')
		}
	}
	return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid vbi')
}

// decode_vbi decodes a canonical MQTT 5.0 Variable Byte Integer, rejecting overlong or >4-byte encodings.
pub fn decode_vbi(src []u8) !(u32, int) {
	return decode_vbi_from(src, 0)
}

// validate_topic_name verifies an MQTT 5.0 publish topic name (non-empty, bounded, no '+', '#', or NUL).
pub fn validate_topic_name(topic string, max_bytes int) ! {
	if max_bytes <= 0 || max_bytes > max_mqtt_topic_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid max_bytes for mqtt topic')
	}
	if topic == '' {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt topic name must not be empty')
	}
	if topic.len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt topic name exceeds max_bytes')
	}
	if !observe.is_valid_utf8(topic) {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt topic name must be valid utf-8')
	}
	for i := 0; i < topic.len; i++ {
		b := topic[i]
		if b == 0 || b == `+` || b == `#` {
			return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt topic name contains forbidden character')
		}
	}
}

// validate_topic_filter verifies an MQTT 5.0 subscription filter per §4.7 wildcard rules
// and §4.8.2 shared subscription syntax ("$share/{ShareName}/{filter}").
pub fn validate_topic_filter(filter string, max_bytes int) ! {
	if max_bytes <= 0 || max_bytes > max_mqtt_topic_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid max_bytes for mqtt topic filter')
	}
	if filter == '' {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt topic filter must not be empty')
	}
	if filter.len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt topic filter exceeds max_bytes')
	}
	if !observe.is_valid_utf8(filter) {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt topic filter must be valid utf-8')
	}
	if is_shared_filter(filter) {
		_ := validate_shared_filter_layout(filter)!
		return
	}
	validate_plain_topic_filter_from(filter, 0)!
}

fn topic_matches_from(filter string, start int, topic string) bool {
	if topic[0] == `$` && (filter[start] == `#` || filter[start] == `+`) {
		return false
	}
	mut fi := start
	mut ti := 0
	for {
		mut f_end := fi
		for f_end < filter.len && filter[f_end] != `/` {
			f_end++
		}
		if f_end - fi == 1 && filter[fi] == `#` {
			return true
		}
		mut t_end := ti
		for t_end < topic.len && topic[t_end] != `/` {
			t_end++
		}
		is_plus := f_end - fi == 1 && filter[fi] == `+`
		if !is_plus {
			if f_end - fi != t_end - ti {
				return false
			}
			for k := 0; k < f_end - fi; k++ {
				if filter[fi + k] != topic[ti + k] {
					return false
				}
			}
		}
		f_has_more := f_end < filter.len
		t_has_more := t_end < topic.len
		if !f_has_more && !t_has_more {
			return true
		}
		if f_has_more && !t_has_more {
			if f_end + 2 == filter.len && filter[f_end + 1] == `#` {
				return true
			}
			return false
		}
		if !f_has_more && t_has_more {
			return false
		}
		fi = f_end + 1
		ti = t_end + 1
	}
	return false
}

// topic_matches evaluates OASIS MQTT 5.0 §4.7 matching (including §4.7.2 '$'-prefix isolation)
// and §4.8.2 shared subscription filters ("$share/{ShareName}/{filter}").
pub fn topic_matches(filter string, topic string) !bool {
	validate_topic_filter(filter, max_mqtt_topic_bytes)!
	validate_topic_name(topic, max_mqtt_topic_bytes)!
	mut f_start := 0
	if is_shared_filter(filter) {
		sep := validate_shared_filter_layout(filter)!
		f_start = sep + 1
	}
	return topic_matches_from(filter, f_start, topic)
}

// PlaintextPolicy controls whether plaintext mqtt:// endpoints are permitted.
// Zero value .unset fails closed; mqtts:// always requires strict TLS regardless of this policy.
pub enum PlaintextPolicy {
	unset
	forbid_plaintext
	allow_plaintext
}

// KeepAliveMode explicitly selects disabled (0s) vs bounded positive keep-alive seconds.
// Zero value .unset fails closed while allowing valid MQTT keep-alive == 0.
pub enum KeepAliveMode {
	unset
	disabled_zero
	seconds
}

// MqttLimits enforces explicit ceilings on Remaining Length, optional total packet size,
// topics, inflight publishes, and subscriptions. Zero value MqttLimits{} fails closed.
pub struct MqttLimits {
pub:
	max_remaining_bytes u32
	max_topic_bytes     int
	max_inflight        u16
	max_subscriptions   int
	max_packet_size     u32
}

// validate rejects non-positive limits or ceilings exceeding MQTT 5.0 wire bounds.
pub fn (l MqttLimits) validate() ! {
	if l.max_remaining_bytes == 0 || l.max_remaining_bytes > max_vbi_value
		|| l.max_topic_bytes <= 0 || l.max_topic_bytes > max_mqtt_topic_bytes
		|| l.max_inflight == 0 || l.max_subscriptions <= 0
		|| l.max_packet_size > max_mqtt_packet_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid mqtt limits')
	}
}

// Message carries an MQTT 5.0 publish envelope with explicit QoS and bounded payload.
// External providers construct owned values via new_message. Call destroy() under -gc none.
pub struct Message {
pub:
	topic          string
	payload        []u8
	qos            Qos
	retain         bool
	dup            bool
	packet_id      u16
	response_topic string
mut:
	owned bool
}

// new_message constructs an owned MQTT Message cloning strings and payload bytes.
pub fn new_message(topic string, payload []u8, qos Qos, retain bool, dup bool, packet_id u16, response_topic string) !Message {
	validate_topic_name(topic, max_mqtt_topic_bytes)!
	if qos == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'mqtt message qos must not be unset')
	}
	if response_topic != '' {
		validate_topic_name(response_topic, max_mqtt_topic_bytes)!
	}
	return Message{
		topic:          clone_str(topic)
		payload:        clone_bytes(payload)
		qos:            qos
		retain:         retain
		dup:            dup
		packet_id:      packet_id
		response_topic: clone_str(response_topic)
		owned:          true
	}
}

// validate verifies topic name, QoS, response_topic, and exact MQTT 5.0 PUBLISH wire size against limits.
pub fn (m &Message) validate(limits MqttLimits) ! {
	empty_props := PublishProperties{}
	_ := check_publish_size(m, &empty_props, limits)!
}

// destroy releases owned Message fields idempotently under -gc none.
pub fn (mut m Message) destroy() {
	if !m.owned {
		return
	}
	m.owned = false
	free_str_only(m.topic)
	free_str_only(m.response_topic)
	if m.payload.cap > 0 {
		unsafe { m.payload.free() }
	}
	m = Message{}
}

// Subscription records an active MQTT 5.0 topic filter and granted QoS.
// Call destroy() idempotently under -gc none.
pub struct Subscription {
pub:
	filter string
	qos    Qos
	active bool
mut:
	owned bool
}

// destroy releases owned filter string idempotently under -gc none.
pub fn (mut s Subscription) destroy() {
	if !s.owned {
		return
	}
	s.owned = false
	free_str_only(s.filter)
	s = Subscription{}
}

// ClientConfig configures MQTT 5.0 client identity, endpoint, TLS, reconnect, keep-alive, and limits.
// Zero value ClientConfig{} fails closed.
pub struct ClientConfig {
pub:
	client_id          string
	endpoint           wire.Endpoint
	tls                wire.TlsPolicy
	reconnect          wire.ReconnectPolicy
	keep_alive_mode    KeepAliveMode
	keep_alive_sec     u16
	session_expiry_sec u32
	clean_start        bool
	limits             MqttLimits
	plaintext          PlaintextPolicy
	clock              observe.ClockRef
}

// validate checks every ClientConfig policy and enforces strict TLS on secure schemes (never weakened by plaintext opt-in).
pub fn (c ClientConfig) validate() ! {
	if c.client_id == '' || c.keep_alive_mode == .unset || c.plaintext == .unset
		|| !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid mqtt client config')
	}
	if c.keep_alive_mode == .seconds && c.keep_alive_sec == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'keep_alive_mode seconds requires keep_alive_sec > 0')
	}
	if c.keep_alive_mode == .disabled_zero && c.keep_alive_sec != 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'keep_alive_mode disabled_zero requires keep_alive_sec == 0')
	}
	c.endpoint.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid mqtt endpoint')
	}
	c.tls.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid mqtt tls policy')
	}
	c.reconnect.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid mqtt reconnect policy')
	}
	c.limits.validate()!
	if c.endpoint.is_secure_scheme() && c.tls.mode != .verify_strict {
		return errors.new_literal(err_tls_required, .conflict, 'secure mqtt endpoint scheme always requires strict tls verification')
	}
	if c.plaintext == .forbid_plaintext
		&& (!c.endpoint.is_secure_scheme() || c.tls.mode != .verify_strict) {
		return errors.new_literal(err_tls_required, .conflict, 'strict tls and secure scheme required when plaintext mqtt is forbidden')
	}
}

// MqttConnectFn is the provider callback establishing an authenticated MQTT 5.0 session.
pub type MqttConnectFn = fn (voidptr, mut bctx.Context, &ClientConfig, &identity.Identity) !

// MqttSubscribeFn is the provider callback registering a topic filter subscription.
pub type MqttSubscribeFn = fn (voidptr, mut bctx.Context, string, Qos) !Qos

// MqttUnsubscribeFn is the provider callback removing a topic filter subscription.
pub type MqttUnsubscribeFn = fn (voidptr, mut bctx.Context, string) !

// MqttPublishFn is the legacy provider callback transmitting a validated Message and returning packet_id.
// Unless the provider blocks until PUBACK/PUBCOMP, Client.max_inflight bounds concurrent publish callbacks
// rather than broker-unacknowledged publications (use CheckedPublishFn for the strict protocol contract).
pub type MqttPublishFn = fn (voidptr, mut bctx.Context, &Message) !u16

// MqttReceiveFn is the provider callback receiving the next bounded Message.
pub type MqttReceiveFn = fn (voidptr, mut bctx.Context, MqttLimits) !Message

// MqttDisconnectFn is the provider callback cleanly closing the MQTT session.
pub type MqttDisconnectFn = fn (voidptr) !

// CheckedPublishFn is the optional provider callback transmitting a validated MQTT 5.0 PUBLISH
// together with its PublishProperties and precomputed exact PublishSize. For QoS 1/2, providers
// MUST hold execution until protocol completion (PUBACK/PUBCOMP) so max_inflight reflects
// unacknowledged publications.
pub type CheckedPublishFn = fn (voidptr, mut bctx.Context, &Message, &PublishProperties, PublishSize) !u16

// MqttProviderRef is a non-owning vtable bridging mqtt.Client to a concrete MQTT 5.0 broker client.
// Zero value MqttProviderRef{} fails closed. Optional fields default safely to unsupported.
pub struct MqttProviderRef {
pub:
	self                 voidptr
	connect_fn           MqttConnectFn     = unsafe { nil }
	subscribe_fn         MqttSubscribeFn   = unsafe { nil }
	unsubscribe_fn       MqttUnsubscribeFn = unsafe { nil }
	publish_fn           MqttPublishFn     = unsafe { nil }
	receive_fn           MqttReceiveFn     = unsafe { nil }
	disconnect_fn        MqttDisconnectFn  = unsafe { nil }
	supports_tls         bool
	name                 string
	publish_checked_fn   CheckedPublishFn = unsafe { nil }
	supports_shared_subs bool
}

// validate verifies all MQTT provider callbacks and name.
pub fn (p MqttProviderRef) validate() ! {
	if p.connect_fn == unsafe { nil } || p.subscribe_fn == unsafe { nil }
		|| p.unsubscribe_fn == unsafe { nil } || p.publish_fn == unsafe { nil }
		|| p.receive_fn == unsafe { nil } || p.disconnect_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete mqtt provider ref')
	}
}

// Client manages an MQTT 5.0 session, bounded subscriptions, bounded inflight QoS 1/2 publishes,
// and validated publish/receive calls. Deep-clones cfg.endpoint and cfg.client_id on construction.
// Single owner; call destroy() under -gc none.
pub struct Client {
mut:
	cfg                ClientConfig
	provider           MqttProviderRef
	connected          bool
	subscriptions      []Subscription
	pending_subs       int
	inflight_publishes int
	session_gen        u64
	mtx                &sync.Mutex = unsafe { nil }
	initialized        bool
}

// new_client validates cfg and provider (rejecting strict TLS when !provider.supports_tls).
pub fn new_client(cfg ClientConfig, provider MqttProviderRef) !Client {
	cfg.validate()!
	provider.validate()!
	if cfg.tls.mode == .verify_strict && !provider.supports_tls {
		return errors.new_literal(err_tls_required, .conflict, 'mqtt provider does not support strict tls')
	}
	mut ep := wire.Endpoint{}
	if !try_clone_endpoint(cfg.endpoint, mut ep) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid mqtt endpoint')
	}
	mut mtx := &sync.Mutex{}
	mtx.init()
	init_cap := if cfg.limits.max_subscriptions < 64 { cfg.limits.max_subscriptions } else { 64 }
	mut subs := []Subscription{cap: init_cap}
	unsafe { subs.flags.set(.noslices) }
	return Client{
		cfg:           ClientConfig{
			client_id:          clone_str(cfg.client_id)
			endpoint:           ep
			tls:                wire.TlsPolicy{
				mode:                cfg.tls.mode
				min_version:         cfg.tls.min_version
				verify_hostname:     cfg.tls.verify_hostname
				require_client_cert: cfg.tls.require_client_cert
				trust_store_id:      clone_str(cfg.tls.trust_store_id)
			}
			reconnect:          cfg.reconnect
			keep_alive_mode:    cfg.keep_alive_mode
			keep_alive_sec:     cfg.keep_alive_sec
			session_expiry_sec: cfg.session_expiry_sec
			clean_start:        cfg.clean_start
			limits:             cfg.limits
			plaintext:          cfg.plaintext
			clock:              cfg.clock
		}
		provider:      MqttProviderRef{
			self:                 provider.self
			connect_fn:           provider.connect_fn
			subscribe_fn:         provider.subscribe_fn
			unsubscribe_fn:       provider.unsubscribe_fn
			publish_fn:           provider.publish_fn
			receive_fn:           provider.receive_fn
			disconnect_fn:        provider.disconnect_fn
			supports_tls:         provider.supports_tls
			name:                 clone_str(provider.name)
			publish_checked_fn:   provider.publish_checked_fn
			supports_shared_subs: provider.supports_shared_subs
		}
		connected:     false
		subscriptions: subs
		mtx:           mtx
		initialized:   true
	}
}

// connect authenticates using a valid security.identity.Identity and establishes the MQTT session.
pub fn (mut c Client) connect(mut ctx bctx.Context, id &identity.Identity) ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized mqtt client')
	}
	ctx.check() or { return map_ctx_err(err) }
	if id == unsafe { nil } || !id.is_valid() {
		return errors.new_literal(err_invalid_identity, .invalid_input, 'invalid identity for mqtt connect')
	}
	c.provider.connect_fn(c.provider.self, mut ctx, &c.cfg, id) or {
		return map_provider_err(err, 'mqtt provider connect failed')
	}
	c.mtx.lock()
	if !c.connected {
		c.session_gen++
		c.connected = true
		c.inflight_publishes = 0
		c.pending_subs = 0
	}
	c.mtx.unlock()
}

// subscribe validates filter (including §4.8.2 $share/ rules) and QoS, enforces provider capability
// and max_subscriptions, and returns an owned Subscription copy preserving the full filter string.
pub fn (mut c Client) subscribe(mut ctx bctx.Context, filter string, qos Qos) !Subscription {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized mqtt client')
	}
	ctx.check() or { return map_ctx_err(err) }
	validate_topic_filter(filter, c.cfg.limits.max_topic_bytes)!
	if qos == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'mqtt subscription qos must not be unset')
	}
	if is_shared_filter(filter) && !c.provider.supports_shared_subs {
		return errors.new_literal(err_not_supported, .unsupported, 'mqtt provider does not support shared subscriptions')
	}
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'mqtt client not connected')
	}
	my_gen := c.session_gen
	mut found_existing := false
	for i := 0; i < c.subscriptions.len; i++ {
		if c.subscriptions[i].filter == filter {
			found_existing = true
			break
		}
	}
	if !found_existing && (c.subscriptions.len + c.pending_subs) >= c.cfg.limits.max_subscriptions {
		c.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt max_subscriptions exceeded')
	}
	if !found_existing {
		c.pending_subs++
	}
	c.mtx.unlock()
	granted := c.provider.subscribe_fn(c.provider.self, mut ctx, filter, qos) or {
		if !found_existing {
			c.mtx.lock()
			if c.session_gen == my_gen && c.pending_subs > 0 {
				c.pending_subs--
			}
			c.mtx.unlock()
		}
		return map_provider_err(err, 'mqtt provider subscribe failed')
	}
	if granted == .unset {
		if !found_existing {
			c.mtx.lock()
			if c.session_gen == my_gen && c.pending_subs > 0 {
				c.pending_subs--
			}
			c.mtx.unlock()
		}
		return errors.new_literal(err_provider_failed, .unavailable, 'mqtt provider returned unset qos')
	}
	c.mtx.lock()
	if c.session_gen != my_gen || !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'mqtt session changed during subscribe')
	}
	if !found_existing && c.pending_subs > 0 {
		c.pending_subs--
	}
	mut updated := false
	for i := 0; i < c.subscriptions.len; i++ {
		if c.subscriptions[i].filter == filter {
			c.subscriptions[i] = Subscription{
				filter: c.subscriptions[i].filter
				qos:    granted
				active: true
				owned:  true
			}
			updated = true
			break
		}
	}
	if !updated {
		if c.subscriptions.len >= c.cfg.limits.max_subscriptions {
			c.mtx.unlock()
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt max_subscriptions exceeded')
		}
		ensure_subs_cap(mut c.subscriptions)
		c.subscriptions << Subscription{
			filter: clone_str(filter)
			qos:    granted
			active: true
			owned:  true
		}
	}
	c.mtx.unlock()
	return Subscription{
		filter: clone_str(filter)
		qos:    granted
		active: true
		owned:  true
	}
}

// unsubscribe removes filter (including §4.8.2 $share/ filters) from the broker session and local table.
pub fn (mut c Client) unsubscribe(mut ctx bctx.Context, filter string) ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized mqtt client')
	}
	ctx.check() or { return map_ctx_err(err) }
	validate_topic_filter(filter, c.cfg.limits.max_topic_bytes)!
	if is_shared_filter(filter) && !c.provider.supports_shared_subs {
		return errors.new_literal(err_not_supported, .unsupported, 'mqtt provider does not support shared subscriptions')
	}
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'mqtt client not connected')
	}
	my_gen := c.session_gen
	c.mtx.unlock()
	c.provider.unsubscribe_fn(c.provider.self, mut ctx, filter) or {
		return map_provider_err(err, 'mqtt provider unsubscribe failed')
	}
	c.mtx.lock()
	if c.session_gen == my_gen {
		for i := 0; i < c.subscriptions.len; i++ {
			if c.subscriptions[i].filter == filter {
				mut removed := c.subscriptions[i]
				last := c.subscriptions.len - 1
				if i != last {
					c.subscriptions[i] = c.subscriptions[last]
				}
				c.subscriptions.delete_last()
				removed.destroy()
				break
			}
		}
	}
	c.mtx.unlock()
}

// next_reconnect_delay_ns computes deterministic reconnect backoff under cfg.reconnect.
pub fn (mut c Client) next_reconnect_delay_ns(attempt int, rng_state u64) !(u64, u64) {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized mqtt client')
	}
	c.mtx.lock()
	mode := c.cfg.reconnect.mode
	policy := c.cfg.reconnect.retry
	c.mtx.unlock()
	if mode != .backoff {
		return errors.new_literal(err_invalid_config, .conflict, 'reconnect forbidden under ReconnectMode.never')
	}
	if attempt < 1 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'reconnect attempt must be >= 1')
	}
	mut raw := u64(0)
	match policy.backoff {
		.fixed {
			raw = policy.base_delay_ns
		}
		.linear {
			if policy.base_delay_ns == 0 {
				raw = 0
			} else if u64(attempt) > policy.max_delay_ns / policy.base_delay_ns {
				raw = policy.max_delay_ns
			} else {
				raw = policy.base_delay_ns * u64(attempt)
			}
		}
		.exponential {
			shift := attempt - 1
			if policy.base_delay_ns == 0 {
				raw = 0
			} else if shift >= 64 {
				raw = policy.max_delay_ns
			} else {
				mult := u64(1) << u32(shift)
				if mult > policy.max_delay_ns / policy.base_delay_ns {
					raw = policy.max_delay_ns
				} else {
					raw = policy.base_delay_ns * mult
				}
			}
		}
		.unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset reconnect backoff')
		}
	}
	capped := if raw > policy.max_delay_ns { policy.max_delay_ns } else { raw }
	match policy.jitter {
		.none {
			return capped, rng_state
		}
		.full {
			rnd, next_rng := splitmix64(rng_state)
			delay := if capped == max_u64 { rnd } else { rnd % (capped + 1) }
			return delay, next_rng
		}
		.equal {
			rnd, next_rng := splitmix64(rng_state)
			half := capped / 2
			span := capped - half
			delay := if span == max_u64 { half + rnd } else { half + (rnd % (span + 1)) }
			return delay, next_rng
		}
		.unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset reconnect jitter')
		}
	}
}

// publish validates msg against exact MQTT 5.0 wire limits, enforces max_inflight for QoS > 0,
// and transmits it over the connected session while preserving provider VBI/limit/context errors.
pub fn (mut c Client) publish(mut ctx bctx.Context, msg &Message) !u16 {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized mqtt client')
	}
	ctx.check() or { return map_ctx_err(err) }
	msg.validate(c.cfg.limits)!
	track_inflight := msg.qos != .at_most_once_0
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'mqtt client not connected')
	}
	my_gen := c.session_gen
	if track_inflight {
		if c.inflight_publishes >= int(c.cfg.limits.max_inflight) {
			c.mtx.unlock()
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt max_inflight exceeded')
		}
		c.inflight_publishes++
	}
	c.mtx.unlock()
	pid := c.provider.publish_fn(c.provider.self, mut ctx, msg) or {
		if track_inflight {
			c.mtx.lock()
			if c.session_gen == my_gen && c.inflight_publishes > 0 {
				c.inflight_publishes--
			}
			c.mtx.unlock()
		}
		return map_provider_err(err, 'mqtt provider publish failed')
	}
	if track_inflight {
		c.mtx.lock()
		if c.session_gen == my_gen && c.inflight_publishes > 0 {
			c.inflight_publishes--
		}
		c.mtx.unlock()
	}
	return pid
}

// publish_checked computes and enforces the exact MQTT 5.0 PUBLISH wire size (including fixed header,
// Remaining Length VBI, topic/Topic Alias, Packet Identifier, Properties Length VBI, all PUBLISH
// properties, and payload), enforces max_inflight for QoS 1/2 until protocol completion, and invokes
// the provider's opt-in publish_checked_fn. Fails closed with err_not_supported (130413) if unsupported.
// A provider returning packet_id == 0 for QoS > 0 or packet_id != 0 for QoS 0 violates MQTT 5.0 §2.2.1
// and fails with err_provider_failed (130412); callers must treat the transmission outcome as indeterminate.
pub fn (mut c Client) publish_checked(mut ctx bctx.Context, msg &Message, props &PublishProperties) !PublishReceipt {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized mqtt client')
	}
	ctx.check() or { return map_ctx_err(err) }
	if msg == unsafe { nil } {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'nil mqtt message')
	}
	if props == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'nil mqtt publish properties')
	}
	// OASIS MQTT 5.0 §3.3.2.3.8: Client-to-Server PUBLISH MUST NOT include Subscription Identifier.
	if props.subscription_ids.len > 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'outbound mqtt publish must not contain subscription_ids')
	}
	size := check_publish_size(msg, props, c.cfg.limits)!
	if c.provider.publish_checked_fn == unsafe { nil } {
		return errors.new_literal(err_not_supported, .unsupported, 'mqtt provider does not support publish_checked')
	}
	track_inflight := msg.qos != .at_most_once_0
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'mqtt client not connected')
	}
	my_gen := c.session_gen
	if track_inflight {
		if c.inflight_publishes >= int(c.cfg.limits.max_inflight) {
			c.mtx.unlock()
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt max_inflight exceeded')
		}
		c.inflight_publishes++
	}
	c.mtx.unlock()
	pid := c.provider.publish_checked_fn(c.provider.self, mut ctx, msg, props, size) or {
		if track_inflight {
			c.mtx.lock()
			if c.session_gen == my_gen && c.inflight_publishes > 0 {
				c.inflight_publishes--
			}
			c.mtx.unlock()
		}
		return map_provider_err(err, 'mqtt provider publish_checked failed')
	}
	if track_inflight {
		c.mtx.lock()
		if c.session_gen == my_gen && c.inflight_publishes > 0 {
			c.inflight_publishes--
		}
		c.mtx.unlock()
		if pid == 0 {
			return errors.new_literal(err_provider_failed, .unavailable, 'mqtt provider returned zero packet_id for qos > 0')
		}
	} else if pid != 0 {
		return errors.new_literal(err_provider_failed, .unavailable, 'mqtt provider returned non-zero packet_id for qos 0')
	}
	return PublishReceipt{
		packet_id: pid
		size:      size
	}
}

// receive reads and validates the next bounded MQTT Message from the provider,
// preserving provider err_invalid_vbi (130404), err_limit_exceeded (130406), and context errors.
// Providers MUST enforce full wire bounds before allocating the body buffer via
// validate_inbound_fixed_header; Client.receive performs a fail-closed lower-bound re-check on
// the returned Message (destroying it on rejection).
pub fn (mut c Client) receive(mut ctx bctx.Context) !Message {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized mqtt client')
	}
	ctx.check() or { return map_ctx_err(err) }
	c.mtx.lock()
	if !c.connected {
		c.mtx.unlock()
		return errors.new_literal(err_not_connected, .closed, 'mqtt client not connected')
	}
	c.mtx.unlock()
	mut msg := c.provider.receive_fn(c.provider.self, mut ctx, c.cfg.limits) or {
		return map_provider_err(err, 'mqtt provider receive failed')
	}
	msg.validate(c.cfg.limits) or {
		msg.destroy()
		return err
	}
	return msg
}

// disconnect cleanly closes the MQTT session and releases tracked inflight and pending subscription slots.
pub fn (mut c Client) disconnect() ! {
	if !c.initialized || c.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized mqtt client')
	}
	c.mtx.lock()
	was_connected := c.connected
	c.connected = false
	c.session_gen++
	c.inflight_publishes = 0
	c.pending_subs = 0
	c.mtx.unlock()
	if was_connected {
		c.provider.disconnect_fn(c.provider.self) or {
			return map_provider_err(err, 'mqtt provider disconnect failed')
		}
	}
}

// is_connected reports whether c currently holds an active session under lock.
pub fn (c &Client) is_connected() bool {
	if !c.initialized || c.mtx == unsafe { nil } {
		return false
	}
	mut mtx := c.mtx
	mtx.lock()
	connected := c.connected
	mtx.unlock()
	return connected
}

// subscription_count returns the number of active subscriptions tracked by c under lock.
pub fn (c &Client) subscription_count() int {
	if !c.initialized || c.mtx == unsafe { nil } {
		return 0
	}
	mut mtx := c.mtx
	mtx.lock()
	n := c.subscriptions.len
	mtx.unlock()
	return n
}

// inflight_count returns the number of currently active QoS 1/2 publishes tracked by c under lock.
pub fn (c &Client) inflight_count() int {
	if !c.initialized || c.mtx == unsafe { nil } {
		return 0
	}
	mut mtx := c.mtx
	mtx.lock()
	n := c.inflight_publishes
	mtx.unlock()
	return n
}

// supports_checked_publish reports whether c's provider implements CheckedPublishFn.
pub fn (c &Client) supports_checked_publish() bool {
	if !c.initialized || c.mtx == unsafe { nil } {
		return false
	}
	mut mtx := c.mtx
	mtx.lock()
	supported := c.provider.publish_checked_fn != unsafe { nil }
	mtx.unlock()
	return supported
}

// supports_shared_subscriptions reports whether c's provider supports OASIS §4.8.2 shared subscriptions.
pub fn (c &Client) supports_shared_subscriptions() bool {
	if !c.initialized || c.mtx == unsafe { nil } {
		return false
	}
	mut mtx := c.mtx
	mtx.lock()
	supported := c.provider.supports_shared_subs
	mtx.unlock()
	return supported
}

// destroy releases owned Client state idempotently under -gc none.
pub fn (mut c Client) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	c.cfg.endpoint.destroy()
	free_str_only(c.cfg.client_id)
	free_str_only(c.cfg.tls.trust_store_id)
	free_str_only(c.provider.name)
	if c.mtx != unsafe { nil } {
		c.mtx.lock()
		for mut s in c.subscriptions {
			s.destroy()
		}
		if c.subscriptions.cap > 0 {
			unsafe { c.subscriptions.free() }
		}
		c.mtx.unlock()
		c.mtx.destroy()
		unsafe { free(c.mtx) }
		c.mtx = unsafe { nil }
	}
	c = Client{}
}
