// Exact OASIS MQTT 5.0 §3.3 PUBLISH wire size accounting and pre-allocation
// inbound fixed-header validation for wire.mqtt.
module mqtt

import base.errors
import observe

// Absolute maximum wire byte length of any MQTT 5.0 Control Packet:
// 1 byte fixed header type/flags + 4 bytes max Remaining Length VBI + max_vbi_value.
pub const max_mqtt_packet_bytes = u32(268_435_460)

// PayloadFormat represents the optional OASIS MQTT 5.0 §3.3.2.3.2 Payload Format Indicator (0x01).
// Zero value .unset omits the property on the wire.
pub enum PayloadFormat {
	unset
	unspecified_bytes
	utf8_text
}

// UserProperty represents an OASIS MQTT 5.0 §3.3.2.3.7 UTF-8 string pair property (0x26).
pub struct UserProperty {
pub:
	key   string
	value string
}

// PublishProperties carries optional OASIS MQTT 5.0 §3.3.2.3 PUBLISH properties
// and Topic Alias wire-encoding controls for size accounting and publish_checked.
// Zero value PublishProperties{} encodes an empty property section (Properties Length = 0, 1 VBI byte).
pub struct PublishProperties {
pub:
	payload_format     PayloadFormat
	has_message_expiry bool
	message_expiry_sec u32
	topic_alias        u16
	omit_topic_name    bool
	response_topic     string
	correlation_data   []u8
	content_type       string
	subscription_ids   []u32
	user_properties    []UserProperty
}

// PublishSize reports the exact wire byte breakdown of an OASIS MQTT 5.0 §3.3 PUBLISH packet.
// Pure value type (0 heap allocations).
pub struct PublishSize {
pub:
	fixed_header_bytes    u32
	remaining_vbi_bytes   u8
	topic_field_bytes     u32
	packet_id_bytes       u8
	properties_vbi_bytes  u8
	properties_bytes      u32
	variable_header_bytes u32
	payload_bytes         u32
	remaining_bytes       u32
	total_bytes           u32
}

// PublishReceipt records the protocol Packet Identifier and exact enforced PublishSize
// returned by Client.publish_checked. Pure value type (0 heap allocations).
pub struct PublishReceipt {
pub:
	packet_id u16
	size      PublishSize
}

// InboundPacketHeader holds the validated fixed header of an incoming MQTT 5.0 packet,
// checked against MqttLimits before allocating any packet body buffer.
// Pure value type (0 heap allocations).
pub struct InboundPacketHeader {
pub:
	packet_type        PacketType
	flags              u8
	fixed_header_bytes u32
	remaining_bytes    u32
	total_bytes        u32
}

fn add_bounded_vbi_u64(acc u64, delta u64) !u64 {
	if delta > u64(max_vbi_value) || acc > u64(max_vbi_value) - delta {
		return errors.new_literal(err_invalid_vbi, .corrupt, 'mqtt publish wire length exceeds max_vbi_value')
	}
	return acc + delta
}

fn validate_mqtt_utf8_string(s string) ! {
	if s.len > max_mqtt_topic_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt utf-8 string property exceeds 65535 bytes')
	}
	if !observe.is_valid_utf8(s) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'mqtt utf-8 string property must be valid utf-8')
	}
	for i := 0; i < s.len; i++ {
		if s[i] == 0 {
			return errors.new_literal(err_invalid_config, .invalid_input, 'mqtt utf-8 string property contains nul')
		}
	}
}

// vbi_encoded_len returns the canonical MQTT 5.0 Variable Byte Integer byte length (1..4) for value.
pub fn vbi_encoded_len(value u32) !int {
	if value > max_vbi_value {
		return errors.new_literal(err_invalid_vbi, .corrupt, 'vbi value exceeds max_vbi_value')
	}
	if value < 128 {
		return 1
	}
	if value < 16_384 {
		return 2
	}
	if value < 2_097_152 {
		return 3
	}
	return 4
}

// compute_publish_size computes the exact MQTT 5.0 §3.3 PUBLISH packet wire size from raw component lengths
// using checked u64 arithmetic: remaining = 2 + T + I + vbi(P) + P + D, total = 1 + vbi(remaining) + remaining.
pub fn compute_publish_size(topic_bytes int, qos Qos, properties_bytes u32, payload_bytes u64) !PublishSize {
	if topic_bytes < 0 {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt wire topic length must not be negative')
	}
	if topic_bytes > max_mqtt_topic_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt wire topic length exceeds 65535 bytes')
	}
	if qos == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'mqtt publish qos must not be unset')
	}
	props_vbi := vbi_encoded_len(properties_bytes)!
	topic_field := u64(2) + u64(topic_bytes)
	pkt_id := if qos == .at_most_once_0 { u64(0) } else { u64(2) }
	mut var_hdr := add_bounded_vbi_u64(topic_field, pkt_id)!
	var_hdr = add_bounded_vbi_u64(var_hdr, u64(props_vbi))!
	var_hdr = add_bounded_vbi_u64(var_hdr, u64(properties_bytes))!
	rem_u64 := add_bounded_vbi_u64(var_hdr, payload_bytes)!
	rem := u32(rem_u64)
	rem_vbi := vbi_encoded_len(rem)!
	fixed := u32(1) + u32(rem_vbi)
	total := fixed + rem
	return PublishSize{
		fixed_header_bytes:    fixed
		remaining_vbi_bytes:   u8(rem_vbi)
		topic_field_bytes:     u32(topic_field)
		packet_id_bytes:       u8(pkt_id)
		properties_vbi_bytes:  u8(props_vbi)
		properties_bytes:      properties_bytes
		variable_header_bytes: u32(var_hdr)
		payload_bytes:         u32(payload_bytes)
		remaining_bytes:       rem
		total_bytes:           total
	}
}

// publish_properties_wire_len validates every present MQTT 5.0 §3.3.2.3 PUBLISH property
// and returns the exact encoded Properties byte count (P, excluding the Properties Length VBI).
pub fn publish_properties_wire_len(props &PublishProperties, msg_response_topic string, max_topic_bytes int) !u64 {
	if props == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'nil mqtt publish properties')
	}
	if max_topic_bytes <= 0 || max_topic_bytes > max_mqtt_topic_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid max_topic_bytes for mqtt publish properties')
	}
	if !props.has_message_expiry && props.message_expiry_sec != 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'message_expiry_sec requires has_message_expiry == true')
	}
	if props.omit_topic_name && props.topic_alias == 0 {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'omit_topic_name requires non-zero topic_alias')
	}
	if msg_response_topic != '' && props.response_topic != ''
		&& msg_response_topic != props.response_topic {
		return errors.new_literal(err_invalid_config, .invalid_input, 'conflicting response_topic in message and publish properties')
	}
	mut total := u64(0)
	// 0x01 Payload Format Indicator: 1-byte id + 1-byte value = 2 bytes.
	if props.payload_format != .unset {
		total = add_bounded_vbi_u64(total, u64(2))!
	}
	// 0x02 Message Expiry Interval: 1-byte id + 4-byte u32 = 5 bytes.
	if props.has_message_expiry {
		total = add_bounded_vbi_u64(total, u64(5))!
	}
	// 0x23 Topic Alias: 1-byte id + 2-byte u16 = 3 bytes (non-zero per §3.3.2.3.4).
	if props.topic_alias > 0 {
		total = add_bounded_vbi_u64(total, u64(3))!
	}
	// 0x08 Response Topic: 1-byte id + 2-byte len + UTF-8 topic name (no wildcards).
	eff_response_topic := if props.response_topic != '' {
		props.response_topic
	} else {
		msg_response_topic
	}
	if eff_response_topic != '' {
		validate_topic_name(eff_response_topic, max_topic_bytes)!
		total = add_bounded_vbi_u64(total, u64(3) + u64(eff_response_topic.len))!
	}
	// 0x09 Correlation Data: 1-byte id + 2-byte len + binary bytes (<= 65535).
	if props.correlation_data.len > 0 {
		if props.correlation_data.len > max_mqtt_topic_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt correlation_data exceeds 65535 bytes')
		}
		total = add_bounded_vbi_u64(total, u64(3) + u64(props.correlation_data.len))!
	}
	// 0x03 Content Type: 1-byte id + 2-byte len + UTF-8 string.
	if props.content_type != '' {
		validate_mqtt_utf8_string(props.content_type)!
		total = add_bounded_vbi_u64(total, u64(3) + u64(props.content_type.len))!
	}
	// 0x0B Subscription Identifier (repeatable, value 1..max_vbi_value per §3.3.2.3.8).
	for i := 0; i < props.subscription_ids.len; i++ {
		sid := props.subscription_ids[i]
		if sid == 0 {
			return errors.new_literal(err_invalid_config, .invalid_input, 'mqtt subscription_id must not be zero')
		}
		sid_vbi := vbi_encoded_len(sid)!
		total = add_bounded_vbi_u64(total, u64(1) + u64(sid_vbi))!
	}
	// 0x26 User Property (repeatable UTF-8 string pair): 1 + 2 + key.len + 2 + value.len.
	for i := 0; i < props.user_properties.len; i++ {
		up := props.user_properties[i]
		validate_mqtt_utf8_string(up.key)!
		validate_mqtt_utf8_string(up.value)!
		pair_len := u64(5) + u64(up.key.len) + u64(up.value.len)
		total = add_bounded_vbi_u64(total, pair_len)!
	}
	return total
}

fn publish_wire_size_bounded(msg &Message, props &PublishProperties, max_topic_bytes int) !PublishSize {
	if msg == unsafe { nil } {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'nil mqtt message')
	}
	if props == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'nil mqtt publish properties')
	}
	// Keep the logical topic name non-empty and valid even when Topic Alias omits it on the wire.
	validate_topic_name(msg.topic, max_topic_bytes)!
	if msg.qos == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'mqtt message qos must not be unset')
	}
	props_bytes := publish_properties_wire_len(props, msg.response_topic, max_topic_bytes)!
	wire_topic_len := if props.omit_topic_name { 0 } else { msg.topic.len }
	return compute_publish_size(wire_topic_len, msg.qos, u32(props_bytes), u64(msg.payload.len))
}

// publish_wire_size calculates the exact MQTT 5.0 §3.3 PUBLISH wire byte breakdown for msg and props.
pub fn publish_wire_size(msg &Message, props &PublishProperties) !PublishSize {
	return publish_wire_size_bounded(msg, props, max_mqtt_topic_bytes)
}

// check_publish_size validates msg and props and enforces limits.max_topic_bytes,
// limits.max_remaining_bytes, and limits.max_packet_size fail-closed.
// Returns err_invalid_vbi (130404) when the packet exceeds the absolute MQTT 5.0 VBI ceiling
// (268_435_455), and err_limit_exceeded (130406) when it exceeds configured MqttLimits.
pub fn check_publish_size(msg &Message, props &PublishProperties, limits MqttLimits) !PublishSize {
	limits.validate()!
	size := publish_wire_size_bounded(msg, props, limits.max_topic_bytes)!
	if size.remaining_bytes > limits.max_remaining_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt publish remaining length exceeds max_remaining_bytes')
	}
	if limits.max_packet_size > 0 && size.total_bytes > limits.max_packet_size {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt publish packet size exceeds max_packet_size')
	}
	return size
}

// wire_size computes the exact MQTT 5.0 PUBLISH wire size of m (including m.response_topic if present).
pub fn (m &Message) wire_size() !PublishSize {
	empty_props := PublishProperties{}
	return publish_wire_size(m, &empty_props)
}

// effective_max_packet_size returns the active total wire packet byte ceiling enforced by l.
pub fn (l MqttLimits) effective_max_packet_size() !u64 {
	l.validate()!
	rem_vbi := vbi_encoded_len(l.max_remaining_bytes)!
	from_rem := u64(1) + u64(rem_vbi) + u64(l.max_remaining_bytes)
	if l.max_packet_size == 0 || u64(l.max_packet_size) > from_rem {
		return from_rem
	}
	return u64(l.max_packet_size)
}

fn decode_packet_type_and_validate_flags(header_byte u8) !(PacketType, u8) {
	type_nibble := header_byte >> 4
	flags := header_byte & 0x0f
	match type_nibble {
		1 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt connect fixed header flags')
			}
			return PacketType.connect, flags
		}
		2 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt connack fixed header flags')
			}
			return PacketType.connack, flags
		}
		3 {
			qos_bits := (flags >> 1) & 0x03
			dup_bit := (flags >> 3) & 0x01
			if qos_bits == 3 || (qos_bits == 0 && dup_bit != 0) {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt publish fixed header flags')
			}
			return PacketType.publish, flags
		}
		4 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt puback fixed header flags')
			}
			return PacketType.puback, flags
		}
		5 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt pubrec fixed header flags')
			}
			return PacketType.pubrec, flags
		}
		6 {
			if flags != 0x02 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt pubrel fixed header flags')
			}
			return PacketType.pubrel, flags
		}
		7 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt pubcomp fixed header flags')
			}
			return PacketType.pubcomp, flags
		}
		8 {
			if flags != 0x02 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt subscribe fixed header flags')
			}
			return PacketType.subscribe, flags
		}
		9 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt suback fixed header flags')
			}
			return PacketType.suback, flags
		}
		10 {
			if flags != 0x02 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt unsubscribe fixed header flags')
			}
			return PacketType.unsubscribe, flags
		}
		11 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt unsuback fixed header flags')
			}
			return PacketType.unsuback, flags
		}
		12 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt pingreq fixed header flags')
			}
			return PacketType.pingreq, flags
		}
		13 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt pingresp fixed header flags')
			}
			return PacketType.pingresp, flags
		}
		14 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt disconnect fixed header flags')
			}
			return PacketType.disconnect, flags
		}
		15 {
			if flags != 0 {
				return errors.new_literal(err_invalid_vbi, .corrupt, 'invalid mqtt auth fixed header flags')
			}
			return PacketType.auth, flags
		}
		else {
			return errors.new_literal(err_invalid_vbi, .corrupt, 'reserved mqtt control packet type 0')
		}
	}
}

// validate_inbound_fixed_header decodes a complete incoming MQTT 5.0 fixed header
// (1B type/flags + 1..4B canonical Remaining Length VBI; callers must read until the VBI
// continuation bit clears, at most 5 bytes) and enforces limits.max_remaining_bytes and
// limits.max_packet_size BEFORE allocating any packet body buffer.
// Does not slice prefix, so concurrent read-only validation of a shared buffer is TSan-safe.
pub fn validate_inbound_fixed_header(prefix []u8, limits MqttLimits) !InboundPacketHeader {
	limits.validate()!
	if prefix.len < 2 {
		return errors.new_literal(err_invalid_vbi, .corrupt, 'truncated mqtt fixed header')
	}
	pkt_type, flags := decode_packet_type_and_validate_flags(prefix[0])!
	rem, vbi_len := decode_vbi_from(prefix, 1)!
	if (pkt_type == .pingreq || pkt_type == .pingresp) && rem != 0 {
		return errors.new_literal(err_invalid_vbi, .corrupt, 'mqtt ping packet must have zero remaining length')
	}
	if pkt_type == .publish {
		qos_bits := (flags >> 1) & 0x03
		min_rem := if qos_bits == 0 { u32(4) } else { u32(6) }
		if rem < min_rem {
			return errors.new_literal(err_invalid_vbi, .corrupt, 'mqtt publish remaining length below minimum wire header')
		}
	}
	fixed := u32(1) + u32(vbi_len)
	total := fixed + rem
	if rem > limits.max_remaining_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'inbound mqtt remaining length exceeds max_remaining_bytes')
	}
	if limits.max_packet_size > 0 && total > limits.max_packet_size {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'inbound mqtt packet size exceeds max_packet_size')
	}
	return InboundPacketHeader{
		packet_type:        pkt_type
		flags:              flags
		fixed_header_bytes: fixed
		remaining_bytes:    rem
		total_bytes:        total
	}
}
