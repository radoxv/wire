module mqtt

import base.errors

// Independent reference VBI decoder for law testing.
fn ref_vbi_len(v u32) int {
	if v < 128 {
		return 1
	}
	if v < 16_384 {
		return 2
	}
	if v < 2_097_152 {
		return 3
	}
	return 4
}

// Independent reference MQTT 5.0 topic matcher using explicit level index scanning.
fn ref_topic_matches(filter string, topic string) bool {
	if topic != '' && (filter[0] == `#` || filter[0] == `+`) && topic[0] == `$` {
		return false
	}
	mut f_starts := []int{cap: 16}
	mut f_ends := []int{cap: 16}
	mut t_starts := []int{cap: 16}
	mut t_ends := []int{cap: 16}
	defer {
		unsafe {
			f_starts.free()
			f_ends.free()
			t_starts.free()
			t_ends.free()
		}
	}
	mut s := 0
	for i := 0; i <= filter.len; i++ {
		if i == filter.len || filter[i] == `/` {
			f_starts << s
			f_ends << i
			s = i + 1
		}
	}
	s = 0
	for i := 0; i <= topic.len; i++ {
		if i == topic.len || topic[i] == `/` {
			t_starts << s
			t_ends << i
			s = i + 1
		}
	}
	for idx := 0; idx < f_starts.len; idx++ {
		fl := f_ends[idx] - f_starts[idx]
		if fl == 1 && filter[f_starts[idx]] == `#` {
			return true
		}
		if idx >= t_starts.len {
			return false
		}
		tl := t_ends[idx] - t_starts[idx]
		if fl == 1 && filter[f_starts[idx]] == `+` {
			continue
		}
		if fl != tl {
			return false
		}
		for k := 0; k < fl; k++ {
			if filter[f_starts[idx] + k] != topic[t_starts[idx] + k] {
				return false
			}
		}
	}
	return f_starts.len == t_starts.len
}

fn test_law_vbi_bijection_and_canonical_rejection() ! {
	mut state := u64(0x9e3779b97f4a7c15)
	mut buf := []u8{len: 4}
	defer {
		unsafe { buf.free() }
	}
	for _ in 0 .. 250 {
		state = state * u64(6364136223846793005) + u64(1442695040888963407)
		val := u32(state % u64(max_vbi_value + 1))
		n := encode_vbi_into(val, mut buf)!
		assert n == ref_vbi_len(val)
		dec, consumed := decode_vbi(buf[..n])!
		assert dec == val
		assert consumed == n
		if n < 4 {
			// Force non-canonical trailing 0x00 continuation
			mut bad := []u8{len: n + 1}
			for i := 0; i < n; i++ {
				bad[i] = buf[i]
			}
			bad[n - 1] |= 0x80
			bad[n] = 0x00
			if _, _ := decode_vbi(bad) {
				unsafe { bad.free() }
				assert false
			} else {
				assert errors.code_of(err) == err_invalid_vbi
				errors.destroy_error(err)
			}
			unsafe { bad.free() }
		}
	}
}

fn test_law_topic_matching_oracle_and_dollar_isolation() ! {
	filters := ['#', '+', '+/+', 'a/+', 'a/#', 'a/+/c', '/+', '/#', r'$SYS/#', r'$SYS/+/clients']
	topics := ['a', 'a/', 'a/b', 'a/b/c', '/a', '/a/b', r'$SYS/broker/clients', r'$SYS/v1']
	defer {
		unsafe {
			(&array(&filters)).free()
			(&array(&topics)).free()
		}
	}
	for f in filters {
		for t in topics {
			got := topic_matches(f, t)!
			exp := ref_topic_matches(f, t)
			assert got == exp
		}
	}
}

fn oracle_append_vbi(mut out []u8, value u32) {
	mut x := value
	for {
		mut b := u8(x & 0x7f)
		x >>= 7
		if x > 0 {
			b |= 0x80
		}
		out << b
		if x == 0 {
			break
		}
	}
}

fn oracle_append_u16_be(mut out []u8, v u16) {
	out << u8((v >> 8) & 0xff)
	out << u8(v & 0xff)
}

fn oracle_append_u32_be(mut out []u8, v u32) {
	out << u8((v >> 24) & 0xff)
	out << u8((v >> 16) & 0xff)
	out << u8((v >> 8) & 0xff)
	out << u8(v & 0xff)
}

fn oracle_append_utf8_str(mut out []u8, s string) {
	oracle_append_u16_be(mut out, u16(s.len))
	for i := 0; i < s.len; i++ {
		out << s[i]
	}
}

fn oracle_append_bytes(mut out []u8, b []u8) {
	oracle_append_u16_be(mut out, u16(b.len))
	for i := 0; i < b.len; i++ {
		out << b[i]
	}
}

struct OraclePublishPacket {
mut:
	pkt       []u8
	prop_len  int
	body_len  int
	fixed_len int
}

fn (mut o OraclePublishPacket) destroy() {
	if o.pkt.cap > 0 {
		unsafe { o.pkt.free() }
	}
	o = OraclePublishPacket{}
}

// Independent full OASIS MQTT 5.0 §3.3 PUBLISH wire encoder for differential size verification.
fn oracle_encode_mqtt5_publish(msg &Message, props &PublishProperties) OraclePublishPacket {
	// Upper-bound property buffer capacity to avoid reallocation leaks under -gc none.
	mut prop_cap := 64 + props.response_topic.len + msg.response_topic.len +
		props.correlation_data.len + props.content_type.len + props.subscription_ids.len * 5
	for i := 0; i < props.user_properties.len; i++ {
		prop_cap += 5 + props.user_properties[i].key.len + props.user_properties[i].value.len
	}
	mut prop_buf := []u8{cap: prop_cap}
	unsafe { prop_buf.flags.set(.noslices) }
	defer {
		unsafe { prop_buf.free() }
	}
	if props.payload_format == .unspecified_bytes {
		prop_buf << u8(0x01)
		prop_buf << u8(0x00)
	} else if props.payload_format == .utf8_text {
		prop_buf << u8(0x01)
		prop_buf << u8(0x01)
	}
	if props.has_message_expiry {
		prop_buf << u8(0x02)
		oracle_append_u32_be(mut prop_buf, props.message_expiry_sec)
	}
	if props.topic_alias > 0 {
		prop_buf << u8(0x23)
		oracle_append_u16_be(mut prop_buf, props.topic_alias)
	}
	eff_rt := if props.response_topic != '' { props.response_topic } else { msg.response_topic }
	if eff_rt != '' {
		prop_buf << u8(0x08)
		oracle_append_utf8_str(mut prop_buf, eff_rt)
	}
	if props.correlation_data.len > 0 {
		prop_buf << u8(0x09)
		oracle_append_bytes(mut prop_buf, props.correlation_data)
	}
	if props.content_type != '' {
		prop_buf << u8(0x03)
		oracle_append_utf8_str(mut prop_buf, props.content_type)
	}
	for i := 0; i < props.subscription_ids.len; i++ {
		prop_buf << u8(0x0b)
		oracle_append_vbi(mut prop_buf, props.subscription_ids[i])
	}
	for i := 0; i < props.user_properties.len; i++ {
		prop_buf << u8(0x26)
		oracle_append_utf8_str(mut prop_buf, props.user_properties[i].key)
		oracle_append_utf8_str(mut prop_buf, props.user_properties[i].value)
	}

	wire_topic := if props.omit_topic_name { '' } else { msg.topic }
	body_cap := 2 + wire_topic.len + 2 + 4 + prop_buf.len + msg.payload.len
	mut body_buf := []u8{cap: body_cap}
	unsafe { body_buf.flags.set(.noslices) }
	defer {
		unsafe { body_buf.free() }
	}
	oracle_append_utf8_str(mut body_buf, wire_topic)
	if msg.qos != .at_most_once_0 {
		pid := if msg.packet_id == 0 { u16(1) } else { msg.packet_id }
		oracle_append_u16_be(mut body_buf, pid)
	}
	oracle_append_vbi(mut body_buf, u32(prop_buf.len))
	for i := 0; i < prop_buf.len; i++ {
		body_buf << prop_buf[i]
	}
	for i := 0; i < msg.payload.len; i++ {
		body_buf << msg.payload[i]
	}

	mut pkt := []u8{cap: 5 + body_buf.len}
	unsafe { pkt.flags.set(.noslices) }
	qos_bits := match msg.qos {
		.at_most_once_0 { u8(0) }
		.at_least_once_1 { u8(1) }
		.exactly_once_protocol_2 { u8(2) }
		.unset { u8(0) }
	}
	mut hdr0 := u8(0x30) | (qos_bits << 1)
	if msg.dup && qos_bits > 0 {
		hdr0 |= 0x08
	}
	if msg.retain {
		hdr0 |= 0x01
	}
	pkt << hdr0
	oracle_append_vbi(mut pkt, u32(body_buf.len))
	fixed_len := pkt.len
	for i := 0; i < body_buf.len; i++ {
		pkt << body_buf[i]
	}
	return OraclePublishPacket{
		pkt:       pkt
		prop_len:  prop_buf.len
		body_len:  body_buf.len
		fixed_len: fixed_len
	}
}

fn verify_publish_against_oracle(msg &Message, props &PublishProperties) ! {
	size := publish_wire_size(msg, props)!
	mut enc := oracle_encode_mqtt5_publish(msg, props)
	defer {
		enc.destroy()
	}
	assert size.properties_bytes == u32(enc.prop_len)
	assert size.remaining_bytes == u32(enc.body_len)
	assert size.fixed_header_bytes == u32(enc.fixed_len)
	assert size.total_bytes == u32(enc.pkt.len)
	assert size.variable_header_bytes + size.payload_bytes == size.remaining_bytes
	assert size.fixed_header_bytes + size.remaining_bytes == size.total_bytes

	// Exact-fit max_packet_size == N accepted; N - 1 rejected with err_limit_exceeded.
	fit_limits := MqttLimits{
		max_remaining_bytes: max_vbi_value
		max_topic_bytes:     max_mqtt_topic_bytes
		max_inflight:        4
		max_subscriptions:   4
		max_packet_size:     size.total_bytes
	}
	checked := check_publish_size(msg, props, fit_limits)!
	assert checked.total_bytes == size.total_bytes

	hdr := validate_inbound_fixed_header(enc.pkt, fit_limits)!
	assert hdr.packet_type == .publish
	assert hdr.fixed_header_bytes == size.fixed_header_bytes
	assert hdr.remaining_bytes == size.remaining_bytes
	assert hdr.total_bytes == size.total_bytes

	tight_limits := MqttLimits{
		max_remaining_bytes: max_vbi_value
		max_topic_bytes:     max_mqtt_topic_bytes
		max_inflight:        4
		max_subscriptions:   4
		max_packet_size:     size.total_bytes - 1
	}
	if _ := check_publish_size(msg, props, tight_limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if _ := validate_inbound_fixed_header(enc.pkt, tight_limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn verify_vbi_rem_target(target_rem int, exp_fixed u32) ! {
	mut big_pay := []u8{len: target_rem - 4, init: u8(0x5a)}
	defer {
		unsafe { big_pay.free() }
	}
	mut m := new_message('t', big_pay, .at_most_once_0, false, false, 0, '')!
	defer {
		m.destroy()
	}
	empty_props := PublishProperties{}
	sz := publish_wire_size(&m, &empty_props)!
	assert sz.remaining_bytes == u32(target_rem)
	assert sz.fixed_header_bytes == exp_fixed
	assert sz.total_bytes == exp_fixed + u32(target_rem)
	verify_publish_against_oracle(&m, &empty_props)!
}

fn verify_prng_publish_case(iter int, rng u64, q Qos, t_str string, ct string, corr []u8, ups []UserProperty) ! {
	pay_len := int((rng >> 16) % 200)
	mut pbytes := []u8{len: pay_len, init: u8(index & 0xff)}
	defer {
		unsafe { pbytes.free() }
	}
	has_alias := ((rng >> 24) & 1) == 1
	omit_t := has_alias && (((rng >> 25) & 1) == 1)
	has_exp := ((rng >> 26) & 1) == 1
	pf_sel := (rng >> 27) % 3
	pf := match pf_sel {
		1 { PayloadFormat.unspecified_bytes }
		2 { PayloadFormat.utf8_text }
		else { PayloadFormat.unset }
	}
	rt := if ((rng >> 30) & 1) == 1 { 'resp/q' } else { '' }
	n_up := int((rng >> 34) % 4)
	mut m := new_message(t_str, pbytes, q, ((rng >> 36) & 1) == 1, false, u16(iter + 1),
		rt)!
	defer {
		m.destroy()
	}
	mut r_ups := []UserProperty{cap: n_up}
	unsafe { r_ups.flags.set(.noslices) }
	defer {
		unsafe { r_ups.free() }
	}
	for k := 0; k < n_up; k++ {
		r_ups << ups[k % ups.len]
	}
	rp := PublishProperties{
		payload_format:     pf
		has_message_expiry: has_exp
		message_expiry_sec: if has_exp { u32((rng >> 40) & 0xffff) } else { u32(0) }
		topic_alias:        if has_alias { u16(1 + (iter % 100)) } else { u16(0) }
		omit_topic_name:    omit_t
		correlation_data:   if ((rng >> 37) & 1) == 1 { corr } else { []u8{} }
		content_type:       ct
		user_properties:    r_ups
	}
	verify_publish_against_oracle(&m, &rp)!
}

fn test_law_publish_wire_size_differential_oracle_and_vbi_boundaries() ! {
	// 1. All 8 OASIS MQTT 5.0 §3.3.2.3 properties + QoS 0/1/2 + Topic Alias (T>0 and T=0).
	corr := [u8(0xca), 0xfe, 0xba, 0xbe]
	sids := [u32(1), 127, 128, 16_384, 2_097_152]
	ups := [
		UserProperty{
			key:   'traceparent'
			value: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'
		},
		UserProperty{
			key:   'region'
			value: 'eu-west-1'
		},
		UserProperty{
			key:   ''
			value: 'empty-key-allowed'
		},
	]
	payload := [u8(0x01), 0x02, 0x03, 0x04, 0x05]
	defer {
		unsafe {
			(&array(&corr)).free()
			(&array(&sids)).free()
			(&array(&ups)).free()
			(&array(&payload)).free()
		}
	}
	qos_list := [Qos.at_most_once_0, Qos.at_least_once_1, Qos.exactly_once_protocol_2]
	defer {
		unsafe { (&array(&qos_list)).free() }
	}
	for q in qos_list {
		mut m := new_message('factory/line1/sensor/temp', payload, q, true, false, 42,
			'reply/line1')!
		empty_p := PublishProperties{}
		verify_publish_against_oracle(&m, &empty_p)!

		rich_p := PublishProperties{
			payload_format:     .utf8_text
			has_message_expiry: true
			message_expiry_sec: 300
			topic_alias:        7
			omit_topic_name:    false
			response_topic:     'reply/line1'
			correlation_data:   corr
			content_type:       'application/json'
			subscription_ids:   sids
			user_properties:    ups
		}
		verify_publish_against_oracle(&m, &rich_p)!

		alias_omit_p := PublishProperties{
			payload_format:     .unspecified_bytes
			has_message_expiry: true
			message_expiry_sec: 0
			topic_alias:        12
			omit_topic_name:    true
			correlation_data:   corr
			content_type:       'application/octet-stream'
			user_properties:    ups
		}
		verify_publish_against_oracle(&m, &alias_omit_p)!
		m.destroy()
	}

	// 2. Remaining Length VBI boundaries: 127/128, 16383/16384, 2097151/2097152 against real encoder.
	// Topic 't' (T=1), QoS 0 (I=0), P=0 (vbi(P)=1) => variable header = 2 + 1 + 0 + 1 = 4 bytes.
	rem_targets := [127, 128, 16_383, 16_384, 2_097_151, 2_097_152]
	exp_fixed := [u32(2), 3, 3, 4, 4, 5]
	defer {
		unsafe {
			(&array(&rem_targets)).free()
			(&array(&exp_fixed)).free()
		}
	}
	for idx := 0; idx < rem_targets.len; idx++ {
		verify_vbi_rem_target(rem_targets[idx], exp_fixed[idx])!
	}

	// 3. Double-VBI boundary: properties_bytes crossing 127 -> 128 (and 16383 -> 16384).
	// Each UserProperty{key: 'k', value: 'vvvvvvvvvv'} = 5 + 1 + 10 = 16 bytes;
	// 7 pairs = 112 B + ContentType('application/x1') (17 B) = 129 B vs ContentType('application/x') (16 B) = 128 B vs 127 B.
	mut seven_ups := []UserProperty{cap: 7}
	unsafe { seven_ups.flags.set(.noslices) }
	for _ in 0 .. 7 {
		seven_ups << UserProperty{
			key:   'k'
			value: '0123456789'
		}
	}
	defer {
		unsafe { seven_ups.free() }
	}
	// 7 * 16 = 112 bytes. Add ContentType of len 12 -> +15 = 127 bytes (vbi=1), len 13 -> +16 = 128 bytes (vbi=2).
	mut m_dbl := new_message('ab', payload, .at_least_once_1, false, false, 1, '')!
	defer {
		m_dbl.destroy()
	}
	p127 := PublishProperties{
		content_type:    '0123456789ab'
		user_properties: seven_ups
	}
	p128 := PublishProperties{
		content_type:    '0123456789abc'
		user_properties: seven_ups
	}
	sz127 := publish_wire_size(&m_dbl, &p127)!
	sz128 := publish_wire_size(&m_dbl, &p128)!
	assert sz127.properties_bytes == 127 && sz127.properties_vbi_bytes == 1
	assert sz128.properties_bytes == 128 && sz128.properties_vbi_bytes == 2
	// +1 property byte +1 properties VBI byte = +2 remaining bytes!
	assert sz128.remaining_bytes == sz127.remaining_bytes + 2
	verify_publish_against_oracle(&m_dbl, &p127)!
	verify_publish_against_oracle(&m_dbl, &p128)!

	// 3b. Simultaneous inner+outer VBI double-jump:
	// (T=1, QoS=0, P=127, D=16252) => remaining=16383 (vbi=2), total=16386
	// (T=1, QoS=0, P=128, D=16252) => remaining=16385 (vbi=3), total=16389 (+3 total bytes from +1 property byte!)
	mut pay_dbl := []u8{len: 16_252, init: u8(0x3c)}
	defer {
		unsafe { pay_dbl.free() }
	}
	mut m_dbl2 := new_message('t', pay_dbl, .at_most_once_0, false, false, 0, '')!
	defer {
		m_dbl2.destroy()
	}
	sz_dj_lo := publish_wire_size(&m_dbl2, &p127)!
	sz_dj_hi := publish_wire_size(&m_dbl2, &p128)!
	assert sz_dj_lo.properties_vbi_bytes == 1 && sz_dj_lo.remaining_vbi_bytes == 2
	assert sz_dj_lo.remaining_bytes == 16_383 && sz_dj_lo.total_bytes == 16_386
	assert sz_dj_hi.properties_vbi_bytes == 2 && sz_dj_hi.remaining_vbi_bytes == 3
	assert sz_dj_hi.remaining_bytes == 16_385 && sz_dj_hi.total_bytes == 16_389
	verify_publish_against_oracle(&m_dbl2, &p127)!
	verify_publish_against_oracle(&m_dbl2, &p128)!

	// 3c. All property-length VBI thresholds (127/128, 16383/16384, 2097151/2097152, max_vbi_value).
	p_bounds := [u32(127), 128, 16_383, 16_384, 2_097_151, 2_097_152]
	p_vbi_lens := [u8(1), 2, 2, 3, 3, 4]
	defer {
		unsafe {
			(&array(&p_bounds)).free()
			(&array(&p_vbi_lens)).free()
		}
	}
	for i := 0; i < p_bounds.len; i++ {
		psz := compute_publish_size(1, .at_most_once_0, p_bounds[i], 0)!
		assert psz.properties_vbi_bytes == p_vbi_lens[i]
		assert psz.remaining_bytes == u32(3) + u32(p_vbi_lens[i]) + p_bounds[i]
	}
	// Direct property accumulation overflow (> max_vbi_value) in publish_properties_wire_len.
	// Each UserProperty with 30000B key + 30000B value = 60005 bytes; 4474 * 60005 > 268_435_455.
	mut big_str_buf := []u8{len: 30_000, init: u8(`a`)}
	defer {
		unsafe { big_str_buf.free() }
	}
	big_str := big_str_buf.bytestr()
	defer {
		unsafe { big_str.free() }
	}
	mut huge_ups := []UserProperty{cap: 4475}
	unsafe { huge_ups.flags.set(.noslices) }
	for _ in 0 .. 4475 {
		huge_ups << UserProperty{
			key:   big_str
			value: big_str
		}
	}
	defer {
		unsafe { huge_ups.free() }
	}
	p_huge := PublishProperties{
		user_properties: huge_ups
	}
	if _ := publish_properties_wire_len(&p_huge, '', max_mqtt_topic_bytes) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		errors.destroy_error(err)
	}

	// 4. Maximum VBI ceiling (268_435_455) exact fit vs +1 overflow (130404) + direct payload max_u64 overflow guard.
	max_sz := compute_publish_size(1, .at_most_once_0, 0, u64(max_vbi_value - 4))!
	assert max_sz.remaining_bytes == max_vbi_value
	assert max_sz.fixed_header_bytes == 5
	assert max_sz.total_bytes == max_mqtt_packet_bytes
	if _ := compute_publish_size(1, .at_most_once_0, 0, u64(max_vbi_value - 3)) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		errors.destroy_error(err)
	}
	if _ := compute_publish_size(1, .at_most_once_0, 0, max_u64) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		errors.destroy_error(err)
	}
	if _ := compute_publish_size(1, .at_least_once_1, max_vbi_value + 1, 0) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_vbi
		errors.destroy_error(err)
	}

	// 5. Deterministic PRNG sweep (60 randomized configurations) verified byte-for-byte.
	mut rng := u64(0x517cc1b727220a95)
	sample_topics := ['a', 'sensors/r1/t', 'factory/line2/bay9/telemetry/temp']
	sample_ct := ['', 'text/plain', 'application/cbor']
	defer {
		unsafe {
			(&array(&sample_topics)).free()
			(&array(&sample_ct)).free()
		}
	}
	for iter := 0; iter < 60; iter++ {
		rng = rng * u64(6364136223846793005) + u64(1442695040888963407)
		q := qos_list[int(rng % 3)]
		t_str := sample_topics[int((rng >> 8) % 3)]
		ct := sample_ct[int((rng >> 31) % 3)]
		verify_prng_publish_case(iter, rng, q, t_str, ct, corr, ups)!
	}
}

fn assert_topic_matches_eq(filter string, topic string, expected bool) ! {
	got := topic_matches(filter, topic)!
	assert got == expected
}

fn verify_shared_filter_case(raw string, exp_group string, exp_inner string, topics []string) ! {
	assert is_shared_filter(raw)
	validate_shared_filter(raw, max_mqtt_topic_bytes)!
	validate_topic_filter(raw, max_mqtt_topic_bytes)!
	mut sf := parse_shared_filter(raw, max_mqtt_topic_bytes)!
	defer {
		sf.destroy()
		sf.destroy()
	}
	assert sf.is_valid()
	assert sf.raw == raw
	assert sf.share_name == exp_group
	assert sf.topic_filter == exp_inner
	// Algebraic law: topic_matches(raw, t) == topic_matches(inner, t) == sf.matches_topic(t) == ref_topic_matches(inner, t)
	for t in topics {
		m_ref := ref_topic_matches(exp_inner, t)
		assert_topic_matches_eq(raw, t, m_ref)!
		assert_topic_matches_eq(sf.topic_filter, t, m_ref)!
		assert sf.matches_topic(t) == m_ref
	}
	// Invalid topic name (wildcard) fails closed with false.
	assert !sf.matches_topic('sensors/+/temp')
}

fn test_law_shared_filter_oasis_4_8_2_and_dollar_isolation() ! {
	valid_raw := [
		r'$share/g/sport/+',
		r'$share/consumer1/sport/tennis/#',
		r'$share/group-1/a/b/c',
		r'$share/g/#',
		r'$share/g/+',
		r'$share/g//',
		r'$share/g/$SYS/#',
		r'$share/g/$SYS/broker/load',
	]
	exp_groups := ['g', 'consumer1', 'group-1', 'g', 'g', 'g', 'g', 'g']
	exp_inners := ['sport/+', 'sport/tennis/#', 'a/b/c', '#', '+', '/', r'$SYS/#', r'$SYS/broker/load']
	topics := ['sport/tennis', 'sport/tennis/player1', 'a/b/c', '/', r'$SYS/broker/load', r'$SYS/v1']
	defer {
		unsafe {
			(&array(&valid_raw)).free()
			(&array(&exp_groups)).free()
			(&array(&exp_inners)).free()
			(&array(&topics)).free()
		}
	}
	for i := 0; i < valid_raw.len; i++ {
		verify_shared_filter_case(valid_raw[i], exp_groups[i], exp_inners[i], topics)!
	}

	// Explicit §4.7.2 '$SYS' isolation through '$share/g/#' and '$share/g/+'
	assert topic_matches(r'$share/g/#', r'$SYS/broker/load')! == false
	assert topic_matches(r'$share/g/+', r'$SYS')! == false
	assert topic_matches(r'$share/g/+/load', r'$SYS/load')! == false
	assert topic_matches(r'$share/g/$SYS/#', r'$SYS/broker/load')! == true

	// Non-shared '$' filters are NOT treated as $share/ (case-sensitive prefix per §4.8.2)
	non_shared := [r'$SHARE/g/sport', r'$Share/g/sport', r'$share', r'$shared/g/sport', r'$SYS/#']
	defer {
		unsafe { (&array(&non_shared)).free() }
	}
	for ns in non_shared {
		assert !is_shared_filter(ns)
		validate_topic_filter(ns, max_mqtt_topic_bytes)!
		if mut bad_sf := parse_shared_filter(ns, max_mqtt_topic_bytes) {
			bad_sf.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_topic
			errors.destroy_error(err)
		}
	}

	// Invalid OASIS §4.8.2 vectors rejected fail-closed by BOTH parse_shared_filter and validate_topic_filter.
	invalid_shared := [
		r'$share/',
		r'$share//sport',
		r'$share/g',
		r'$share/g/',
		r'$share/+/sport',
		r'$share/g+1/sport',
		r'$share/#/sport',
		r'$share/g#1/sport',
		r'$share/g/sensors/#/temp',
		r'$share/g/a+b',
		r'$share/g/$share/h/sport',
	]
	defer {
		unsafe { (&array(&invalid_shared)).free() }
	}
	for bad in invalid_shared {
		if _ := validate_topic_filter(bad, max_mqtt_topic_bytes) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_topic
			errors.destroy_error(err)
		}
		if mut bad_sf := parse_shared_filter(bad, max_mqtt_topic_bytes) {
			bad_sf.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_topic
			errors.destroy_error(err)
		}
	}
}
