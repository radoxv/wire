module main

import codec
import wire
import wire.can
import wire.coap
import wire.dds
import wire.discovery
import wire.modbus
import wire.mqtt
import wire.timesync

fn run() ! {
	schemes := ['https', 'mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/telemetry', schemes, 256)!
	defer {
		ep.destroy()
	}
	assert ep.is_secure_scheme()

	limits := wire.FrameLimits{
		max_frame_bytes:  256
		max_header_bytes: 64
	}
	payload := [u8(0xde), 0xad, 0xbe, 0xef]
	defer {
		unsafe { payload.free() }
	}
	mut buf := []u8{len: 128}
	defer {
		unsafe { buf.free() }
	}
	n := wire.encode_wire_frame_into(wire.Frame{
		kind:     1
		flags:    0
		sequence: 42
		payload:  payload
	}, mut buf, .crc32c, limits)!
	mut decoded, _ := wire.decode_wire_frame(buf[..n], .crc32c, limits)!
	defer {
		decoded.destroy()
	}
	assert decoded.sequence == 42

	assert mqtt.topic_matches('sensors/+/temp', 'sensors/bay1/temp')!
	assert !mqtt.topic_matches('#', '\$SYS/broker/load')!

	coap_limits := coap.CoapLimits{
		max_payload_bytes: 128
		max_options:       8
		max_option_bytes:  64
		max_token_bytes:   8
	}
	tok := [u8(0xaa), 0xbb]
	defer {
		unsafe { tok.free() }
	}
	pkt := coap.Packet{
		msg_type:   .confirmable
		code:       coap.MethodCode.get.wire_code()
		message_id: 0x1234
		token:      tok
		payload:    payload
	}
	mut cpkt := []u8{len: 64}
	defer {
		unsafe { cpkt.free() }
	}
	cn := coap.encode_packet_into(&pkt, mut cpkt, coap_limits)!
	mut cdec := coap.decode_packet(cpkt[..cn], coap_limits)!
	defer {
		cdec.destroy()
	}
	assert cdec.message_id == 0x1234

	pdu := [u8(0x03), 0x00, 0x0a, 0x00, 0x02]
	defer {
		unsafe { pdu.free() }
	}
	mut rtu := []u8{len: 16}
	defer {
		unsafe { rtu.free() }
	}
	rtu_len := modbus.encode_rtu_frame_into(1, pdu, mut rtu)!
	unit_id, view := modbus.decode_rtu_frame(rtu[..rtu_len])!
	assert unit_id == 1 && view.len == 5

	can_data := [u8(1), 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
	defer {
		unsafe { can_data.free() }
	}
	mut cf := can.new_frame(.fd_std_11, 0x123, false, true, false, can_data, 1000)!
	defer {
		cf.destroy()
	}
	assert cf.dlc_code()! == u8(9)

	offered := dds.Qos{
		reliability:   .reliable
		durability:    .transient_local
		history:       .keep_last
		history_depth: 8
		deadline_ns:   10_000_000
		max_samples:   32
	}
	requested := dds.Qos{
		reliability:   .best_effort
		durability:    .volatile
		history:       .keep_last
		history_depth: 4
		deadline_ns:   50_000_000
		max_samples:   16
	}
	assert dds.is_rxo_compatible(offered, requested)!
	assert discovery.is_valid_service_type('_mqtt._tcp')
	assert !discovery.authenticates_identity()

	sample := timesync.TimeSample{
		protocol:           .ntp_v4
		domain:             .wall_utc
		source_id:          'ntp1.acme.test'
		t1_client_tx_ns:    1_000_000_000
		t2_server_rx_ns:    1_005_000_000
		t3_server_tx_ns:    1_006_000_000
		t4_client_rx_ns:    1_011_000_000
		root_dispersion_ns: 200_000
		stratum:            2
		observed_mono_ns:   500_000_000
	}
	off := timesync.compute_offset(&sample)!
	assert off.offset_ns == 0 && off.rtt_ns == 10_000_000
	_ = codec.ChecksumPolicy.crc32c
	println('wire basic example ok')
}

fn main() {
	run() or { panic(err) }
}
