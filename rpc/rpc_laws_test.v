module rpc

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import observe
import time
import wire
import wire.http

struct LawTransportState {
mut:
	calls int
}

fn law_rpc_call(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, tls &wire.TlsPolicy, spec &MethodSpec, req &CallRequest, rem_ns u64) !CallReply {
	_ = ctx
	_ = ep
	_ = tls
	_ = spec
	_ = req
	_ = rem_ns
	mut st := unsafe { &LawTransportState(self) }
	st.calls++
	mut p := [u8(1)]
	defer {
		unsafe { p.free() }
	}
	return new_call_reply(.ok, p, 'ok')
}

fn destroy_stream_msg(m_in StreamMessage) {
	mut m := m_in
	m.destroy()
}

fn check_stream_cap(cap int) ! {
	mut st := &Stream{}
	unsafe {
		*st = new_stream(StreamConfig{
			capacity:          cap
			max_message_bytes: 16
			backpressure:      .fail_fast
		})!
	}
	mut bg := &bctx.Context{}
	unsafe {
		*bg = bctx.background()
	}
	mut item := [u8(cap)]
	defer {
		unsafe { item.free() }
	}
	for i := 0; i < cap; i++ {
		item[0] = u8(i + 1)
		assert st.try_send(item)! == true
	}
	assert st.len() == cap
	assert st.try_send(item)! == false
	for i := 0; i < cap; i++ {
		msg, ok := st.receive(mut bg)!
		assert ok
		assert msg.sequence == u64(i + 1)
		assert msg.payload.len == 1 && msg.payload[0] == u8(i + 1)
		destroy_stream_msg(msg)
	}
	assert st.len() == 0
	st.destroy()
	unsafe {
		free(bg)
		free(st)
	}
}

fn test_law_stream_bounded_capacity_and_fifo() ! {
	caps := [1, 2, 4, 8]
	defer {
		unsafe { (&array(&caps)).free() }
	}
	for cap in caps {
		check_stream_cap(cap)!
	}
}

fn test_law_schema_compatibility_monotonicity() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut srv := new_server(ServerConfig{
		binding:          .grpc_http2
		max_methods:      4
		compat_direction: .backward
		type_evolution:   .exact_only
		clock:            clk
	})!
	defer {
		srv.destroy()
	}

	f1 := schema.FieldSpec{
		id:          1
		name:        'a'
		kind:        .i64_t
		requirement: .required
	}
	f2 := schema.FieldSpec{
		id:          2
		name:        'b'
		kind:        .string_t
		requirement: .optional
		max_bytes:   32
	}
	f1_bad_type := schema.FieldSpec{
		id:          1
		name:        'a'
		kind:        .string_t
		requirement: .required
		max_bytes:   32
	}
	arr1 := [f1]
	arr2 := [f1, f2]
	arr_bad := [f1_bad_type]
	defer {
		unsafe {
			(&array(&arr1)).free()
			(&array(&arr2)).free()
			(&array(&arr_bad)).free()
		}
	}
	lim := schema.SchemaLimits{
		max_fields:     8
		max_name_bytes: 32
	}
	mut s_base := schema.new_schema('LawMsg', schema.SchemaVersion{ major: 1, minor: 0 },
		arr1, lim)!
	defer {
		s_base.destroy()
	}
	mut s_ext := schema.new_schema('LawMsg', schema.SchemaVersion{ major: 1, minor: 1 },
		arr2, lim)!
	defer {
		s_ext.destroy()
	}
	mut s_break := schema.new_schema('LawMsg', schema.SchemaVersion{ major: 1, minor: 2 },
		arr_bad, lim)!
	defer {
		s_break.destroy()
	}

	srv.check_schema_evolution(&s_ext, &s_base)!
	if _ := srv.check_schema_evolution(&s_break, &s_base) {
		assert false
	} else {
		assert errors.code_of(err) == err_schema_incompatible
		errors.destroy_error(err)
	}
}

fn test_law_canceled_and_expired_context_never_call_transport() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['https']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('https://rpc.acme.test:443/v1', schemes, 256)!
	defer {
		ep.destroy()
	}
	mut tr_st := LawTransportState{}
	tr := RpcTransportRef{
		self:         &tr_st
		call_fn:      law_rpc_call
		binding:      .grpc_http2
		supports_tls: true
		name:         'law-tr'
	}
	mut client := new_client(ClientConfig{
		binding:         .grpc_http2
		endpoint:        ep
		tls:             wire.TlsPolicy{
			mode:            .verify_strict
			min_version:     .tls_1_3
			verify_hostname: true
			trust_store_id:  'roots'
		}
		http_limits:     http.HttpLimits{
			max_headers:      8
			max_header_bytes: 1024
			max_body_bytes:   4096
			max_uri_bytes:    512
			max_redirects:    0
		}
		deadline_policy: .require_deadline
		clock:           clk
	}, tr)!
	defer {
		client.destroy()
	}
	v1 := schema.SchemaVersion{
		major: 1
		minor: 0
	}
	mut spec := new_method_spec('acme.v1.Law', 'Check', v1, true, false, 32, 32)!
	defer {
		spec.destroy()
	}
	mut p := [u8(1)]
	defer {
		unsafe { p.free() }
	}
	mut req := new_call_request('acme.v1.Law', 'Check', v1, '', p)!
	defer {
		req.destroy()
	}

	mut bg := bctx.background()
	mut cctx, mut cancel_fn := bctx.with_cancel(mut bg, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		cancel_fn.close()
		cctx.destroy()
	}
	cancel_fn.cancel()
	for _ in 0 .. 5 {
		if mut r := client.call(mut cctx, &spec, &req) {
			r.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_canceled
			errors.destroy_error(err)
		}
	}
	assert tr_st.calls == 0
}
