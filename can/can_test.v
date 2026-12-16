module can

import base.clock
import base.context as bctx
import base.errors
import observe
import sync
import time

struct MockCanProvider {
mut:
	bus_state   BusErrorState
	recv_fd     bool
	sent_count  int
	status_fail bool
}

fn mock_can_send(self voidptr, mut ctx bctx.Context, frame &Frame) ! {
	_ = ctx
	_ = frame
	mut st := unsafe { &MockCanProvider(self) }
	st.sent_count++
}

fn mock_can_recv(self voidptr, mut ctx bctx.Context) !Frame {
	_ = ctx
	st := unsafe { &MockCanProvider(self) }
	if st.recv_fd {
		mut data := []u8{len: 12, init: u8(0xaa)}
		defer {
			unsafe { data.free() }
		}
		return new_frame(.fd_std_11, 0x123, false, true, false, data, 1000)
	}
	mut data := [u8(1), 2, 3, 4]
	defer {
		unsafe { data.free() }
	}
	return new_frame(.classic_std_11, 0x100, false, false, false, data, 1000)
}

fn mock_can_status(self voidptr) !BusStatus {
	st := unsafe { &MockCanProvider(self) }
	if st.status_fail {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock status failed')
	}
	return BusStatus{
		state:          st.bus_state
		tx_error_count: if st.bus_state == .bus_off { u16(256) } else { u16(0) }
		rx_error_count: 0
		dropped_frames: 0
		quality:        .valid
	}
}

fn test_can_safety_predicate_and_dlc_bijection() {
	assert !is_safety_certified()

	for i in 0 .. 9 {
		dlc := dlc_from_len(i, false) or {
			errors.destroy_error(err)
			assert false
			u8(0)
		}
		assert dlc == u8(i)
		len := data_len_from_dlc(dlc, false) or {
			errors.destroy_error(err)
			assert false
			0
		}
		assert len == i
	}
	if _ := dlc_from_len(9, false) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dlc
		errors.destroy_error(err)
	}

	assert (dlc_from_len(12, true) or {
		errors.destroy_error(err)
		assert false
		u8(0)
	}) == 9
	assert (data_len_from_dlc(15, true) or {
		errors.destroy_error(err)
		assert false
		0
	}) == 64

	if _ := dlc_from_len(15, true) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dlc
		errors.destroy_error(err)
	}
	if _ := data_len_from_dlc(16, true) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dlc
		errors.destroy_error(err)
	}
}

fn check_std_frame_helper(id u32, data []u8) ! {
	mut f_std := new_frame(.classic_std_11, id, false, false, false, data, 1)!
	defer {
		f_std.destroy()
	}
	f_std.validate()!
}

fn check_rtr_dlc_helper(id u32, req_dlc u8) !u8 {
	mut rtr := new_rtr_frame(.classic_std_11, id, req_dlc, 100)!
	defer {
		rtr.destroy()
	}
	assert rtr.rtr
	assert rtr.data.len == 0
	return rtr.dlc_code()
}

fn test_can_frame_id_flags_and_rtr() ! {
	mut empty := []u8{}
	check_std_frame_helper(max_std_id, empty)!

	if mut f_bad := new_frame(.classic_std_11, 2048, false, false, false, empty, 1) {
		f_bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_id
		errors.destroy_error(err)
	}

	if mut f_bad_ext := new_frame(.fd_ext_29, max_ext_id + 1, false, false, false, empty, 1) {
		f_bad_ext.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_id
		errors.destroy_error(err)
	}

	if mut f_rtr_fd := new_frame(.fd_std_11, 0x100, true, false, false, empty, 1) {
		f_rtr_fd.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_flags
		errors.destroy_error(err)
	}

	if mut f_brs_cls := new_frame(.classic_std_11, 0x100, false, true, false, empty, 1) {
		f_brs_cls.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_flags
		errors.destroy_error(err)
	}

	assert check_rtr_dlc_helper(0x200, 5)! == 5

	if mut bad_rtr := new_rtr_frame(.classic_std_11, 0x200, 9, 100) {
		bad_rtr.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dlc
		errors.destroy_error(err)
	}
}

fn test_can_bus_error_state_and_canopen() {
	assert classify_bus_error_state(0, 0) == .error_active
	assert classify_bus_error_state(127, 127) == .error_active
	assert classify_bus_error_state(128, 0) == .error_passive
	assert classify_bus_error_state(0, 128) == .error_passive
	assert classify_bus_error_state(255, 255) == .error_passive
	assert classify_bus_error_state(256, 0) == .bus_off

	st_ok := BusStatus{
		state:   .error_active
		quality: .valid
	}
	assert st_ok.is_healthy()
	st_bad := BusStatus{
		state:   .error_passive
		quality: .valid
	}
	assert !st_bad.is_healthy()

	node := NodeRef{
		node_id:        5
		profile_number: 401
		vendor_id:      0x1234
	}
	assert (node.cob_id(.nmt) or {
		errors.destroy_error(err)
		assert false
		u32(0)
	}) == 0x000
	assert (node.cob_id(.sync) or {
		errors.destroy_error(err)
		assert false
		u32(0)
	}) == 128
	assert (node.cob_id(.emcy) or {
		errors.destroy_error(err)
		assert false
		u32(0)
	}) == 133
	assert (node.cob_id(.pdo1_tx) or {
		errors.destroy_error(err)
		assert false
		u32(0)
	}) == 389
	assert (node.cob_id(.heartbeat) or {
		errors.destroy_error(err)
		assert false
		u32(0)
	}) == 1797

	bad_node := NodeRef{
		node_id:        128
		profile_number: 401
	}
	if _ := bad_node.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_node
		errors.destroy_error(err)
	}
}

fn test_can_bus_lifecycle() {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual) or {
		errors.destroy_error(err)
		assert false
		clock.Timestamp{}
	}, 0) or {
		errors.destroy_error(err)
		assert false
		clock.ManualClock{}
	}
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc) or {
		errors.destroy_error(err)
		assert false
		observe.ClockRef{}
	}

	mut prov_state := MockCanProvider{
		bus_state: .error_active
	}
	classic_prov := CanProviderRef{
		self:        &prov_state
		send_fn:     mock_can_send
		recv_fn:     mock_can_recv
		status_fn:   mock_can_status
		supports_fd: false
		name:        'mock-can'
	}

	if mut b_bad := new_bus(BusConfig{
		bitrate_bps:      500000
		data_bitrate_bps: 2000000
		enable_fd:        true
		clock:            clk_ref
	}, classic_prov) {
		b_bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_fd_unsupported
		errors.destroy_error(err)
	}

	mut bus := new_bus(BusConfig{
		bitrate_bps: 500000
		enable_fd:   false
		clock:       clk_ref
	}, classic_prov) or {
		errors.destroy_error(err)
		assert false
		Bus{}
	}
	defer {
		bus.destroy()
	}
	assert !bus.is_safety_certified()

	mut ctx := bctx.background()
	mut fd_data := []u8{len: 12, init: u8(0x11)}
	defer {
		unsafe { fd_data.free() }
	}
	mut fd_frame := new_frame(.fd_std_11, 0x100, false, true, false, fd_data, 10) or {
		errors.destroy_error(err)
		assert false
		Frame{}
	}
	defer {
		fd_frame.destroy()
	}
	if _ := bus.send(mut ctx, &fd_frame) {
		assert false
	} else {
		assert errors.code_of(err) == err_fd_unsupported
		errors.destroy_error(err)
	}

	mut cls_data := [u8(1), 2, 3]
	defer {
		unsafe { cls_data.free() }
	}
	mut cls_frame := new_frame(.classic_std_11, 0x100, false, false, false, cls_data, 10) or {
		errors.destroy_error(err)
		assert false
		Frame{}
	}
	defer {
		cls_frame.destroy()
	}
	bus.send(mut ctx, &cls_frame) or {
		errors.destroy_error(err)
		assert false
	}
	assert prov_state.sent_count == 1

	prov_state.bus_state = .bus_off
	if _ := bus.send(mut ctx, &cls_frame) {
		assert false
	} else {
		assert errors.code_of(err) == err_bus_off
		errors.destroy_error(err)
	}

	prov_state.bus_state = .error_active
	mut rx := bus.receive(mut ctx) or {
		errors.destroy_error(err)
		assert false
		Frame{}
	}
	rx.destroy()

	prov_state.recv_fd = true
	if mut rx_fd := bus.receive(mut ctx) {
		rx_fd.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_fd_unsupported
		errors.destroy_error(err)
	}

	bus.destroy()
	bus.destroy()
}

struct ReentrantCanProvider {
mut:
	bus        &Bus = unsafe { nil }
	sent_count int
	saw_active bool
}

fn reentrant_can_send(self voidptr, mut ctx bctx.Context, frame &Frame) ! {
	_ = ctx
	_ = frame
	mut st := unsafe { &ReentrantCanProvider(self) }
	if st.bus != unsafe { nil } {
		s := st.bus.status()!
		st.saw_active = s.is_healthy()
	}
	st.sent_count++
}

fn reentrant_can_recv(self voidptr, mut ctx bctx.Context) !Frame {
	_ = self
	_ = ctx
	return errors.new_literal(err_provider_failed, .unavailable, 'unused')
}

fn reentrant_can_status(self voidptr) !BusStatus {
	_ = self
	return BusStatus{
		state:   .error_active
		quality: .valid
	}
}

fn test_can_reentrant_status_in_provider_callback() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!

	mut prov_state := &ReentrantCanProvider{}
	defer {
		unsafe { free(prov_state) }
	}
	prov := CanProviderRef{
		self:      prov_state
		send_fn:   reentrant_can_send
		recv_fn:   reentrant_can_recv
		status_fn: reentrant_can_status
		name:      'reentrant-can'
	}
	mut bus_box := []Bus{cap: 1}
	bus_box << new_bus(BusConfig{
		bitrate_bps: 500000
		enable_fd:   false
		clock:       clk_ref
	}, prov)!
	defer {
		bus_box[0].destroy()
		unsafe { bus_box.free() }
	}
	prov_state.bus = unsafe { &bus_box[0] }

	mut ctx := bctx.background()
	mut data := [u8(0xaa), 0xbb]
	defer {
		unsafe { data.free() }
	}
	mut frame := new_frame(.classic_std_11, 0x101, false, false, false, data, 1)!
	defer {
		frame.destroy()
	}
	bus_box[0].send(mut ctx, &frame)!
	assert prov_state.sent_count == 1
	assert prov_state.saw_active
}

struct SyncCanProvider {
mut:
	mtx        &sync.Mutex = unsafe { nil }
	sent_count int
	recv_count int
}

fn sync_can_send(self voidptr, mut ctx bctx.Context, frame &Frame) ! {
	_ = ctx
	_ = frame
	mut st := unsafe { &SyncCanProvider(self) }
	st.mtx.lock()
	st.sent_count++
	st.mtx.unlock()
}

fn sync_can_recv(self voidptr, mut ctx bctx.Context) !Frame {
	_ = ctx
	mut st := unsafe { &SyncCanProvider(self) }
	st.mtx.lock()
	st.recv_count++
	st.mtx.unlock()
	mut data := [u8(1), 2, 3, 4]
	defer {
		unsafe { data.free() }
	}
	return new_frame(.classic_std_11, 0x102, false, false, false, data, 1000)
}

fn sync_can_status(self voidptr) !BusStatus {
	_ = self
	return BusStatus{
		state:   .error_active
		quality: .valid
	}
}

struct CanWorkerArgs {
mut:
	bus   &Bus = unsafe { nil }
	iters int
	ok    bool
}

fn can_concurrent_worker(args &CanWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	mut data := [u8(0x10), 0x20]
	defer {
		unsafe { data.free() }
	}
	mut frame := new_frame(.classic_std_11, 0x120, false, false, false, data, 10) or {
		errors.destroy_error(err)
		return
	}
	defer {
		frame.destroy()
	}
	for i := 0; i < a.iters; i++ {
		a.bus.send(mut ctx, &frame) or {
			errors.destroy_error(err)
			return
		}
		mut rx := a.bus.receive(mut ctx) or {
			errors.destroy_error(err)
			return
		}
		rx.destroy()
		st := a.bus.status() or {
			errors.destroy_error(err)
			return
		}
		if !st.is_healthy() {
			return
		}
	}
	a.ok = true
}

fn test_can_bus_concurrent_send_recv_status_tsan() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	mut pmtx := &sync.Mutex{}
	pmtx.init()
	mut pst := &SyncCanProvider{
		mtx: pmtx
	}
	defer {
		pmtx.destroy()
		unsafe {
			free(pmtx)
			free(pst)
		}
	}
	prov := CanProviderRef{
		self:        voidptr(pst)
		send_fn:     sync_can_send
		recv_fn:     sync_can_recv
		status_fn:   sync_can_status
		supports_fd: false
		name:        'sync-can'
	}
	mut bus := &Bus{}
	bus_val := new_bus(BusConfig{
		bitrate_bps: 500000
		enable_fd:   false
		clock:       clk_ref
	}, prov) or {
		unsafe { free(bus) }
		return err
	}
	unsafe {
		*bus = bus_val
	}
	defer {
		bus.destroy()
		unsafe { free(bus) }
	}

	mut w0 := &CanWorkerArgs{
		bus:   bus
		iters: 20
	}
	mut w1 := &CanWorkerArgs{
		bus:   bus
		iters: 20
	}
	mut w2 := &CanWorkerArgs{
		bus:   bus
		iters: 20
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
		}
	}
	t0 := spawn can_concurrent_worker(w0)
	t1 := spawn can_concurrent_worker(w1)
	t2 := spawn can_concurrent_worker(w2)
	t0.wait()
	t1.wait()
	t2.wait()

	assert w0.ok && w1.ok && w2.ok
	pmtx.lock()
	s_cnt := pst.sent_count
	r_cnt := pst.recv_count
	pmtx.unlock()
	assert s_cnt == 60
	assert r_cnt == 60
}

fn test_can_bus_send_nil_frame_fails_closed() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	mut prov_state := MockCanProvider{
		bus_state: .error_active
	}
	mut bus := new_bus(BusConfig{
		bitrate_bps: 500000
		enable_fd:   false
		clock:       clk_ref
	}, CanProviderRef{
		self:        &prov_state
		send_fn:     mock_can_send
		recv_fn:     mock_can_recv
		status_fn:   mock_can_status
		supports_fd: false
		name:        'mock-can-nil'
	})!
	defer {
		bus.destroy()
	}
	mut ctx := bctx.background()
	if _ := bus.send(mut ctx, unsafe { nil }) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}
