module threadmesh

import base.clock
import base.context as bctx
import base.errors
import inspect
import observe
import sync
import time

struct MockThreadProvider {
mut:
	attach_calls int
	detach_calls int
	node_info    NodeInfo
	fail_attach  int
}

fn mock_thread_attach(self voidptr, mut ctx bctx.Context, ds &DatasetRef) ! {
	_ = ctx
	_ = ds
	mut m := unsafe { &MockThreadProvider(self) }
	m.attach_calls++
	if m.fail_attach != 0 {
		return errors.new_literal(m.fail_attach, .unavailable, 'mock attach fail')
	}
}

fn mock_thread_status(self voidptr, mut ctx bctx.Context) !NodeInfo {
	_ = ctx
	m := unsafe { &MockThreadProvider(self) }
	return m.node_info
}

fn mock_thread_detach(self voidptr) ! {
	mut m := unsafe { &MockThreadProvider(self) }
	m.detach_calls++
}

fn nonzero_digest() inspect.Digest {
	seed := [u8(0xab), 0xcd]
	defer {
		unsafe { seed.free() }
	}
	return inspect.sha256_bytes(seed)
}

fn all_zero_digest() inspect.Digest {
	return inspect.digest_from_hex('0000000000000000000000000000000000000000000000000000000000000000') or {
		panic(err)
	}
}

fn test_dataset_ref_validation_and_zero_key_exposure() ! {
	assert !implements_mesh_routing()
	d := nonzero_digest()
	mut ds := new_dataset_ref('openthread-prod', 15, 0x1234, 'HomeMesh', 100, d)!
	defer {
		ds.destroy()
	}
	ds.validate()!
	assert !ds.exposes_raw_key_material()

	// Channel out of range (10 and 27)
	if _ := new_dataset_ref('ds', 10, 0x1234, 'Mesh', 1, d) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dataset
		errors.destroy_error(err)
	}
	if _ := new_dataset_ref('ds', 27, 0x1234, 'Mesh', 1, d) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dataset
		errors.destroy_error(err)
	}
	// PAN ID 0 or 0xffff rejected
	if _ := new_dataset_ref('ds', 15, 0, 'Mesh', 1, d) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dataset
		errors.destroy_error(err)
	}
	if _ := new_dataset_ref('ds', 15, 0xffff, 'Mesh', 1, d) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dataset
		errors.destroy_error(err)
	}
	// Zero and all-zero digest rejected
	if _ := new_dataset_ref('ds', 15, 0x1234, 'Mesh', 1, inspect.Digest{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dataset
		errors.destroy_error(err)
	}
	if _ := new_dataset_ref('ds', 15, 0x1234, 'Mesh', 1, all_zero_digest()) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dataset
		errors.destroy_error(err)
	}
	// Control characters rejected
	if _ := new_dataset_ref('ds\n1', 15, 0x1234, 'Mesh', 1, d) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_dataset
		errors.destroy_error(err)
	}
	ds.destroy()
	ds.destroy()
}

fn test_network_certification_lifecycle_and_freshness() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 10_000)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!

	mut mock := MockThreadProvider{
		node_info: NodeInfo{
			rloc16:           0x0400
			role:             .router
			partition_id:     99
			observed_mono_ns: 9_000
			rssi_dbm:         -60
			lqi:              200
		}
	}
	uncert := ThreadProviderRef{
		self:               &mock
		attach_fn:          mock_thread_attach
		status_fn:          mock_thread_status
		detach_fn:          mock_thread_detach
		is_certified_stack: false
		stack_name:         'openthread-sim'
	}
	cert := ThreadProviderRef{
		self:               &mock
		attach_fn:          mock_thread_attach
		status_fn:          mock_thread_status
		detach_fn:          mock_thread_detach
		is_certified_stack: true
		stack_name:         'openthread-cert'
	}
	cfg := NetworkConfig{
		certification_policy: .require_certified
		max_status_age_ns:    2_000
		clock:                clk_ref
	}

	if _ := new_network(cfg, uncert) {
		assert false
	} else {
		assert errors.code_of(err) == err_uncertified_stack
		errors.destroy_error(err)
	}

	mut net := new_network(cfg, cert)!
	defer {
		net.destroy()
	}
	assert net.state() == .uncommissioned

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	// Status before attach fails
	if _ := net.status(mut ctx) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_state
		errors.destroy_error(err)
	}

	mut ds := new_dataset_ref('ot-ds', 20, 0xabcd, 'ThreadNet', 42, nonzero_digest())!
	defer {
		ds.destroy()
	}
	net.attach(mut ctx, &ds)!
	assert net.state() == .attached

	info := net.status(mut ctx)!
	assert info.role == .router && info.is_fresh(10_000, 2_000)

	// Advance clock past max_status_age_ns -> stale
	mc.advance(2_000 * time.nanosecond)!
	if _ := net.status(mut ctx) {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_status
		errors.destroy_error(err)
	}

	net.detach()!
	assert net.state() == .commissioned_offline

	net.destroy()
	net.destroy()
	assert net.state() == .unset
	if _ := net.attach(mut ctx, &ds) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

struct ThreadLifecycleWorkerArgs {
mut:
	net   &Network    = unsafe { nil }
	ds    &DatasetRef = unsafe { nil }
	iters int
	ok    bool
}

fn thread_lifecycle_worker(args &ThreadLifecycleWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	for i := 0; i < a.iters; i++ {
		a.net.attach(mut ctx, a.ds) or {
			errors.destroy_error(err)
			return
		}
		_ = a.net.status(mut ctx) or {
			errors.destroy_error(err)
			return
		}
		a.net.detach() or {
			errors.destroy_error(err)
			return
		}
	}
	a.ok = true
}

struct ThreadStopFlag {
mut:
	mtx   &sync.Mutex = unsafe { nil }
	ready bool
	done  bool
}

struct ThreadStateWorkerArgs {
mut:
	net   &Network        = unsafe { nil }
	stop  &ThreadStopFlag = unsafe { nil }
	reads int
	ok    bool
}

fn thread_state_worker(args &ThreadStateWorkerArgs) {
	mut a := unsafe { args }
	for {
		st := a.net.state()
		if st == .unset {
			return
		}
		a.reads++
		a.stop.mtx.lock()
		if !a.stop.ready {
			a.stop.ready = true
		}
		done := a.stop.done
		a.stop.mtx.unlock()
		if done {
			break
		}
	}
	a.ok = true
}

fn wait_thread_reader_ready(mut stop ThreadStopFlag) bool {
	start := time.sys_mono_now()
	for {
		stop.mtx.lock()
		r := stop.ready
		stop.mtx.unlock()
		if r {
			return true
		}
		now := time.sys_mono_now()
		if now >= start && (now - start) >= u64(5_000_000_000) {
			return false
		}
		time.sleep(100 * time.microsecond)
	}
	return false
}

fn test_threadmesh_network_concurrent_lifecycle_and_state_tsan() ! {
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(ts, 10_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut mock := &MockThreadProvider{
		node_info: NodeInfo{
			role:             .router
			rloc16:           0x0400
			partition_id:     1
			lqi:              200
			observed_mono_ns: 9_500
			rssi_dbm:         -55
		}
	}
	defer {
		unsafe { free(mock) }
	}
	prov := ThreadProviderRef{
		self:               voidptr(mock)
		attach_fn:          mock_thread_attach
		status_fn:          mock_thread_status
		detach_fn:          mock_thread_detach
		stack_name:         'openthread-tsan'
		is_certified_stack: true
	}
	mut net := &Network{}
	net_val := new_network(NetworkConfig{
		certification_policy: .require_certified
		max_status_age_ns:    2_000
		clock:                clk
	}, prov) or {
		unsafe { free(net) }
		return err
	}
	unsafe {
		*net = net_val
	}
	defer {
		net.destroy()
		unsafe { free(net) }
	}
	mut ds := &DatasetRef{}
	ds_val := new_dataset_ref('ot-tsan', 20, 0xabcd, 'ThreadNet', 42, nonzero_digest()) or {
		unsafe { free(ds) }
		return err
	}
	unsafe {
		*ds = ds_val
	}
	defer {
		ds.destroy()
		unsafe { free(ds) }
	}

	mut smtx := &sync.Mutex{}
	smtx.init()
	mut stop := &ThreadStopFlag{
		mtx: smtx
	}
	mut wl := &ThreadLifecycleWorkerArgs{
		net:   net
		ds:    ds
		iters: 200
	}
	mut ws := &ThreadStateWorkerArgs{
		net:  net
		stop: stop
	}
	defer {
		smtx.destroy()
		unsafe {
			free(smtx)
			free(stop)
			free(wl)
			free(ws)
		}
	}
	ts_th := spawn thread_state_worker(ws)
	ready_ok := wait_thread_reader_ready(mut stop)
	tl := spawn thread_lifecycle_worker(wl)
	tl.wait()
	smtx.lock()
	stop.done = true
	smtx.unlock()
	ts_th.wait()

	assert ready_ok
	assert wl.ok && ws.ok
	assert ws.reads > 0
	assert net.state() == .commissioned_offline
}

struct ReentrantThreadProvider {
mut:
	net        &Network = unsafe { nil }
	saw_attach NetworkState
	saw_status NetworkState
	saw_detach NetworkState
	node_info  NodeInfo
}

fn reentrant_thread_attach(self voidptr, mut ctx bctx.Context, ds &DatasetRef) ! {
	_ = ctx
	_ = ds
	mut m := unsafe { &ReentrantThreadProvider(self) }
	if m.net != unsafe { nil } {
		m.saw_attach = m.net.state()
	}
}

fn reentrant_thread_status(self voidptr, mut ctx bctx.Context) !NodeInfo {
	_ = ctx
	mut m := unsafe { &ReentrantThreadProvider(self) }
	if m.net != unsafe { nil } {
		m.saw_status = m.net.state()
	}
	return m.node_info
}

fn reentrant_thread_detach(self voidptr) ! {
	mut m := unsafe { &ReentrantThreadProvider(self) }
	if m.net != unsafe { nil } {
		m.saw_detach = m.net.state()
	}
}

fn test_threadmesh_reentrant_state_in_provider_callbacks() ! {
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(ts, 10_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut mock := &ReentrantThreadProvider{
		node_info: NodeInfo{
			role:             .router
			rloc16:           0x0400
			partition_id:     1
			lqi:              200
			observed_mono_ns: 9_500
			rssi_dbm:         -55
		}
	}
	defer {
		unsafe { free(mock) }
	}
	prov := ThreadProviderRef{
		self:               voidptr(mock)
		attach_fn:          reentrant_thread_attach
		status_fn:          reentrant_thread_status
		detach_fn:          reentrant_thread_detach
		stack_name:         'openthread-reentrant'
		is_certified_stack: true
	}
	mut net := &Network{}
	net_val := new_network(NetworkConfig{
		certification_policy: .require_certified
		max_status_age_ns:    2_000
		clock:                clk
	}, prov) or {
		unsafe { free(net) }
		return err
	}
	unsafe {
		*net = net_val
	}
	defer {
		net.destroy()
		unsafe { free(net) }
	}
	mock.net = net
	mut ds := new_dataset_ref('ot-re', 20, 0xabcd, 'ThreadNet', 42, nonzero_digest())!
	defer {
		ds.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	net.attach(mut ctx, &ds)!
	_ = net.status(mut ctx)!
	net.detach()!
	assert mock.saw_attach == .uncommissioned
	assert mock.saw_status == .attached
	assert mock.saw_detach == .attached
	assert net.state() == .commissioned_offline
}
