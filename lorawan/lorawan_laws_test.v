module lorawan

import base.clock
import base.context as bctx
import base.errors
import observe
import time

struct LoraPrng {
mut:
	s u64
}

fn (mut p LoraPrng) next() u64 {
	p.s += u64(0x9e3779b97f4a7c15)
	mut z := p.s
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

struct ModelTx {
	at_ns      u64
	airtime_ms u32
}

fn oracle_used_ms(recs []ModelTx, now_ns u64, window_ns u64) u64 {
	mut sum := u64(0)
	for rec in recs {
		if now_ns < rec.at_ns || (now_ns - rec.at_ns) < window_ns {
			sum += u64(rec.airtime_ms)
		}
	}
	return sum
}

fn test_law_duty_cycle_conservation_oracle() ! {
	mut prng := LoraPrng{
		s: u64(0x6a09e667f3bcc908)
	}
	window_ns := u64(100_000_000_000)
	ppm := u32(10_000)
	budget := u64(1000)
	mut tr := new_duty_cycle_tracker(DutyCycleConfig{
		region:             .eu868
		max_duty_cycle_ppm: ppm
		window_ns:          window_ns
		max_payload_bytes:  51
		max_airtime_ms:     400
		max_history:        128
	})!
	defer {
		tr.destroy()
	}
	mut model := []ModelTx{cap: 60}
	defer {
		unsafe { model.free() }
	}
	mut now_ns := u64(1_000_000_000)
	for step := 0; step < 60; step++ {
		now_ns += (prng.next() % 20_000) * u64(1_000_000)
		air := u32(10 + (prng.next() % 391))
		used := oracle_used_ms(model, now_ns, window_ns)
		assert tr.remaining_airtime_ms(now_ns) == budget - used
		if u64(air) <= budget && used <= budget - u64(air) {
			tr.record_tx(air, now_ns)!
			model << ModelTx{
				at_ns:      now_ns
				airtime_ms: air
			}
		} else {
			if _ := tr.record_tx(air, now_ns) {
				assert false
			} else {
				assert errors.code_of(err) == err_duty_cycle_exceeded
				errors.destroy_error(err)
			}
		}
		assert tr.remaining_airtime_ms(now_ns) == budget - oracle_used_ms(model, now_ns,
			window_ns)
	}
}

struct LawLoraMock {
mut:
	fport u8
	fcnt  u32
}

fn law_lora_status(self voidptr, mut ctx bctx.Context, dev DeviceRef) !SessionInfo {
	_ = self
	_ = ctx
	return new_session_info(dev.dev_addr, .active, 0, 0, 2_000_000_000, 'law-key')
}

fn law_lora_uplink(self voidptr, mut ctx bctx.Context, dev DeviceRef, fport u8, payload []u8, confirmed bool) !u32 {
	_ = self
	_ = ctx
	_ = dev
	_ = fport
	_ = payload
	_ = confirmed
	return 1
}

fn law_lora_recv(self voidptr, mut ctx bctx.Context, dev DeviceRef, max_payload int) !Reading {
	_ = ctx
	_ = dev
	_ = max_payload
	m := unsafe { &LawLoraMock(self) }
	pay := [u8(0x01)]
	defer {
		unsafe { pay.free() }
	}
	return new_reading(m.fport, m.fcnt, pay, 1700000000, 1000, -70, 10, false)
}

fn test_law_monotonic_fcnt_and_fport_oracle() ! {
	mut prng := LoraPrng{
		s: u64(0xbb67ae8584caa73b)
	}
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	mut mock := LawLoraMock{}
	mut client := new_client(ClientConfig{
		device:     DeviceRef{
			dev_eui:      1
			device_class: .class_a
		}
		duty_cycle: DutyCycleConfig{
			region:             .us915
			max_duty_cycle_ppm: 10_000
			window_ns:          u64(10_000_000_000)
			max_payload_bytes:  51
			max_airtime_ms:     100
			max_history:        16
		}
		clock:      clk_ref
	}, LorawanProviderRef{
		self:      &mock
		status_fn: law_lora_status
		uplink_fn: law_lora_uplink
		recv_fn:   law_lora_recv
		name:      'law-lora'
	})!
	defer {
		client.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut has_last := false
	mut last_fcnt := u32(0)
	for iter := 0; iter < 40; iter++ {
		fport := u8(prng.next() & 0xff)
		fcnt := u32(prng.next() % 30)
		mock.fport = fport
		mock.fcnt = fcnt
		if fport < min_app_fport || fport > max_app_fport {
			if _ := client.receive_reading(mut ctx) {
				assert false
			} else {
				assert errors.code_of(err) == err_invalid_fport
				errors.destroy_error(err)
			}
		} else if has_last && fcnt <= last_fcnt {
			if _ := client.receive_reading(mut ctx) {
				assert false
			} else {
				assert errors.code_of(err) == err_replay_detected
				errors.destroy_error(err)
			}
		} else {
			mut r := client.receive_reading(mut ctx)!
			r.destroy()
			last_fcnt = fcnt
			has_last = true
		}
	}
}
