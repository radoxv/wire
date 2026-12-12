module opcua

import base.errors
import codec.schema

fn oracle_xorshift64(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

fn oracle_severity(code u32) StatusSeverity {
	bits := (code >> 30) & u32(3)
	if bits == 0 {
		return .good
	}
	if bits == 1 {
		return .uncertain
	}
	return .bad
}

fn test_law_status_severity_partition() {
	mut rng := u64(0xa5a5a5a55a5a5a5a)
	mut empty := []u8{}
	sv := schema.SchemaVersion{
		major: 1
	}
	for _ in 0 .. 80 {
		rng = oracle_xorshift64(rng)
		code := u32(rng & u64(0xffffffff))
		expected := oracle_severity(code)
		assert status_severity(code) == expected

		mut dv := new_data_value(code, 100, 200, empty, sv) or {
			errors.destroy_error(err)
			assert false
			DataValue{}
		}
		assert dv.severity() == expected
		assert dv.is_good() == (expected == .good)
		dv.destroy()
	}
}

struct OracleSubModel {
mut:
	has_seen bool
	last     u32
	missed   u64
}

fn (mut m OracleSubModel) step(seq u32) NotificationOrder {
	if !m.has_seen {
		m.has_seen = true
		m.last = seq
		return .in_order
	}
	expected := if m.last == u32(0xffffffff) { u32(1) } else { m.last + 1 }
	if seq == expected {
		m.last = seq
		return .in_order
	}
	if seq == m.last {
		return .duplicate_or_stale
	}
	dist := if seq > m.last {
		u64(seq - m.last)
	} else {
		u64(u32(0xffffffff) - m.last) + u64(seq)
	}
	if dist >= u64(0x80000000) {
		return .duplicate_or_stale
	}
	m.missed += dist - 1
	m.last = seq
	return .gap_detected
}

fn test_law_subscription_sequence_and_wraparound() {
	mut sub := Subscription{
		subscription_id:                1
		revised_publishing_interval_ms: 100
		revised_max_keep_alive_count:   3
		revised_lifetime_count:         9
		active:                         true
		initialized:                    true
	}
	defer {
		sub.destroy()
	}
	mut model := OracleSubModel{}

	// Wraparound boundary sequence: 0xFFFFFFFD -> 0xFFFFFFFE -> 0xFFFFFFFF -> 1 -> 2 -> 2 (dup) -> 5 (gap=2) -> 3 (stale)
	mut seqs := [
		u32(0xfffffffd),
		u32(0xfffffffe),
		u32(0xffffffff),
		u32(1),
		u32(2),
		u32(2),
		u32(5),
		u32(3),
		u32(0xffffffff),
		u32(8),
	]
	defer {
		unsafe { seqs.free() }
	}
	for s in seqs {
		got := sub.record_notification(s) or {
			errors.destroy_error(err)
			assert false
			NotificationOrder.unset
		}
		exp := model.step(s)
		assert got == exp
		assert sub.missed_count() == model.missed
	}
}
