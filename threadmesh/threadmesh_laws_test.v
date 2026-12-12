module threadmesh

import base.errors
import inspect

struct ThreadPrng {
mut:
	s u64
}

fn (mut p ThreadPrng) next() u64 {
	p.s += u64(0x9e3779b97f4a7c15)
	mut z := p.s
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

fn test_law_channel_partition_and_zero_key_exposure() ! {
	seed_bytes := [u8(0x01), 0x02, 0x03, 0x04]
	defer {
		unsafe { seed_bytes.free() }
	}
	d := inspect.sha256_bytes(seed_bytes)
	for ch := u8(0); ch <= u8(30); ch++ {
		if ch >= min_channel && ch <= max_channel {
			mut ds := new_dataset_ref('ds-law', ch, 0x1234, 'MeshLaw', 1, d)!
			assert !ds.exposes_raw_key_material()
			ds.destroy()
		} else {
			if _ := new_dataset_ref('ds-law', ch, 0x1234, 'MeshLaw', 1, d) {
				assert false
			} else {
				assert errors.code_of(err) == err_invalid_dataset
				errors.destroy_error(err)
			}
		}
	}
}

fn test_law_node_info_freshness_monotonicity() {
	mut prng := ThreadPrng{
		s: u64(0x243f6a8885a308d3)
	}
	for iter := 0; iter < 40; iter++ {
		obs := u64(1_000_000) + (prng.next() % 1_000_000)
		max_age := u64(1) + (prng.next() % 500_000)
		info := NodeInfo{
			rloc16:           0x0800
			role:             .child
			partition_id:     1
			observed_mono_ns: obs
		}
		assert info.is_fresh(obs, max_age)
		assert info.is_fresh(obs + max_age, max_age)
		assert !info.is_fresh(obs + max_age + 1, max_age)
		assert !info.is_fresh(obs - 1, max_age)
	}
}
