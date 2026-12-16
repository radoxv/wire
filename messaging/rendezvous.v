module messaging

import base.errors
import sync

// Additive disjoint error codes for Weighted Rendezvous Hashing and FIFO rebalance (130313..130319).
pub const err_buffer_too_small = 130313
pub const err_router_empty = 130314
pub const err_duplicate_node = 130315
pub const err_node_not_found = 130316
pub const err_rebalance_in_progress = 130317
pub const err_key_draining = 130318
pub const err_route_mismatch = 130319

// Domain-separation keys for HashVersion.siphash_2_4_v1 (immutable across topology epochs).
const hrw_v1_node_k0 = u64(0x243f6a8885a308d3)
const hrw_v1_node_k1 = u64(0x13198a2e03707344)
const hrw_v1_key_k0 = u64(0x452821e638d01377)
const hrw_v1_key_k1 = u64(0xbe5466cf34e90c6c)

// Pure-integer fixed-point constants for exact cross-platform -ln(U) in Q6.56 (0 libm / 0 floats).
const hrw_ln2_q64 = u64(0xb17217f7d1cf79ac)
const hrw_neg_ln_h0_q56 = u64(0x2d0df815ec45ade5)
const hrw_inv_3_q64 = u64(0x5555555555555555)
const hrw_inv_5_q64 = u64(0x3333333333333333)
const hrw_inv_6_q64 = u64(0x2aaaaaaaaaaaaaab)
const hrw_inv_7_q64 = u64(0x2492492492492492)
const hrw_inv_9_q64 = u64(0x1c71c71c71c71c72)
const hrw_inv_10_q64 = u64(0x199999999999999a)
const hrw_max_u64 = u64(18446744073709551615)

const hrw_inv69 = [
	u64(0x8000000000000000),
	u64(0x7e07e07e07e07e08),
	u64(0x7c1f07c1f07c1f08),
	u64(0x7a44c6afc2dd9ca8),
	u64(0x7878787878787878),
	u64(0x76b981dae6076b98),
	u64(0x7507507507507507),
	u64(0x73615a240e6c2b45),
	u64(0x71c71c71c71c71c7),
	u64(0x70381c0e070381c1),
	u64(0x6eb3e45306eb3e45),
	u64(0x6d3a06d3a06d3a07),
	u64(0x6bca1af286bca1af),
	u64(0x6a63bd81a98ef607),
	u64(0x6906906906906907),
	u64(0x67b23a5440cf6475),
	u64(0x6666666666666666),
	u64(0x6522c3f35ba78195),
	u64(0x63e7063e7063e706),
	u64(0x62b2e43dafcea68e),
	u64(0x6186186186186186),
	u64(0x6060606060606060),
	u64(0x5f417d05f417d05f),
	u64(0x5e293205e293205e),
	u64(0x5d1745d1745d1746),
	u64(0x5c0b81702e05c0b8),
	u64(0x5b05b05b05b05b06),
	u64(0x5a05a05a05a05a06),
	u64(0x590b21642c8590b2),
	u64(0x5816058160581606),
	u64(0x572620ae4c415c99),
	u64(0x563b48c20563b48c),
	u64(0x5555555555555555),
	u64(0x54741fab8be05474),
	u64(0x5397829cbc14e5e1),
	u64(0x52bf5a814afd6a05),
	u64(0x51eb851eb851eb85),
	u64(0x511be1958b67ebb9),
	u64(0x5050505050505050),
	u64(0x4f88b2f392a409f1),
	u64(0x4ec4ec4ec4ec4ec5),
	u64(0x4e04e04e04e04e05),
	u64(0x4d4873ecade304d5),
	u64(0x4c8f8d28ac42fd9c),
	u64(0x4bda12f684bda12f),
	u64(0x4b27ed3604b27ed3),
	u64(0x4a7904a7904a7905),
	u64(0x49cd42e2049cd42e),
	u64(0x4924924924924925),
	u64(0x487ede0487ede048),
	u64(0x47dc11f7047dc11f),
	u64(0x473c1ab68a0473c2),
	u64(0x469ee58469ee5847),
	u64(0x4604604604604604),
	u64(0x456c797dd49c3411),
	u64(0x44d72044d72044d7),
	u64(0x4444444444444444),
	u64(0x43b3d5af9a723f79),
	u64(0x4325c53ef368eb04),
	u64(0x429a0429a0429a04),
	u64(0x4210842108421084),
	u64(0x4189374bc6a7ef9e),
	u64(0x4104104104104104),
	u64(0x4081020408102041),
]!

const hrw_neg_ln_a_q64 = [
	u64(0xb17217f7d1cf79ac),
	u64(0xad7a02e1b24efd32),
	u64(0xa991713433c2b999),
	u64(0xa5b7eb7cb860fb89),
	u64(0xa1ecff97c91e267b),
	u64(0x9e304061b5fda919),
	u64(0x9a81456cec642e10),
	u64(0x96dfaabd86fa1647),
	u64(0x934b1089a6dc93c2),
	u64(0x8fc31afe30b2c6df),
	u64(0x8c47720791e53314),
	u64(0x88d7c11e3ad53cdc),
	u64(0x8573b71682a7d21b),
	u64(0x821b05f3b01d6774),
	u64(0x7ecd62bde92210bf),
	u64(0x7b8a855ad04f93fa),
	u64(0x785228689c9b3653),
	u64(0x7524091b7be9add8),
	u64(0x71ffe71d15532491),
	u64(0x6ee5846e038bec2e),
	u64(0x6bd4a5492337419d),
	u64(0x68cd100893e9e323),
	u64(0x65ce8d0c4d5ab73b),
	u64(0x62d8e6a22cb7d28f),
	u64(0x5febe8ef60546fb8),
	u64(0x5d0761db19eec585),
	u64(0x5a2b20fa71a8506a),
	u64(0x5756f77d657cbe9b),
	u64(0x548ab81ce28f5f38),
	u64(0x51c63709c7106c19),
	u64(0x4f0949dcccc60ed5),
	u64(0x4c53c7874d738ec3),
	u64(0x49a58844d36e49e1),
	u64(0x46fe658d69ae5377),
	u64(0x445e3a089f91ef79),
	u64(0x41c4e181356189ce),
	u64(0x3f3238d96766f2fb),
	u64(0x3ca61dffce202424),
	u64(0x3a206fe4cabcf6b0),
	u64(0x37a10e7077b15a1e),
	u64(0x3527da7915b3c6de),
	u64(0x32b4b5b9ee02fe45),
	u64(0x304782caa3478377),
	u64(0x2de02516ead57739),
	u64(0x2b7e80d6a87b63f7),
	u64(0x29227b06676ac1bd),
	u64(0x26cbf9602b202c5f),
	u64(0x247ae25493840349),
	u64(0x222f1d044fc8f7bc),
	u64(0x1fe89139dbd56595),
	u64(0x1da727638446a250),
	u64(0x1b6ac88dad5b1be0),
	u64(0x19335e5d594988ae),
	u64(0x1700d30aeac0e0f4),
	u64(0x14d3115d207eac5e),
	u64(0x12aa04a44717a48c),
	u64(0x108598b59e3a0689),
	u64(0x0e65b9e6eed965c3),
	u64(0x0c4a550a4fd9a19b),
	u64(0x0a33576a16f1f4c6),
	u64(0x0820aec4f3a22238),
	u64(0x0612494a3232afa3),
	u64(0x0408159624d611d2),
	u64(0x020202aeb11bce25),
]!

// HashVersion identifies the immutable deterministic hash and score algorithm
// used by RendezvousRouter. Zero value .unset fails closed.
pub enum HashVersion {
	unset
	siphash_2_4_v1
}

// RebalancePhase reports whether a weighted router topology is steady or draining
// prior-epoch owners before accepting a subsequent rebalance. Zero value .unset fails closed.
pub enum RebalancePhase {
	unset
	stable
	draining
}

// RouterConfig bounds node count, identifier/key lengths, tracked FIFO leases, and hash algorithm.
// Zero value RouterConfig{} fails closed.
pub struct RouterConfig {
pub:
	hash_version      HashVersion
	max_nodes         int
	max_node_id_bytes int
	max_key_bytes     int
	max_inflight_keys int
}

// validate rejects unset hash_version or non-positive limits fail-closed.
pub fn (c RouterConfig) validate() ! {
	if c.hash_version == .unset || c.max_nodes <= 0 || c.max_node_id_bytes <= 0
		|| c.max_key_bytes <= 0 || c.max_inflight_keys <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rendezvous router config')
	}
}

// RouterNode is a borrowed weighted target specification supplied to router constructors and rebalances.
// Zero weight or empty/control-byte identifiers fail closed.
pub struct RouterNode {
pub:
	id     string
	weight u32
}

// validate verifies RouterNode identifier safety, byte ceiling, and strictly positive weight.
pub fn (n RouterNode) validate(max_node_id_bytes int) ! {
	if max_node_id_bytes <= 0 || n.id == '' || n.weight == 0 || has_control_byte(n.id) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid router node id or weight')
	}
	if n.id.len > max_node_id_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'router node id exceeds max_node_id_bytes')
	}
}

// RouteTarget is a zero-allocation deterministic routing result at a specific topology epoch.
pub struct RouteTarget {
pub:
	node_index int
	epoch      u64
	weight     u32
}

// is_valid reports true iff node_index >= 0, epoch > 0, and weight > 0.
pub fn (t RouteTarget) is_valid() bool {
	return t.node_index >= 0 && t.epoch > 0 && t.weight > 0
}

// RouteLease is a zero-allocation epoch- and sequence-bound FIFO ownership token returned by acquire_key.
// Passing the exact RouteLease back to release_key prevents ABA release of a later lease in the same epoch.
pub struct RouteLease {
pub:
	lease_id   u64
	node_index int
	epoch      u64
	weight     u32
}

// is_valid reports true iff lease_id > 0, node_index >= 0, epoch > 0, and weight > 0.
pub fn (l RouteLease) is_valid() bool {
	return l.lease_id > 0 && l.node_index >= 0 && l.epoch > 0 && l.weight > 0
}

// RebalanceStatus is a lock-consistent snapshot of a router's or broker's topology epoch and drain state.
pub struct RebalanceStatus {
pub:
	enabled           bool
	epoch             u64
	prev_epoch        u64
	phase             RebalancePhase
	node_count        int
	total_weight      u64
	draining_inflight int
}

struct WeightedNode {
mut:
	id     string
	weight u32
	k0     u64
	k1     u64
}

struct KeyLease {
mut:
	lease_id u64
	key      string
	owner_id string
	epoch    u64
}

struct RendezvousRouterState {
mut:
	cfg           RouterConfig
	epoch         u64
	prev_epoch    u64
	next_lease_id u64
	phase         RebalancePhase
	nodes         []WeightedNode
	total_weight  u64
	inflight      []KeyLease
	mtx           &sync.Mutex = unsafe { nil }
}

// RendezvousRouter implements deterministic versioned Weighted Rendezvous Hashing (HRW)
// with an explicit epoch/drain FIFO ownership fence preventing concurrent dual-owner
// key delivery during rebalance. Single owner; call destroy() idempotently under -gc none.
pub struct RendezvousRouter {
mut:
	state       &RendezvousRouterState = unsafe { nil }
	initialized bool
}

@[inline]
fn hrw_mul64_wide(a u64, b u64) (u64, u64) {
	a_lo := a & u64(0xffffffff)
	a_hi := a >> 32
	b_lo := b & u64(0xffffffff)
	b_hi := b >> 32
	p0 := a_lo * b_lo
	p1 := a_lo * b_hi
	p2 := a_hi * b_lo
	p3 := a_hi * b_hi
	mid := (p0 >> 32) + (p1 & u64(0xffffffff)) + (p2 & u64(0xffffffff))
	hi := p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32)
	lo := (mid << 32) | (p0 & u64(0xffffffff))
	return hi, lo
}

@[inline]
fn hrw_mul64_hi(a u64, b u64) u64 {
	hi, _ := hrw_mul64_wide(a, b)
	return hi
}

@[inline]
fn hrw_clz64(x u64) u64 {
	mut v := x
	mut n := u64(0)
	if (v & u64(0xffffffff00000000)) == 0 {
		n += 32
		v <<= 32
	}
	if (v & u64(0xffff000000000000)) == 0 {
		n += 16
		v <<= 16
	}
	if (v & u64(0xff00000000000000)) == 0 {
		n += 8
		v <<= 8
	}
	if (v & u64(0xf000000000000000)) == 0 {
		n += 4
		v <<= 4
	}
	if (v & u64(0xc000000000000000)) == 0 {
		n += 2
		v <<= 2
	}
	if (v & u64(0x8000000000000000)) == 0 {
		n += 1
	}
	return n
}

// hrw_neg_ln_q56 computes -ln(h / 2^64) in Q6.56 fixed-point (< 1 ULP max error,
// 0 floats, 0 libm dependencies) so routing scores are bit-identical across Linux and Windows.
fn hrw_neg_ln_q56(h u64) u64 {
	if h == 0 {
		return hrw_neg_ln_h0_q56
	}
	if h >= u64(0xfe00000000000000) {
		t := u64(0) - h
		t2 := hrw_mul64_hi(t, t)
		t3 := hrw_mul64_hi(t2, t)
		t4 := hrw_mul64_hi(t2, t2)
		t5 := hrw_mul64_hi(t4, t)
		t6 := hrw_mul64_hi(t4, t2)
		t7 := hrw_mul64_hi(t4, t3)
		t8 := hrw_mul64_hi(t4, t4)
		s_q64 := t + (t2 >> 1) + hrw_mul64_hi(t3, hrw_inv_3_q64) + (t4 >> 2) +
			hrw_mul64_hi(t5, hrw_inv_5_q64) + hrw_mul64_hi(t6, hrw_inv_6_q64) +
			hrw_mul64_hi(t7, hrw_inv_7_q64) + (t8 >> 3)
		res := (s_q64 + u64(128)) >> 8
		return if res > 0 { res } else { u64(1) }
	}
	z := hrw_clz64(h)
	m := h << z
	idx := int((m >> 57) & u64(0x3f))
	rem := m - (u64(64 + idx) << 57)
	d := hrw_mul64_hi(rem << 7, hrw_inv69[idx]) >> 5
	d2 := hrw_mul64_hi(d, d)
	d3 := hrw_mul64_hi(d2, d)
	d4 := hrw_mul64_hi(d2, d2)
	d5 := hrw_mul64_hi(d4, d)
	d6 := hrw_mul64_hi(d4, d2)
	d7 := hrw_mul64_hi(d4, d3)
	d8 := hrw_mul64_hi(d4, d4)
	d9 := hrw_mul64_hi(d8, d)
	d10 := hrw_mul64_hi(d8, d2)
	pos := d + hrw_mul64_hi(d3, hrw_inv_3_q64) + hrw_mul64_hi(d5, hrw_inv_5_q64) +
		hrw_mul64_hi(d7, hrw_inv_7_q64) + hrw_mul64_hi(d9, hrw_inv_9_q64)
	neg := (d2 >> 1) + (d4 >> 2) + hrw_mul64_hi(d6, hrw_inv_6_q64) + (d8 >> 3) +
		hrw_mul64_hi(d10, hrw_inv_10_q64)
	frac_q64 := hrw_neg_ln_a_q64[idx] - (pos - neg)
	mut hi, lo := hrw_mul64_wide(z, hrw_ln2_q64)
	lo2 := lo + frac_q64
	if lo2 < lo {
		hi++
	}
	lo3 := lo2 + u64(128)
	if lo3 < lo2 {
		hi++
	}
	val := (hi << 56) | (lo3 >> 8)
	return if val > 0 { val } else { u64(1) }
}

@[inline]
fn hrw_rotl64(x u64, b u32) u64 {
	return (x << b) | (x >> (64 - b))
}

@[inline]
fn hrw_sipround(v0 u64, v1 u64, v2 u64, v3 u64) (u64, u64, u64, u64) {
	mut a := v0 + v1
	mut b := hrw_rotl64(v1, 13) ^ a
	a = hrw_rotl64(a, 32)
	mut c := v2 + v3
	mut d := hrw_rotl64(v3, 16) ^ c
	a += d
	d = hrw_rotl64(d, 21) ^ a
	c += b
	b = hrw_rotl64(b, 17) ^ c
	c = hrw_rotl64(c, 32)
	return a, b, c, d
}

// hrw_siphash24_128 implements standard Aumasson-Bernstein SipHash-2-4 with 128-bit output.
fn hrw_siphash24_128(k0 u64, k1 u64, s string) (u64, u64) {
	mut v0 := k0 ^ u64(0x736f6d6570736575)
	mut v1 := k1 ^ u64(0x646f72616e646f6d) ^ u64(0xee)
	mut v2 := k0 ^ u64(0x6c7967656e657261)
	mut v3 := k1 ^ u64(0x7465646279746573)
	n := s.len
	full := n & ~7
	mut i := 0
	for i < full {
		m := u64(s[i]) | (u64(s[i + 1]) << 8) | (u64(s[i + 2]) << 16) | (u64(s[i + 3]) << 24) |
			(u64(s[i + 4]) << 32) | (u64(s[i + 5]) << 40) | (u64(s[i + 6]) << 48) |
			(u64(s[i + 7]) << 56)
		v3 ^= m
		v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
		v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
		v0 ^= m
		i += 8
	}
	mut b := u64(n & 0xff) << 56
	rem := n - full
	if rem >= 7 {
		b |= u64(s[full + 6]) << 48
	}
	if rem >= 6 {
		b |= u64(s[full + 5]) << 40
	}
	if rem >= 5 {
		b |= u64(s[full + 4]) << 32
	}
	if rem >= 4 {
		b |= u64(s[full + 3]) << 24
	}
	if rem >= 3 {
		b |= u64(s[full + 2]) << 16
	}
	if rem >= 2 {
		b |= u64(s[full + 1]) << 8
	}
	if rem >= 1 {
		b |= u64(s[full])
	}
	v3 ^= b
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	v0 ^= b
	v2 ^= u64(0xee)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	h0 := v0 ^ v1 ^ v2 ^ v3
	v1 ^= u64(0xdd)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	v0, v1, v2, v3 = hrw_sipround(v0, v1, v2, v3)
	h1 := v0 ^ v1 ^ v2 ^ v3
	return h0, h1
}

@[inline]
fn hrw_wymix_pair(k0 u64, k1 u64, n0 u64, n1 u64) u64 {
	hi1, lo1 := hrw_mul64_wide((k0 ^ n0) + u64(0x9e3779b97f4a7c15), (k1 ^ n1) +
		u64(0xbf58476d1ce4e5b9))
	hi2, lo2 := hrw_mul64_wide(lo1 ^ k1 ^ n0, (hi1 ^ k0 ^ n1) + u64(0x94d049bb133111eb))
	return hi2 ^ lo2
}

@[inline]
fn hrw_ratio_strictly_worse(cand_l u64, cand_w u32, best_l u64, best_w u32) bool {
	if cand_w <= best_w && cand_l > best_l {
		return true
	}
	chi, clo := hrw_mul64_wide(cand_l, u64(best_w))
	bhi, blo := hrw_mul64_wide(best_l, u64(cand_w))
	if chi != bhi {
		return chi > bhi
	}
	return clo > blo
}

@[inline]
fn hrw_score_is_better(cand_l u64, cand_w u32, cand_id string, best_l u64, best_w u32, best_id string) bool {
	chi, clo := hrw_mul64_wide(cand_l, u64(best_w))
	bhi, blo := hrw_mul64_wide(best_l, u64(cand_w))
	if chi != bhi {
		return chi < bhi
	}
	if clo != blo {
		return clo < blo
	}
	return cand_id < best_id
}

fn hrw_prehash_node(hv HashVersion, id string) (u64, u64) {
	_ = hv
	return hrw_siphash24_128(hrw_v1_node_k0, hrw_v1_node_k1, id)
}

// hrw_select_node selects the unique weighted HRW winner by minimizing -ln(U(key, node)) / weight
// with exact 128-bit cross-multiplication and lexicographical tie-breaking on node.id.
// Uses the exact monotone lower bound (1 - U) <= -ln(U) to skip losing candidates without changing any bit.
fn hrw_select_node(nodes []WeightedNode, hv HashVersion, key string) int {
	_ = hv
	kh0, kh1 := hrw_siphash24_128(hrw_v1_key_k0, hrw_v1_key_k1, key)
	mut best_idx := 0
	mut best_l := u64(0)
	mut best_w := u32(0)
	mut best_id := ''
	for i, nd in nodes {
		h := hrw_wymix_pair(kh0, kh1, nd.k0, nd.k1)
		if i > 0 && h != 0 {
			t_q56 := (u64(0) - h) >> 8
			if t_q56 > 2 && hrw_ratio_strictly_worse(t_q56 - 2, nd.weight, best_l, best_w) {
				continue
			}
		}
		l := hrw_neg_ln_q56(h)
		if i == 0 || hrw_score_is_better(l, nd.weight, nd.id, best_l, best_w, best_id) {
			best_idx = i
			best_l = l
			best_w = nd.weight
			best_id = nd.id
		}
	}
	return best_idx
}

fn make_weighted_node(hv HashVersion, id string, weight u32) WeightedNode {
	k0, k1 := hrw_prehash_node(hv, id)
	return WeightedNode{
		id:     clone_str(id)
		weight: weight
		k0:     k0
		k1:     k1
	}
}

fn clone_weighted_node(n WeightedNode) WeightedNode {
	return WeightedNode{
		id:     clone_str(n.id)
		weight: n.weight
		k0:     n.k0
		k1:     n.k1
	}
}

fn free_weighted_nodes(mut nodes []WeightedNode) {
	for i := 0; i < nodes.len; i++ {
		free_str_only(nodes[i].id)
		nodes[i].id = ''
	}
	if nodes.cap > 0 {
		unsafe { nodes.free() }
	}
	nodes = []WeightedNode{}
}

fn free_key_lease(mut lease KeyLease) {
	free_str_only(lease.key)
	free_str_only(lease.owner_id)
	lease = KeyLease{}
}

fn validate_and_build_weighted_nodes(cfg RouterConfig, nodes []RouterNode) !([]WeightedNode, u64) {
	if nodes.len == 0 {
		return errors.new_literal(err_router_empty, .invalid_input, 'router topology must contain at least one node')
	}
	if nodes.len > cfg.max_nodes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'router node count exceeds max_nodes')
	}
	mut total_w := u64(0)
	for i := 0; i < nodes.len; i++ {
		nodes[i].validate(cfg.max_node_id_bytes)!
		for j := 0; j < i; j++ {
			if nodes[j].id == nodes[i].id {
				return errors.new_literal(err_duplicate_node, .conflict, 'duplicate router node id')
			}
		}
		if u64(nodes[i].weight) > hrw_max_u64 - total_w {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'total router weight overflow')
		}
		total_w += u64(nodes[i].weight)
	}
	mut out := []WeightedNode{cap: nodes.len}
	unsafe { out.flags.set(.noslices) }
	for n in nodes {
		out << make_weighted_node(cfg.hash_version, n.id, n.weight)
	}
	return out, total_w
}

fn validate_router_key(key string, max_key_bytes int) ! {
	if key == '' || has_control_byte(key) {
		return errors.new_literal(err_invalid_message, .invalid_input, 'invalid routing key')
	}
	if key.len > max_key_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'routing key exceeds max_key_bytes')
	}
}

fn validate_consumer_id(consumer_id string, max_node_id_bytes int) ! {
	if consumer_id == '' || has_control_byte(consumer_id) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid consumer_id')
	}
	if consumer_id.len > max_node_id_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'consumer_id exceeds max_node_id_bytes')
	}
}

fn find_weighted_node_idx(nodes []WeightedNode, id string) int {
	for i := 0; i < nodes.len; i++ {
		if nodes[i].id == id {
			return i
		}
	}
	return -1
}

fn find_key_lease_idx(leases []KeyLease, key string) int {
	for i := 0; i < leases.len; i++ {
		if leases[i].key == key {
			return i
		}
	}
	return -1
}

fn count_draining_leases(nodes []WeightedNode, hv HashVersion, leases []KeyLease) int {
	if nodes.len == 0 {
		return 0
	}
	mut draining := 0
	for l in leases {
		target_idx := hrw_select_node(nodes, hv, l.key)
		if nodes[target_idx].id != l.owner_id {
			draining++
		}
	}
	return draining
}

fn router_status_locked(st &RendezvousRouterState) RebalanceStatus {
	draining := count_draining_leases(st.nodes, st.cfg.hash_version, st.inflight)
	return RebalanceStatus{
		enabled:           true
		epoch:             st.epoch
		prev_epoch:        st.prev_epoch
		phase:             st.phase
		node_count:        st.nodes.len
		total_weight:      st.total_weight
		draining_inflight: draining
	}
}

fn apply_router_transition_locked(mut st RendezvousRouterState, mut next_nodes []WeightedNode, next_total_w u64) !RebalanceStatus {
	if st.phase == .draining {
		free_weighted_nodes(mut next_nodes)
		return errors.new_literal(err_rebalance_in_progress, .conflict, 'rebalance already draining prior epoch')
	}
	if st.epoch == hrw_max_u64 {
		free_weighted_nodes(mut next_nodes)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'router epoch overflow')
	}
	draining := count_draining_leases(next_nodes, st.cfg.hash_version, st.inflight)
	old_epoch := st.epoch
	st.epoch++
	st.total_weight = next_total_w
	free_weighted_nodes(mut st.nodes)
	st.nodes = next_nodes
	if draining > 0 {
		st.prev_epoch = old_epoch
		st.phase = .draining
	} else {
		st.prev_epoch = 0
		st.phase = .stable
	}
	return RebalanceStatus{
		enabled:           true
		epoch:             st.epoch
		prev_epoch:        st.prev_epoch
		phase:             st.phase
		node_count:        st.nodes.len
		total_weight:      st.total_weight
		draining_inflight: draining
	}
}

// new_rendezvous_router validates cfg and initial_nodes and constructs a bounded RendezvousRouter
// starting at epoch 1 in RebalancePhase.stable.
pub fn new_rendezvous_router(cfg RouterConfig, initial_nodes []RouterNode) !RendezvousRouter {
	cfg.validate()!
	nodes, total_w := validate_and_build_weighted_nodes(cfg, initial_nodes)!
	mut mtx := &sync.Mutex{}
	mtx.init()
	mut inflight := []KeyLease{cap: cfg.max_inflight_keys}
	unsafe { inflight.flags.set(.noslices) }
	state := &RendezvousRouterState{
		cfg:           cfg
		epoch:         1
		prev_epoch:    0
		next_lease_id: 0
		phase:         .stable
		nodes:         nodes
		total_weight:  total_w
		inflight:      inflight
		mtx:           mtx
	}
	return RendezvousRouter{
		state:       state
		initialized: true
	}
}

// route deterministically selects the weighted HRW target for key with zero heap allocations.
pub fn (mut r RendezvousRouter) route(key string) !RouteTarget {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	validate_router_key(key, r.state.cfg.max_key_bytes)!
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.state.nodes.len == 0 {
		return errors.new_literal(err_router_empty, .unavailable, 'rendezvous router has no nodes')
	}
	idx := hrw_select_node(r.state.nodes, r.state.cfg.hash_version, key)
	return RouteTarget{
		node_index: idx
		epoch:      r.state.epoch
		weight:     r.state.nodes[idx].weight
	}
}

// route_into writes the winning weighted HRW node identifier for key into dst atomically.
// Fails closed with err_buffer_too_small leaving dst untouched when dst.len is insufficient.
pub fn (mut r RendezvousRouter) route_into(key string, mut dst []u8) !int {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	validate_router_key(key, r.state.cfg.max_key_bytes)!
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.state.nodes.len == 0 {
		return errors.new_literal(err_router_empty, .unavailable, 'rendezvous router has no nodes')
	}
	idx := hrw_select_node(r.state.nodes, r.state.cfg.hash_version, key)
	id := r.state.nodes[idx].id
	if dst.len < id.len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for node id')
	}
	for i := 0; i < id.len; i++ {
		dst[i] = id[i]
	}
	return id.len
}

// node_id_into copies the index-th active node identifier into dst iff expected_epoch matches
// the router's current topology epoch, preventing stale index resolution across rebalances.
// Fails closed without mutating dst on epoch mismatch (err_stale_receipt), bad index, or small dst.
pub fn (mut r RendezvousRouter) node_id_into(expected_epoch u64, index int, mut dst []u8) !int {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	if expected_epoch == 0 {
		return errors.new_literal(err_invalid_message, .invalid_input, 'invalid expected epoch')
	}
	if index < 0 {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'router node index out of bounds')
	}
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.state.epoch != expected_epoch {
		return errors.new_literal(err_stale_receipt, .conflict, 'stale router epoch for node_index')
	}
	if index >= r.state.nodes.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'router node index out of bounds')
	}
	id := r.state.nodes[index].id
	if dst.len < id.len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for node id')
	}
	for i := 0; i < id.len; i++ {
		dst[i] = id[i]
	}
	return id.len
}

// node_weight returns the configured positive weight of node_id under lock, or err_node_not_found.
pub fn (mut r RendezvousRouter) node_weight(node_id string) !u64 {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	validate_consumer_id(node_id, r.state.cfg.max_node_id_bytes)!
	r.state.mtx.lock()
	idx := find_weighted_node_idx(r.state.nodes, node_id)
	if idx < 0 {
		r.state.mtx.unlock()
		return errors.new_literal(err_node_not_found, .not_found, 'router node not found')
	}
	w := u64(r.state.nodes[idx].weight)
	r.state.mtx.unlock()
	return w
}

// begin_rebalance atomically installs next_nodes at epoch + 1 without hashing epoch into scores.
// Enters RebalancePhase.draining when any active in-flight key lease belongs to a superseded owner;
// rejects overlapping rebalances with err_rebalance_in_progress while draining.
pub fn (mut r RendezvousRouter) begin_rebalance(next_nodes []RouterNode) !RebalanceStatus {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	mut built, total_w := validate_and_build_weighted_nodes(r.state.cfg, next_nodes)!
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	return apply_router_transition_locked(mut r.state, mut built, total_w)
}

// add_node atomically adds a weighted node and advances the router epoch with minimal key disruption.
pub fn (mut r RendezvousRouter) add_node(node RouterNode) !RebalanceStatus {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	node.validate(r.state.cfg.max_node_id_bytes)!
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.state.phase == .draining {
		return errors.new_literal(err_rebalance_in_progress, .conflict, 'rebalance already draining prior epoch')
	}
	if r.state.nodes.len >= r.state.cfg.max_nodes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'router node count exceeds max_nodes')
	}
	if find_weighted_node_idx(r.state.nodes, node.id) >= 0 {
		return errors.new_literal(err_duplicate_node, .conflict, 'duplicate router node id')
	}
	if u64(node.weight) > hrw_max_u64 - r.state.total_weight {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'total router weight overflow')
	}
	next_total_w := r.state.total_weight + u64(node.weight)
	mut next := []WeightedNode{cap: r.state.nodes.len + 1}
	unsafe { next.flags.set(.noslices) }
	for existing in r.state.nodes {
		next << clone_weighted_node(existing)
	}
	next << make_weighted_node(r.state.cfg.hash_version, node.id, node.weight)
	return apply_router_transition_locked(mut r.state, mut next, next_total_w)
}

// remove_node atomically removes node_id and advances the router epoch while preserving all surviving owners.
// Fails closed with err_router_empty if removing the final remaining node.
pub fn (mut r RendezvousRouter) remove_node(node_id string) !RebalanceStatus {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	validate_consumer_id(node_id, r.state.cfg.max_node_id_bytes)!
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.state.phase == .draining {
		return errors.new_literal(err_rebalance_in_progress, .conflict, 'rebalance already draining prior epoch')
	}
	rem_idx := find_weighted_node_idx(r.state.nodes, node_id)
	if rem_idx < 0 {
		return errors.new_literal(err_node_not_found, .not_found, 'router node not found')
	}
	if r.state.nodes.len <= 1 {
		return errors.new_literal(err_router_empty, .conflict, 'cannot remove last remaining router node')
	}
	next_total_w := r.state.total_weight - u64(r.state.nodes[rem_idx].weight)
	mut next := []WeightedNode{cap: r.state.nodes.len - 1}
	unsafe { next.flags.set(.noslices) }
	for i := 0; i < r.state.nodes.len; i++ {
		if i != rem_idx {
			next << clone_weighted_node(r.state.nodes[i])
		}
	}
	return apply_router_transition_locked(mut r.state, mut next, next_total_w)
}

// set_weight atomically updates node_id's positive weight and advances the router epoch.
pub fn (mut r RendezvousRouter) set_weight(node_id string, weight u32) !RebalanceStatus {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	validate_consumer_id(node_id, r.state.cfg.max_node_id_bytes)!
	if weight == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'router node weight must be positive')
	}
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.state.phase == .draining {
		return errors.new_literal(err_rebalance_in_progress, .conflict, 'rebalance already draining prior epoch')
	}
	upd_idx := find_weighted_node_idx(r.state.nodes, node_id)
	if upd_idx < 0 {
		return errors.new_literal(err_node_not_found, .not_found, 'router node not found')
	}
	base_w := r.state.total_weight - u64(r.state.nodes[upd_idx].weight)
	if u64(weight) > hrw_max_u64 - base_w {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'total router weight overflow')
	}
	next_total_w := base_w + u64(weight)
	mut next := []WeightedNode{cap: r.state.nodes.len}
	unsafe { next.flags.set(.noslices) }
	for i := 0; i < r.state.nodes.len; i++ {
		mut cloned := clone_weighted_node(r.state.nodes[i])
		if i == upd_idx {
			cloned.weight = weight
		}
		next << cloned
	}
	return apply_router_transition_locked(mut r.state, mut next, next_total_w)
}

// acquire_key grants an exclusive per-key FIFO ownership lease to consumer_id iff consumer_id
// is the current target HRW owner and no prior owner holds an undrained lease for key.
pub fn (mut r RendezvousRouter) acquire_key(key string, consumer_id string) !RouteLease {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	validate_router_key(key, r.state.cfg.max_key_bytes)!
	validate_consumer_id(consumer_id, r.state.cfg.max_node_id_bytes)!
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	if r.state.nodes.len == 0 {
		return errors.new_literal(err_router_empty, .unavailable, 'rendezvous router has no nodes')
	}
	target_idx := hrw_select_node(r.state.nodes, r.state.cfg.hash_version, key)
	if r.state.nodes[target_idx].id != consumer_id {
		return errors.new_literal(err_route_mismatch, .conflict, 'consumer_id is not current target owner for key')
	}
	existing := find_key_lease_idx(r.state.inflight, key)
	if existing >= 0 {
		if r.state.inflight[existing].owner_id != consumer_id {
			return errors.new_literal(err_key_draining, .conflict, 'key still draining on prior-epoch owner')
		}
		return errors.new_literal(err_inflight_full, .unavailable, 'key already has an active per-key FIFO lease')
	}
	if r.state.inflight.len >= r.state.cfg.max_inflight_keys {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_inflight_keys limit exceeded')
	}
	if r.state.next_lease_id == hrw_max_u64 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'router lease_id overflow')
	}
	r.state.next_lease_id++
	lid := r.state.next_lease_id
	r.state.inflight << KeyLease{
		lease_id: lid
		key:      clone_str(key)
		owner_id: clone_str(consumer_id)
		epoch:    r.state.epoch
	}
	return RouteLease{
		lease_id:   lid
		node_index: target_idx
		epoch:      r.state.epoch
		weight:     r.state.nodes[target_idx].weight
	}
}

// release_key releases an exact (key, consumer_id, lease) ownership token and automatically
// completes an active RebalancePhase.draining transition once all superseded-owner leases drain.
// Matching both lease.lease_id and lease.epoch prevents ABA release of a re-acquired lease.
pub fn (mut r RendezvousRouter) release_key(key string, consumer_id string, lease RouteLease) ! {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	validate_router_key(key, r.state.cfg.max_key_bytes)!
	validate_consumer_id(consumer_id, r.state.cfg.max_node_id_bytes)!
	if !lease.is_valid() {
		return errors.new_literal(err_invalid_message, .invalid_input, 'invalid route lease')
	}
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	idx := find_key_lease_idx(r.state.inflight, key)
	if idx < 0 {
		return errors.new_literal(err_unknown_delivery, .not_found, 'unknown key lease')
	}
	if r.state.inflight[idx].owner_id != consumer_id
		|| r.state.inflight[idx].epoch != lease.epoch
		|| r.state.inflight[idx].lease_id != lease.lease_id {
		return errors.new_literal(err_stale_receipt, .conflict, 'stale or mismatched key lease')
	}
	free_key_lease(mut r.state.inflight[idx])
	r.state.inflight.delete(idx)
	if r.state.phase == .draining {
		if count_draining_leases(r.state.nodes, r.state.cfg.hash_version, r.state.inflight) == 0 {
			r.state.prev_epoch = 0
			r.state.phase = .stable
		}
	}
}

// revoke_consumer_leases forcibly revokes all active leases held by a failed or evicted consumer_id
// and completes an active RebalancePhase.draining transition if no migrating leases remain.
// Returns the number of revoked leases.
pub fn (mut r RendezvousRouter) revoke_consumer_leases(consumer_id string) !int {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rendezvous router')
	}
	validate_consumer_id(consumer_id, r.state.cfg.max_node_id_bytes)!
	r.state.mtx.lock()
	defer {
		r.state.mtx.unlock()
	}
	mut revoked := 0
	for i := r.state.inflight.len - 1; i >= 0; i-- {
		if r.state.inflight[i].owner_id == consumer_id {
			free_key_lease(mut r.state.inflight[i])
			r.state.inflight.delete(i)
			revoked++
		}
	}
	if revoked > 0 && r.state.phase == .draining {
		if count_draining_leases(r.state.nodes, r.state.cfg.hash_version, r.state.inflight) == 0 {
			r.state.prev_epoch = 0
			r.state.phase = .stable
		}
	}
	return revoked
}

// status returns a lock-consistent RebalanceStatus snapshot.
pub fn (mut r RendezvousRouter) status() RebalanceStatus {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return RebalanceStatus{}
	}
	r.state.mtx.lock()
	st := router_status_locked(r.state)
	r.state.mtx.unlock()
	return st
}

// inflight_count returns the current count of active per-key FIFO leases under lock.
pub fn (mut r RendezvousRouter) inflight_count() int {
	if !r.initialized || r.state == unsafe { nil } || r.state.mtx == unsafe { nil } {
		return 0
	}
	r.state.mtx.lock()
	n := r.state.inflight.len
	r.state.mtx.unlock()
	return n
}

// destroy releases all RendezvousRouter storage and mutex idempotently under -gc none.
pub fn (mut r RendezvousRouter) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	if r.state != unsafe { nil } {
		free_weighted_nodes(mut r.state.nodes)
		for i := 0; i < r.state.inflight.len; i++ {
			free_key_lease(mut r.state.inflight[i])
		}
		if r.state.inflight.cap > 0 {
			unsafe { r.state.inflight.free() }
		}
		if r.state.mtx != unsafe { nil } {
			r.state.mtx.destroy()
			unsafe { free(r.state.mtx) }
			r.state.mtx = unsafe { nil }
		}
		unsafe { free(r.state) }
	}
	r = RendezvousRouter{}
}
