# Mathematical Laws & Independent Oracles — `radoxv/wire`

Every module pairs unit/boundary tests with law and model-based suites
(`*_laws_test.v`) driven by pinned deterministic seeds and independent oracles
that never duplicate internal production predicates.

## 1. `wire` (Root — `net.protocols`)

- **Wire Frame Round-Trip & Tamper Rejection:** `decode_wire_frame(encode_wire_frame_into(f))`
  recovers exact `(kind, flags, sequence, payload)`; flipping any single byte
  in header or payload fails closed with `err_corrupt_frame` under CRC32C.
- **Endpoint Format/Parse Round-Trip & Error Atomicity:** valid parsed
  `Endpoint`s round-trip through `format_into` and reject userinfo, control
  bytes, and unsupported schemes; undersized `dst` leaves every byte untouched.

## 2. `wire.http`

- **Header Injection & Request Smuggling Immunity:** CR/LF/NUL bytes in names
  or values, duplicate `Content-Length`, and conflicting `Transfer-Encoding`
  are unconditionally rejected with state unchanged.
- **HTTPS Downgrade Prohibition & Idempotency Guard:** redirects from `https`
  to `http` always fail closed; non-idempotent methods (`POST`/`PATCH`) never
  retry under `.idempotent_only`.

## 3. `wire.rpc`

- **Schema Compatibility Law:** `codec.schema` directional checks reject
  incompatible request schema evolution fail-closed before handler dispatch.
- **Deadline Propagation & Stream Backpressure:** canceled or expired contexts
  fail before transport invocation; bounded `Stream` enforces exact capacity
  via `flow.Channel`.

## 4. `wire.messaging`

- **Message Conservation Law:** over randomized publish/receive/ack/nack/expire
  sequences against an independent model oracle,
  `acked + inflight + queued + dead_letter == unique_accepted_publishes`.
- **Idempotency Deduplication Invariant:** republishing an identical
  `idempotency_key` within the dedup window never duplicates queue depth.
- **Weighted Rendezvous Hashing (HRW) Exact & Statistical Laws:** pure-integer
  Q6.56 `-ln(U)` scores match an independent `math.log` oracle within `< 1 ULP`
  (`< 1e-12` relative error) with pinned cross-platform KAT vectors, fast
  lower-bound selection matches brute-force full scan bit-for-bit across equal,
  moderate, and extreme weight ratios, permutation order does not alter winners,
  removing a node moves zero keys belonging to surviving nodes, adding a node
  remaps keys exclusively onto the new node (`moved_fraction ≈ w_changed / sum(w)`
  vs modulo-hash `~(N-1)/N`), and unequal weights (`1:2:4:8`) satisfy
  chi-squared and exact binomial z-score proportionality bounds.
- **Epoch/Drain `.per_key_fifo` Transition Law:** over randomized concurrent
  publish/receive/ack/nack/rebalance traces against an independent model
  oracle, no two consumers ever hold an in-flight delivery for the same
  `(topic, partition_key)` and completed/redelivered sequences per key remain
  strictly monotonic across topology transitions.

## 5. `wire.mqtt`

- **MQTT 5.0 Variable Byte Integer Bijection:** for all values in
  `0..268_435_455`, `decode_vbi(encode_vbi_into(v)) == (v, n)` and non-canonical
  overlong encodings (trailing `0x00` continuation) are rejected.
- **MQTT 5.0 §3.3 PUBLISH Wire-Size Differential Law:** `publish_wire_size` and
  `validate_inbound_fixed_header` match an independent full MQTT 5.0 PUBLISH
  byte encoder byte-for-byte across QoS 0/1/2, all 8 §3.3.2.3 PUBLISH
  properties, Topic Alias (`T = 0` + 3-byte property), and VBI thresholds
  `127/128`, `16_383/16_384`, `2_097_151/2_097_152`, and `268_435_455`, with
  exact-fit `max_packet_size == N` accepted and `N - 1` rejected (`130406`).
- **MQTT 5.0 §4.7 & §4.8.2 Topic Matching, `$share/` Parsing & `$` Isolation Law:**
  independent level-by-level reference matcher confirms `+`/`#` semantics,
  validates `$share/{ShareName}/{filter}` syntax, and guarantees `#` and `+/...`
  (both standalone and inside `$share/`) never match `$`-prefixed system topics.

## 6. `wire.coap`

- **RFC 7252 Binary Codec Round-Trip:** header, TKL (`0..8`), delta-encoded
  options (including 13/14 extended deltas and lengths), and `0xFF` payload
  round-trip losslessly; malformed TKL `> 8`, version `!= 1`, reserved nibble
  `15`, or empty marker `0xFF` fail closed.
- **RFC 7641 §3.4 Observe Ordering Law:** 24-bit modular sequence ordering
  matches the exact RFC 7641 inequality across wraparound (`0xFFFFFF -> 0x000000`)
  and the fixed strictly-greater-than 128s (`128_000_000_000` ns) timestamp
  exception, kept distinct from representation `max_age_ns` freshness.

## 7. `wire.ble`

- **AD-Structure Parser Round-Trip & Boundary Check:** valid LTV advertisement
  records round-trip and always report `trusted == false`; truncated lengths or
  oversized payloads fail closed before allocation.
- **Address Privacy Invariant:** `.random_resolvable_private` and
  `.random_non_resolvable_private` peripherals always report
  `is_address_stable() == false`.

## 8. `wire.threadmesh`

- **Zero-Key-Exposure Invariant:** `DatasetRef.exposes_raw_key_material() == false`;
  only opaque identifiers and `key_digest` metadata cross the adapter boundary.
- **NodeInfo Freshness Monotonicity:** advancing monotonic time past
  `max_age_ns` monotonically flips `is_fresh` from `true` to `false`.

## 9. `wire.matter`

- **Fabric Isolation & ACL Dominance:** requests from a mismatched fabric or
  privilege below `attr.min_privilege` fail closed before provider invocation;
  writes to `writable == false` attributes always fail atomically.

## 10. `wire.lorawan`

- **Duty-Cycle Conservation Law:** over arbitrary monotonic TX timelines,
  cumulative airtime within `[now - window_ns, now]` never exceeds the exact
  integer ceiling `floor(window_ms * max_duty_cycle_ppm / 1_000_000)`; rejected
  transmissions leave tracked history unchanged.
- **Monotonic Frame-Counter Replay Law:** any received `fcnt <= last_fcnt` is
  rejected fail-closed; FPort `0` and `224..255` are rejected for application
  readings.

## 11. `wire.modbus`

- **CRC-16/Modbus Golden Vector & RTU Bit-Flip Law:** `crc16_modbus` matches
  standard poly `0xA001` vectors (`"123456789"` -> `0x4B37`); RTU frames
  round-trip and reject any single-bit corruption via CRC-16. TCP MBAP frames
  carry no CRC and enforce `protocol_id == 0`, exact length consistency, and
  transaction/unit ID correlation.
- **Word-Order & Linear Scaling Exactness:** `decode_register_value` matches
  an independent IEEE-754/endianness oracle for `u16`, `i16`, `u32`, `i32`,
  `f32` under both `.big_word` (ABCD) and `.little_word` (CDAB) word orders and
  rejects non-finite scaled results.

## 12. `wire.opcua`

- **StatusCode Severity Partition:** top 2 bits of every 32-bit OPC UA
  `StatusCode` deterministically map to `.good` (`0x00`), `.uncertain` (`0x40`),
  or `.bad` (`0x80`/`0xC0`), with `is_good() == (severity == .good)`.
- **Subscription Sequence Ordering Law:** `record_notification` classifies
  exact successor, duplicate/stale, and missed gap sequences against a monotonic
  reference model.

## 13. `wire.can`

- **ISO 11898-1 DLC Bijection:** for classic (`0..8`) and CAN FD
  (`0..8, 12, 16, 20, 24, 32, 48, 64`), `data_len_from_dlc(frame.dlc_code()) == frame.data.len`;
  invalid lengths (e.g. 9, 15, 65) and out-of-range 11-bit/29-bit IDs fail closed.
- **ISO 11898-1 Error State Partition:** `classify_bus_error_state(tx, rx)`
  partitions `(0..127 -> active, 128..255 -> passive, >=256 -> bus_off)`.

## 14. `wire.dds`

- **OMG DDS RxO Partial-Order Law:** `is_rxo_compatible(offered, requested)` is
  reflexive and transitive: compatible iff `offered.reliability >= requested.reliability`,
  `offered.durability >= requested.durability`, and
  `offered.deadline_ns <= requested.deadline_ns`.
- **Sample Conservation Law:** under `.keep_last`,
  `taken + buffered + lost_samples == total_written`.

## 15. `wire.discovery`

- **Unverified-Hint Invariant:** every discovered `Service` carries
  `trust == .unverified_hint` and `Resolver.authenticates_identity() == false`.
- **Monotonic TTL Eviction Law:** once monotonic time advances by
  `>= ttl_sec * 1e9`, `is_expired` is `true` and `evict_expired()` removes the
  entry deterministically.

## 16. `wire.timesync`

- **NTP/PTP 4-Timestamp Exactness Law:** for any valid `(t1, t2, t3, t4)` with
  `t4 >= t1`, `t3 >= t2`, and `(t4 - t1) >= (t3 - t2)`, `compute_offset`
  matches an independent exact integer oracle for
  `offset_ns = ((t2 - t1) + (t3 - t4)) / 2`, `rtt_ns = (t4 - t1) - (t3 - t2)`,
  and `uncertainty_ns = rtt_ns / 2 + root_dispersion_ns`; negative RTT or
  overflowing deltas fail closed.
- **Holdover Degradation Monotonicity:** advancing monotonic time without fresh
  samples transitions `.locked -> .holdover -> .degraded` strictly at
  configured thresholds.
