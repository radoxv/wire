# Ownership, Lifetime (`-gc none`) & Error Atomicity — `radoxv/wire`

`radoxv/wire` compiles and runs under both default Boehm GC and `-gc none`,
and is designed and gated for **0 leaks** under Linux GCC ASan/LSan/UBSan
(`make lsan` and `make ext-probe`) and **0 diagnostics** under `vlint`
(`make lint`).

## 1. Ownership & Teardown Rules

- **Borrowed inputs & provider-returned owned constructors:** constructors,
  codecs, and client/server operations borrow caller-provided strings, slices,
  and config structs (including `wire.Endpoint` and `matter.Fabric`) for the
  duration of the call and deep-clone retained data via `clone_owned()` /
  `new_*` with explicit rollback (`mut ok := false; defer { if !ok { ... } }`)
  so callers may destroy inputs immediately after construction and rejected
  calls leak 0 bytes. External `*ProviderRef` / `*TransportRef` callbacks
  construct owned return values exclusively through public `new_*` constructors
  (`wire.new_frame`, `http.new_response`, `rpc.new_call_reply`,
  `mqtt.new_message`, `coap.new_response`, `matter.new_attribute_value`,
  `lorawan.new_session_info`, `lorawan.new_reading`, `opcua.new_data_value`,
  `can.new_frame`, `discovery.new_service`, `discovery.new_discovery_result`,
  `timesync.new_time_sample`) so teardown ownership is unambiguous across
  module boundaries.
- **Single owner & idempotent `destroy()`:** every heap-owning type releases
  owned strings, byte slices, nested records, mutexes, and lower-layer handles
  in reverse order, clears pointers/lengths, and sets `initialized = false`.
  Calling `destroy()` repeatedly or on a zero value or borrowed view
  (`owned == false`, e.g. `Request.header_at`, `RegisterMap.lookup`) is a safe
  no-op.
- **Borrowed provider & clock handles (`*Ref`):** `observe.ClockRef`,
  `wire.TransportProviderRef`, `http.HttpTransportRef`, `http.BodyReaderRef`,
  `rpc.RpcTransportRef`, `mqtt.MqttProviderRef`, `coap.CoapTransportRef`,
  `ble.BleProviderRef`, `threadmesh.ThreadProviderRef`,
  `matter.MatterProviderRef`, `lorawan.LorawanProviderRef`,
  `modbus.ModbusProviderRef`, `opcua.OpcuaProviderRef`, `can.CanProviderRef`,
  `discovery.DiscoveryProviderRef`, and `timesync.TimesyncProviderRef` do
  **not** own their backing `self voidptr`. Callers must keep backing objects
  alive until all adapters using them are destroyed. (`wire.messaging` and
  `wire.dds` are in-process bounded state machines with `is_durable() == false`.)
- **Bounded allocation before decode:** every wire decoder (`wire`, `http`,
  `coap`, `ble`, `modbus`, `can`, `mqtt`) validates header lengths and explicit
  `*Limits` ceilings **before** allocating any output buffer.

### Owning Types Requiring `destroy()` Under `-gc none`

| Module | Owning types |
| --- | --- |
| `wire` | `Endpoint`, `Frame`, `Connection` |
| `wire.http` | `Header`, `Request`, `Response`, `Client`, `Server` |
| `wire.rpc` | `MethodSpec`, `CallRequest`, `CallReply`, `Client`, `Server`, `Stream`, `StreamMessage` |
| `wire.messaging` | `Message`, `Broker`, `Publisher`, `Subscription`, `RendezvousRouter` |
| `wire.mqtt` | `Message`, `Subscription`, `SharedFilter`, `Client` |
| `wire.coap` | `CoapOption`, `Packet`, `Request`, `Response`, `ObserveHandle`, `Client` |
| `wire.ble` | `AdField`, `Service`, `Characteristic`, `Adapter` |
| `wire.threadmesh` | `DatasetRef`, `Network` |
| `wire.matter` | `Fabric`, `Cluster`, `AttributeSpec`, `AttributeValue`, `Node` |
| `wire.lorawan` | `SessionInfo`, `Reading`, `DutyCycleTracker`, `Client` |
| `wire.modbus` | `RegisterSpec`, `RegisterMap`, `RegisterValue`, `Client` |
| `wire.opcua` | `NodeRef`, `DataValue`, `Subscription`, `Client` |
| `wire.can` | `Frame`, `Bus` |
| `wire.dds` | `Topic`, `Sample`, `Participant`, `DataWriter`, `DataReader` |
| `wire.discovery` | `Service`, `DiscoveryResult`, `Resolver` |
| `wire.timesync` | `TimeSample`, `Synchronizer` |

`wire.TlsPolicy` borrows `trust_store_id` when built as a literal. Only
`clone_owned()` results own the string and must be destroyed. Do not destroy
a borrowed policy or multiple shallow copies of an owned policy.

### Pure Value Types (0 Heap Allocations)

`wire.FrameLimits`, `wire.TlsPolicy` (borrows `trust_store_id`),
`http.HttpLimits`, `messaging.RouterConfig`, `messaging.RouterNode` (borrows
`id`), `messaging.RouteTarget`, `messaging.RouteLease`,
`messaging.RebalanceStatus`, `mqtt.MqttLimits`, `mqtt.PublishSize`, `mqtt.PublishReceipt`,
`mqtt.InboundPacketHeader`, `coap.ObserveState`, `ble.Uuid`, `ble.Peripheral`,
`threadmesh.NodeInfo`, `lorawan.DeviceRef`, `can.BusStatus`, `can.NodeRef`,
`dds.Qos`, `timesync.ClockOffset`, `timesync.SyncStatus`, and all enum
discriminants allocate 0 bytes.

## 2. V 0.5.3 `-gc none` Safeguards

- All domain errors use `base.errors.new_literal(code, category, '...')` with
  disjoint codes in `130000..131599`. Release caught errors with
  `base.errors.destroy_error(err)` under `-gc none`.
- Fixed-size arrays (`[N]u8`) are avoided inside structs returned in `!R` or
  passed to `&T` methods (preventing V 0.5.3 `vlang/v#33658` heap promotion);
  identifiers such as BLE 48-bit addresses and 128-bit UUIDs use packed integer
  fields (`u64` / `(u64, u64)`).
- No `vlib/log`, `os.stat`, or `os.mmap_open` calls appear anywhere in the
  repository.

## 3. Error Atomicity Guarantees

- Every `*_into(..., mut dst []u8)` function validates all inputs and checks
  `dst.len` before mutating a single byte of `dst`.
- Rejected calls to `Connection.send`, `Request.with_header`, `Server.handle`,
  `Publisher.publish`, `Subscription.ack`/`nack`, `DutyCycleTracker.record_tx`,
  `Client.subscribe`, `DataWriter.write`, `Resolver.find` cache updates, and
  `Synchronizer.ingest_sample` leave live state completely unchanged.

## 4. Concurrency Contract

- Mutex-protected containers (`Connection`, `http.Client`, `http.Server`,
  `rpc.Server`, `messaging.Broker`, `messaging.RendezvousRouter`,
  `lorawan.DutyCycleTracker`, `dds.Participant`, `discovery.Resolver`,
  `timesync.Synchronizer`) synchronize concurrent calls while alive; callers
  must ensure no concurrent calls overlap `destroy()`.
- `rpc.Stream` delegates thread-safe bounded backpressure directly to
  `flow.Channel`.
- Pure codecs and immutable maps (`RegisterMap`, `Endpoint`, `Qos`) are safe
  for concurrent read-only use while alive.
- Zero background threads and zero global mutable state exist in the library.
