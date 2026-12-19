# Behavioural Contract & Assurance — `radoxv/wire`

[DRIFT](https://github.com/rad-ox/drift) schema 0.3 contracts under
`.drift/contracts/wire-*.toml` are the sole authoritative behavioural contracts
for `radoxv/wire`. README and module specs explain, never override, approved
contracts.

## Contract Coverage (16 Contracts)

Each of the 16 modules has a dedicated contract bound via `bind.code`, with
`scope.indirect = "none"` and high-signal positive, negative, boundary,
protocol-law, security-boundary, and error-atomicity cases. The 169 cases
include nine proposed TLS cases across `wire-core.toml`, `wire-http.toml`,
`wire-rpc.toml`, `wire-mqtt.toml`, and `wire-coap.toml`, pending owner approval:

- `wire-core.toml` (`wire.v`)
- `wire-http.toml` (`http/*.v`)
- `wire-rpc.toml` (`rpc/*.v`)
- `wire-messaging.toml` (`messaging/*.v`)
- `wire-mqtt.toml` (`mqtt/*.v`)
- `wire-coap.toml` (`coap/*.v`)
- `wire-ble.toml` (`ble/*.v`)
- `wire-threadmesh.toml` (`threadmesh/*.v`)
- `wire-matter.toml` (`matter/*.v`)
- `wire-lorawan.toml` (`lorawan/*.v`)
- `wire-modbus.toml` (`modbus/*.v`)
- `wire-opcua.toml` (`opcua/*.v`)
- `wire-can.toml` (`can/*.v`)
- `wire-dds.toml` (`dds/*.v`)
- `wire-discovery.toml` (`discovery/*.v`)
- `wire-timesync.toml` (`timesync/*.v`)

## Assurance Semantics

- `error_code` observations record decimal numeric codes from the repository's
  disjoint range `130000..134999` (empty string on success), never fragile
  diagnostic text.
- Owner review and explicit `drift approve` are mandatory before release;
  agents never self-approve contracts.
- The terminal TLS case in `wire-core.toml` covers initial connect. Reconnect
  error propagation is covered separately by a native unit test.
- `verified` establishes scoped contract conformance; `killed` measures
  sensitivity to contract mutants, not implementation mutation coverage.
