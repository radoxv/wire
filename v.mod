Module {
	name: 'wire'
	description: 'Explicit-policy V protocol and transport adapter library: uniform framing/session/TLS policy, HTTP, schema-first RPC, messaging, MQTT 5, CoAP, BLE, Thread, Matter, LoRaWAN, Modbus, OPC UA, CAN/CAN FD/CANopen, DDS, mDNS/DNS-SD discovery, and NTP/PTP time synchronization'
	version: '0.2.0'
	license: 'MIT'
	author: 'Lukasz Radkiewicz'
	repo_url: 'https://github.com/radoxv/wire'
	repo_branch: 'main'
	dependencies: [
		'https://github.com/radoxv/base',
		'https://github.com/radoxv/memory',
		'https://github.com/radoxv/codec',
		'https://github.com/radoxv/tasks',
		'https://github.com/radoxv/embedded',
		'https://github.com/radoxv/flow',
		'https://github.com/radoxv/inspect',
		'https://github.com/radoxv/observe',
		'https://github.com/radoxv/security',
	]
}
