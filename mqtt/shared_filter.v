// OASIS MQTT 5.0 §4.8.2 Shared Subscription filter parsing, validation, and
// $-prefix isolation matching for wire.mqtt.
module mqtt

import base.errors
import observe

const shared_filter_prefix_len = 7

// SharedFilter holds a parsed OASIS MQTT 5.0 §4.8.2 shared subscription filter
// ("$share/{share_name}/{topic_filter}"). Single owner; call destroy() under -gc none.
pub struct SharedFilter {
pub:
	raw          string
	share_name   string
	topic_filter string
mut:
	owned bool
}

fn has_shared_prefix_at(s string, offset int) bool {
	if offset < 0 || s.len - offset < shared_filter_prefix_len {
		return false
	}
	return s[offset] == `$` && s[offset + 1] == `s` && s[offset + 2] == `h`
		&& s[offset + 3] == `a` && s[offset + 4] == `r` && s[offset + 5] == `e`
		&& s[offset + 6] == `/`
}

// is_shared_filter reports whether filter begins with the exact OASIS §4.8.2 "$share/" prefix.
pub fn is_shared_filter(filter string) bool {
	return has_shared_prefix_at(filter, 0)
}

fn validate_plain_topic_filter_from(filter string, start int) ! {
	if start >= filter.len {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt topic filter must not be empty')
	}
	for i := start; i < filter.len; i++ {
		b := filter[i]
		if b == 0 {
			return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt topic filter contains nul')
		}
		if b == `#` {
			if i != filter.len - 1 || (i > start && filter[i - 1] != `/`) {
				return errors.new_literal(err_invalid_topic, .invalid_input, 'invalid multi-level wildcard # in mqtt filter')
			}
		} else if b == `+` {
			prev_ok := i == start || filter[i - 1] == `/`
			next_ok := i == filter.len - 1 || filter[i + 1] == `/`
			if !prev_ok || !next_ok {
				return errors.new_literal(err_invalid_topic, .invalid_input, 'invalid single-level wildcard + in mqtt filter')
			}
		}
	}
}

// validate_shared_filter_layout validates "$share/{ShareName}/{filter}" (caller already verified UTF-8 and max_bytes)
// and returns the byte index of the '/' separator between ShareName and the inner topic filter.
fn validate_shared_filter_layout(filter string) !int {
	if !is_shared_filter(filter) {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt shared filter must start with \$share/')
	}
	mut sep := -1
	for i := shared_filter_prefix_len; i < filter.len; i++ {
		b := filter[i]
		if b == `/` {
			sep = i
			break
		}
		if b == 0 || b == `+` || b == `#` {
			return errors.new_literal(err_invalid_topic, .invalid_input, 'invalid character in mqtt shared filter share_name')
		}
	}
	if sep <= shared_filter_prefix_len {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt shared filter requires non-empty share_name followed by /')
	}
	inner_start := sep + 1
	if inner_start >= filter.len {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt shared filter requires non-empty inner topic filter')
	}
	if has_shared_prefix_at(filter, inner_start) {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'nested \$share/ prefix forbidden in mqtt shared filter')
	}
	validate_plain_topic_filter_from(filter, inner_start)!
	return sep
}

// validate_shared_filter verifies an OASIS MQTT 5.0 §4.8.2 shared subscription filter without allocating.
pub fn validate_shared_filter(filter string, max_bytes int) ! {
	if max_bytes <= 0 || max_bytes > max_mqtt_topic_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid max_bytes for mqtt shared filter')
	}
	if filter == '' {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt shared filter must not be empty')
	}
	if filter.len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt shared filter exceeds max_bytes')
	}
	if !observe.is_valid_utf8(filter) {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt shared filter must be valid utf-8')
	}
	_ := validate_shared_filter_layout(filter)!
}

// parse_shared_filter parses and deep-clones a validated OASIS MQTT 5.0 §4.8.2 "$share/{ShareName}/{filter}".
// Call destroy() on the returned SharedFilter under -gc none.
pub fn parse_shared_filter(filter string, max_bytes int) !SharedFilter {
	if max_bytes <= 0 || max_bytes > max_mqtt_topic_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid max_bytes for mqtt shared filter')
	}
	if filter == '' {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt shared filter must not be empty')
	}
	if filter.len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'mqtt shared filter exceeds max_bytes')
	}
	if !observe.is_valid_utf8(filter) {
		return errors.new_literal(err_invalid_topic, .invalid_input, 'mqtt shared filter must be valid utf-8')
	}
	sep := validate_shared_filter_layout(filter)!
	return SharedFilter{
		raw:          clone_str(filter)
		share_name:   filter[shared_filter_prefix_len..sep]
		topic_filter: filter[sep + 1..]
		owned:        true
	}
}

// is_valid reports whether sf holds a live, validated shared subscription filter.
pub fn (sf &SharedFilter) is_valid() bool {
	return sf != unsafe { nil } && sf.owned && sf.share_name != '' && sf.topic_filter != ''
}

// matches_topic evaluates the inner topic filter of sf against topic using MQTT 5.0 §4.7 rules
// including §4.7.2 '$'-prefix isolation. Returns false fail-closed on uninitialized/destroyed sf
// or any invalid MQTT topic name (use topic_matches for detailed error codes).
pub fn (sf &SharedFilter) matches_topic(topic string) bool {
	if !sf.is_valid() {
		return false
	}
	validate_topic_name(topic, max_mqtt_topic_bytes) or {
		errors.destroy_error(err)
		return false
	}
	return topic_matches_from(sf.topic_filter, 0, topic)
}

// destroy releases owned SharedFilter strings idempotently under -gc none.
pub fn (mut sf SharedFilter) destroy() {
	if !sf.owned {
		return
	}
	sf.owned = false
	free_str_only(sf.raw)
	free_str_only(sf.share_name)
	free_str_only(sf.topic_filter)
	sf = SharedFilter{}
}
