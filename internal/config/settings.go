package config

import "strings"

// secretOptions contain private keys or name their files, and Nebula needs them. It quotes
// their values only as a whole, so the filter for the output is enough for them.
var secretOptions = []string{"pki.ca", "pki.cert", "pki.key", "sshd.host_key"}

// ruleOptions are options of a firewall rule that contain names or fingerprints of
// certificates. A name can look like a key, and a rule with a changed one would silently
// never match. Nebula quotes them only as a whole, too.
var ruleOptions = []string{"group", "groups", "host", "ca_name", "ca_sha"}

// HideSecrets returns a copy of the settings of Nebula without the keys that somebody has
// put into the wrong option. HideKeys alone is not enough for the output: Nebula splits
// some values, for example at a slash, or changes them to lower case before it quotes them,
// and the parts no longer look like a key.
func HideSecrets(settings map[string]any) map[string]any {
	if settings == nil {
		return nil
	}
	hidden := hideInMap(settings)
	for _, option := range secretOptions {
		section, name, _ := strings.Cut(option, ".")
		from, _ := settings[section].(map[string]any)
		if value, ok := from[name]; ok {
			// Also a map, and as new as hidden itself.
			hidden[section].(map[string]any)[name] = value
		}
	}
	firewall, _ := settings["firewall"].(map[string]any)
	for _, table := range []string{"inbound", "outbound"} {
		list, _ := firewall[table].([]any)
		for i, entry := range list {
			rule, _ := entry.(map[string]any)
			for _, option := range ruleOptions {
				if value, ok := rule[option]; ok {
					hidden["firewall"].(map[string]any)[table].([]any)[i].(map[string]any)[option] = value
				}
			}
		}
	}
	return hidden
}

func hideInMap(m map[string]any) map[string]any {
	hidden := make(map[string]any, len(m))
	for key, value := range m {
		hidden[hideInText(key)] = hideInValue(value)
	}
	return hidden
}

func hideInValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return hideInMap(v)
	case map[any]any:
		hidden := make(map[any]any, len(v))
		for key, inner := range v {
			hidden[hideInValue(key)] = hideInValue(inner)
		}
		return hidden
	case []any:
		hidden := make([]any, len(v))
		for i, inner := range v {
			hidden[i] = hideInValue(inner)
		}
		return hidden
	case string:
		return hideInText(v)
	}
	return value
}

func hideInText(text string) string {
	// The filter is slow, and a block list can have many thousand entries.
	if !mayContainKey(text) {
		return text
	}
	return string(HideKeys([]byte(text)))
}
