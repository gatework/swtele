package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/artifact"
)

func declareHandoff(s scope, id string, item *op.Operation, properties fields) {
	for key, v := range properties {
		f, _ := v.(fields)
		f["x-gatework-cli-flag"] = key
		if maxValue, ok := catalogIntegerLimit[key]; ok {
			f["minimum"], f["maximum"] = 0, maxValue
		}
		if f["type"] == "string" {
			f["pattern"] = "^[^\\x00\\r\\n]*$"
		}
	}
	if s.bound && s.environment != "" {
		item.Route = append(item.Route, "--environment", s.environment)
	} else if !s.bound {
		properties["environment"] = fields{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$", "x-gatework-cli-flag": "environment"}
	}
	required := []string{}
	switch id {
	case "inventory.sync", "ledger.prune":
	case "settings.import":
		field := fileField()
		field["x-gatework-cli-placeholder"] = "FILE"
		properties["file"] = field
		required = append(required, "file")
		item.Route = append(item.Route, "--", "FILE")
	default:
		field := operand()
		field["x-gatework-cli-placeholder"] = "TARGET"
		properties["target"] = field
		required = append(required, "target")
		item.Route = append(item.Route, "--", "TARGET")
	}
	switch id {
	case "topology.link.add":
		required = append(required, "kind", "from", "to")
	case "network.scope.add", "topology.node.add":
		required = append(required, "kind")
	case "network.subnet.add":
		required = append(required, "scope", "cidr")
	}
	if len(required) > 0 {
		item.InputSchema["required"] = required
	}
	if strings.HasSuffix(id, ".update") {
		var options []any
		for _, key := range slices.Sorted(maps.Keys(properties)) {
			if key != "environment" && key != "target" {
				options = append(options, fields{"required": []string{key}})
			}
		}
		item.InputSchema["anyOf"] = options
	}
	item.Usage = strings.Join(item.Route, " ")
	if id == "settings.import" {
		item.Description += "；在当前环境的 artifacts 目录下执行交接命令。"
	}
	route := *item
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return renderHandoff(id, route, required, properties, args), nil
	}
}

func renderHandoff(id string, spec op.Operation, required []string, properties, args fields) fields {
	for _, key := range required {
		if args[key] == nil {
			return invalid(id, args)
		}
	}
	spec.Route = slices.Clone(spec.Route)
	idx := slices.Index(spec.Route, "--")
	if idx < 0 {
		idx = len(spec.Route)
	}
	var flags []string
	for _, key := range slices.Sorted(maps.Keys(args)) {
		field, ok := properties[key].(fields)
		if !ok {
			return invalid(id, args)
		}
		value := args[key]
		if key == "file" {
			name, ok := value.(string)
			if !ok || !artifact.ValidRef(name) {
				return invalid(id, args)
			}
		}
		if _, ok := field["x-gatework-cli-placeholder"].(string); ok {
			s, ok := value.(string)
			if !ok || s == "" || strings.ContainsAny(s, "\x00\r\n") {
				return invalid(id, args)
			}
			spec.Route[len(spec.Route)-1] = s
			continue
		}
		words := handoffFlags(key, value)
		if len(words) == 0 {
			return invalid(id, args)
		}
		flags = append(flags, words...)
	}
	spec.Route = slices.Insert(spec.Route, idx, flags...)
	spec.Usage = shellUsage(spec.Route)
	return op.Handoff(spec)
}

func handoffFlags(key string, value any) []string {
	if upper, ok := catalogIntegerLimit[key]; ok {
		return integerFlag(key, value, upper)
	}
	switch list := value.(type) {
	case []string:
		flags := make([]string, 0, len(list))
		for _, v := range list {
			flags = append(flags, "--"+key+"="+v)
		}
		return flags
	case []any:
		flags := make([]string, 0, len(list))
		for _, v := range list {
			flags = append(flags, fmt.Sprintf("--%s=%v", key, v))
		}
		return flags
	default:
		return []string{fmt.Sprintf("--%s=%v", key, value)}
	}
}

var catalogIntegerLimit = map[string]int{"vlan": 4094, "vni": 16777215}

// JSON decoders may return a number in exponent notation. Pflag integer
// options require the corresponding base-ten digits.
func integerFlag(key string, value any, upper int) []string {
	var n float64
	switch v := value.(type) {
	case int:
		n = float64(v)
	case int64:
		n = float64(v)
	case float64:
		n = v
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return nil
		}
		n = f
	default:
		return nil
	}
	if n != math.Trunc(n) || n < 0 || n > float64(upper) {
		return nil
	}
	return []string{"--" + key + "=" + strconv.Itoa(int(n))}
}

var plainWord = regexp.MustCompile(`^[a-zA-Z0-9_@%+=:,./-]+$`)

// Keep the printable POSIX command equivalent to the argument vector.
func shellUsage(route []string) string {
	words := slices.Clone(route)
	for i, word := range words {
		if !plainWord.MatchString(word) {
			words[i] = "'" + strings.ReplaceAll(word, "'", "'\\''") + "'"
		}
	}
	return strings.Join(words, " ")
}
