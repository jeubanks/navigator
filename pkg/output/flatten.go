package output

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// FlattenFacts turns nested facts into sorted key/value rows for tables:
// maps become dotted keys, lists of objects are keyed by each object's
// name (or mountpoint, or position), and lists of scalars are joined.
func FlattenFacts(v any) [][2]string { return flatten("", v) }

func flatten(prefix string, v any) [][2]string {
	join := func(k string) string {
		if prefix == "" {
			return k
		}
		return prefix + "." + k
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map:
		keys := make([]string, 0, rv.Len())
		vals := map[string]any{}
		for _, k := range rv.MapKeys() {
			ks := fmt.Sprint(k.Interface())
			keys = append(keys, ks)
			vals[ks] = rv.MapIndex(k).Interface()
		}
		sort.Strings(keys)
		var out [][2]string
		for _, k := range keys {
			out = append(out, flatten(join(k), vals[k])...)
		}
		if len(out) == 0 && prefix != "" {
			out = append(out, [2]string{prefix, "-"})
		}
		return out
	case reflect.Slice, reflect.Array:
		if rv.Len() == 0 {
			return [][2]string{{prefix, "-"}}
		}
		if k := rv.Type().Elem().Kind(); k != reflect.Map && k != reflect.Interface && k != reflect.Slice {
			parts := make([]string, rv.Len())
			for i := range parts {
				parts[i] = fmt.Sprint(rv.Index(i).Interface())
			}
			return [][2]string{{prefix, strings.Join(parts, ", ")}}
		}
		var out [][2]string
		for i := 0; i < rv.Len(); i++ {
			el := rv.Index(i).Interface()
			label := strconv.Itoa(i)
			if m, ok := el.(map[string]any); ok {
				for _, key := range []string{"name", "mountpoint"} {
					if s, ok := m[key].(string); ok && s != "" {
						label = s
						break
					}
				}
			}
			out = append(out, flatten(prefix+"["+label+"]", el)...)
		}
		return out
	default:
		return [][2]string{{prefix, fmt.Sprint(v)}}
	}
}
