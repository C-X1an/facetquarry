// Package strictjson rejects ambiguous JSON before decoding typed contracts.
package strictjson

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// Limit bounds an exact Go map or slice type before typed decoding. Zero leaves
// the respective bound unset. Total counts entries across all containers of that type.
type Limit struct {
	PerContainer int
	Total        int
}

// Decode accepts one bounded JSON value, exact struct-key spelling and no duplicates.
// Dynamic map keys are data. The caller must check required fields and semantic bounds.
func Decode(data []byte, maxBytes int, dst any) error {
	return DecodeContext(context.Background(), data, maxBytes, dst)
}

func DecodeContext(ctx context.Context, data []byte, maxBytes int, dst any) error {
	return DecodeBoundedContext(ctx, data, maxBytes, dst, nil)
}

// DecodeBoundedContext validates exact field names, duplicate keys, required
// root fields and container lengths before allocating the destination.
func DecodeBoundedContext(ctx context.Context, data []byte, maxBytes int, dst any, limits map[reflect.Type]Limit, required ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxBytes || !utf8.Valid(data) {
		return errors.New("JSON byte limit")
	}
	t := reflect.TypeOf(dst)
	if t == nil || t.Kind() != reflect.Pointer || reflect.ValueOf(dst).IsNil() {
		return errors.New("decoder destination")
	}
	if err := checkEscapes(ctx, data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	v := validator{ctx: ctx, decoder: decoder, limits: limits, totals: make(map[reflect.Type]int),
		fields: make(map[reflect.Type]map[string]reflect.Type)}
	if err := v.value(t.Elem(), 0, required); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return err
	}
	return ctx.Err()
}

type validator struct {
	ctx     context.Context
	decoder *json.Decoder
	limits  map[reflect.Type]Limit
	totals  map[reflect.Type]int
	fields  map[reflect.Type]map[string]reflect.Type
}

func (v *validator) entry(t reflect.Type, index int) error {
	limit := v.limits[t]
	if limit.PerContainer > 0 && index >= limit.PerContainer {
		return errors.New("JSON container length limit")
	}
	if limit.Total > 0 {
		if v.totals[t] >= limit.Total {
			return errors.New("JSON total entry limit")
		}
		v.totals[t]++
	}
	return nil
}

func (v *validator) objectFields(t reflect.Type) map[string]reflect.Type {
	if fields, ok := v.fields[t]; ok {
		return fields
	}
	fields := make(map[string]reflect.Type, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" {
			name = field.Name
		}
		if name != "-" && field.IsExported() {
			fields[name] = field.Type
		}
	}
	v.fields[t] = fields
	return fields
}

func (v *validator) value(t reflect.Type, depth int, required []string) error {
	if err := v.ctx.Err(); err != nil {
		return err
	}
	if depth > 32 {
		return errors.New("JSON depth limit")
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	token, err := v.decoder.Token()
	if err != nil {
		return errors.New("invalid JSON")
	}
	if token == nil {
		return errors.New("null is not a typed value")
	}
	delim, composite := token.(json.Delim)
	if !composite {
		switch t.Kind() {
		case reflect.Struct, reflect.Map, reflect.Slice, reflect.Array:
			return errors.New("invalid JSON container type")
		}
		if len(required) > 0 {
			return errors.New("required fields need an object")
		}
		return nil
	}
	switch delim {
	case '{':
		if err := v.object(t, depth, required); err != nil {
			return err
		}
	case '[':
		if (t.Kind() != reflect.Slice && t.Kind() != reflect.Array) || len(required) > 0 {
			return errors.New("unexpected array")
		}
		for index := 0; v.decoder.More(); index++ {
			if err := v.entry(t, index); err != nil {
				return err
			}
			if err := v.value(t.Elem(), depth+1, nil); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected delimiter")
	}
	end, err := v.decoder.Token()
	if err != nil {
		return errors.New("unterminated JSON")
	}
	if (delim == '{' && end != json.Delim('}')) || (delim == '[' && end != json.Delim(']')) {
		return errors.New("invalid closing delimiter")
	}
	return nil
}

func (v *validator) object(t reflect.Type, depth int, required []string) error {
	var fields map[string]reflect.Type
	var item reflect.Type
	if t.Kind() == reflect.Struct {
		fields = v.objectFields(t)
	} else if t.Kind() == reflect.Map {
		item = t.Elem()
	} else {
		return errors.New("unexpected object")
	}
	seen := make(map[string]bool, len(fields))
	for index := 0; v.decoder.More(); index++ {
		if err := v.ctx.Err(); err != nil {
			return err
		}
		if err := v.entry(t, index); err != nil {
			return err
		}
		raw, err := v.decoder.Token()
		key, valid := raw.(string)
		if err != nil || !valid || seen[key] {
			return errors.New("duplicate or invalid key")
		}
		if fields != nil {
			item = fields[key]
			if item == nil {
				return errors.New("unknown or mis-cased field")
			}
		}
		seen[key] = true
		if err := v.value(item, depth+1, nil); err != nil {
			return err
		}
	}
	for _, name := range required {
		if !seen[name] {
			return errors.New("missing required field")
		}
	}
	return nil
}

// JSON syntax reserves backslashes for escapes inside strings. Check surrogate
// pairs before encoding/json can replace a lone surrogate with U+FFFD.
func checkEscapes(ctx context.Context, data []byte) error {
	for offset := 0; offset < len(data); {
		if err := ctx.Err(); err != nil {
			return err
		}
		stop := min(offset+4096, len(data))
		match := bytes.IndexByte(data[offset:stop], '\\')
		if match < 0 {
			offset = stop
			continue
		}
		start := offset + match
		offset = start + 2 // An escaped backslash is literal text.
		value, ok := unicodeEscape(data[start:])
		if !ok {
			continue // The JSON decoder checks ordinary escapes and syntax.
		}
		offset = start + 6
		if value >= 0xd800 && value <= 0xdbff {
			next, valid := unicodeEscape(data[offset:])
			if !valid || next < 0xdc00 || next > 0xdfff {
				return errors.New("unpaired Unicode surrogate")
			}
			offset += 6
		} else if value >= 0xdc00 && value <= 0xdfff {
			return errors.New("unpaired Unicode surrogate")
		}
	}
	return nil
}

func unicodeEscape(data []byte) (uint16, bool) {
	if len(data) < 6 || data[0] != '\\' || data[1] != 'u' {
		return 0, false
	}
	var value uint16
	for _, digit := range data[2:6] {
		value <<= 4
		switch {
		case digit >= '0' && digit <= '9':
			value |= uint16(digit - '0')
		case digit >= 'a' && digit <= 'f':
			value |= uint16(digit-'a') + 10
		case digit >= 'A' && digit <= 'F':
			value |= uint16(digit-'A') + 10
		default:
			return 0, false
		}
	}
	return value, true
}
