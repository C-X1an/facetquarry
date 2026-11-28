package strictjson

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestAmbiguityAndLimits(t *testing.T) {
	type control struct {
		Key int `json:"key"`
	}
	cases := []string{`{"key":1,"key":2}`, `{"Key":1}`, `{"key":1} {}`, `{"key":1,"other":2}`, strings.Repeat("[", 34) + "1" + strings.Repeat("]", 34)}
	for _, s := range cases {
		var c control
		if Decode([]byte(s), 4096, &c) == nil {
			t.Fatal("invalid JSON accepted")
		}
	}
	var c control
	if Decode([]byte(`{"key":1}`), 4, &c) == nil {
		t.Fatal("byte limit bypass")
	}
	if Decode([]byte(`{"key":1}`), 100, &c) != nil || c.Key != 1 {
		t.Fatal("valid JSON refused")
	}
}

func TestContainerBoundsBeforeTypedDecode(t *testing.T) {
	type document struct {
		Values [][]int `json:"values"`
	}
	limits := map[reflect.Type]Limit{reflect.TypeFor[[]int](): {PerContainer: 2, Total: 3}}
	for _, input := range []string{`{"values":[[1,2,3]]}`, `{"values":[[1,2],[3,4]]}`, `{}`} {
		var dst document
		if err := DecodeBoundedContext(context.Background(), []byte(input), 100, &dst, limits, "values"); err == nil || dst.Values != nil {
			t.Fatalf("validation committed an invalid document: %v: %v", dst, err)
		}
	}
	var dst document
	input := []byte(`{"values":[[1,2],[3]]}`)
	if err := DecodeBoundedContext(context.Background(), input, 100, &dst, limits, "values"); err != nil || !reflect.DeepEqual(dst.Values, [][]int{{1, 2}, {3}}) {
		t.Fatalf("boundary document refused: %v: %v", dst, err)
	}
}
func TestInvalidUTF8(t *testing.T) {
	var dst map[string]string
	if Decode([]byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}, 100, &dst) == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}

func TestUnicodeEscapesPreserveValue(t *testing.T) {
	var dst map[string]string
	for _, input := range []string{`{"name":"\ud834"}`, `{"name":"\udd1e"}`, `{"\ud834x":"value"}`} {
		if err := Decode([]byte(input), 100, &dst); err == nil {
			t.Fatal("unpaired Unicode surrogate accepted")
		}
	}
	valid := []byte(`{"music":"\ud834\udd1e","literal":"\\ud834","replacement":"\ufffd"}`)
	if err := Decode(valid, 100, &dst); err != nil || dst["music"] != "𝄞" || dst["literal"] != `\ud834` || dst["replacement"] != "�" {
		t.Fatalf("valid Unicode escapes changed: %v: %v", dst, err)
	}
}
