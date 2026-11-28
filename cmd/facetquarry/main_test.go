package main

import (
	"context"
	"facetquarry/internal/engine"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

type testReader func([]byte) (int, error)

func (f testReader) Read(dst []byte) (int, error) { return f(dst) }

func TestBatchTerminationClassification(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	execute := func([]byte) (engine.Response, error) {
		t.Fatal("terminal read executed an unexpected query")
		return engine.Response{}, nil
	}
	emit := func(any) error { t.Fatal("terminal read emitted an unexpected response"); return nil }
	if err := runBatch(ctx, testReader(func([]byte) (int, error) { cancel(); return 0, io.EOF }), execute, emit); err == nil || engine.Code(err) != "E_CANCELLED" {
		t.Fatalf("cancelled EOF returned %v", err)
	}
	if err := runBatch(context.Background(), testReader(func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }), execute, emit); err == nil || engine.Code(err) != "E_IO" {
		t.Fatalf("reader failure returned %v", err)
	}
	if err := runBatch(context.Background(), strings.NewReader(strings.Repeat(" ", engine.MaxQuery+2)), execute, emit); err == nil || engine.Code(err) != "E_INPUT" {
		t.Fatalf("oversized line returned %v", err)
	}
}

func TestCancelledCLINeverSucceeds(t *testing.T) {
	col, err := engine.Build(context.Background(), engine.Corpus{SchemaVersion: 1, Dimension: 1,
		Records: []engine.Record{{Tenant: "alpha", ID: "a", Vector: []float32{0}, Metadata: map[string]string{}}}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "index.fq")
	if err := col.Save(path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, args := range [][]string{{"inspect", "--index", path}, {"version"}} {
		if err := run(ctx, args); engine.Code(err) != "E_CANCELLED" {
			t.Fatalf("cancelled command succeeded: %v: %v", args, err)
		}
	}
}
