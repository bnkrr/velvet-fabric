package babel

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
)

func TestExternalSupervisorTransitionAndStop(t *testing.T) {
	ctx := context.Background()
	const uuid = "9504aebb-33cc-4d89-ad08-2081cfa05976"
	dir := filepath.Join(t.TempDir(), uuid)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	block := filepath.Join(dir, "block-stop")
	running := filepath.Join(dir, "running")
	first := filepath.Join(dir, "first")
	second := filepath.Join(dir, "second")
	script := `#!/bin/sh
dir=${0%/*}
name=${0##*/}
running=$dir/running
[ "$2" = "${dir##*/}" ] && [ "$3" = "$dir/babel-service.json" ] || exit 2
case "$1" in
    ensure)
        [ ! -e "$running" ] || [ "$(cat "$running")" = "$name" ] || exit 1
        printf '%s' "$name" > "$running"
        ;;
    stop)
        [ ! -e "$dir/block-stop" ] && [ "$(cat "$running")" = "$name" ] && rm "$running"
        ;;
esac
`
	for _, program := range []string{first, second} {
		if err := os.WriteFile(program, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	assertRunning := func(want string) {
		t.Helper()
		data, err := os.ReadFile(running)
		if err != nil || string(data) != want {
			t.Fatalf("running supervisor = %q, %v, want %q", data, err, want)
		}
	}
	plan := reconcile.BabelPlan{
		Supervisor:  first,
		StatePath:   filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control"),
	}
	if err := ensureService(ctx, &plan); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(block, nil, 0600); err != nil {
		t.Fatal(err)
	}
	plan.Supervisor = second
	if err := ensureService(ctx, &plan); err == nil {
		t.Fatal("switch accepted before old independent supervisor stopped")
	}
	assertRunning("first")
	descriptor := servicePath(&plan)
	record, err := readService(descriptor)
	if err != nil || !record.Disabled || record.Plan.Supervisor != first {
		t.Fatalf("failed stop left launch description %+v, %v", record, err)
	}
	if err := ExecService(descriptor); err != nil {
		t.Fatalf("disabled description should exit successfully: %v", err)
	}
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	if err := ensureService(ctx, &plan); err != nil {
		t.Fatal(err)
	}
	assertRunning("second")
	for attempt := range 2 {
		if err := StopInstance(ctx, dir); err != nil {
			t.Fatalf("stop %d: %v", attempt+1, err)
		}
		if _, err := os.Stat(running); !os.IsNotExist(err) {
			t.Fatalf("expected no running supervisor after stop %d, stat returned %v", attempt+1, err)
		}
	}
}
