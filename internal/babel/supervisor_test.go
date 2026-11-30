package babel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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
	log := filepath.Join(dir, "commands")
	block := filepath.Join(dir, "block-stop")
	t.Setenv("VELVET_SUPERVISOR_TEST_LOG", log)
	t.Setenv("VELVET_SUPERVISOR_TEST_BLOCK", block)
	first := filepath.Join(dir, "first")
	second := filepath.Join(dir, "second")
	script := `#!/bin/sh
printf '%s %s %s %s\n' "${0##*/}" "$1" "$2" "$3" >> "$VELVET_SUPERVISOR_TEST_LOG"
if [ "$1" = stop ] && [ -e "$VELVET_SUPERVISOR_TEST_BLOCK" ]; then exit 1; fi
`
	for _, program := range []string{first, second} {
		if err := os.WriteFile(program, []byte(script), 0700); err != nil {
			t.Fatal(err)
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
	record, err := readService(servicePath(&plan))
	if err != nil || !record.Disabled || record.Plan.Supervisor != first {
		t.Fatalf("failed stop left launch description %+v, %v", record, err)
	}
	if err := ExecService(servicePath(&plan)); err != nil {
		t.Fatalf("disabled description should exit successfully: %v", err)
	}
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	if err := ensureService(ctx, &plan); err != nil {
		t.Fatal(err)
	}
	if err := StopInstance(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if err := StopInstance(ctx, dir); err != nil {
		t.Fatalf("second stop: %v", err)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	for _, action := range []string{"first ensure", "first stop", "first stop", "second ensure", "second stop"} {
		want.WriteString(action + " " + uuid + " " + servicePath(&plan) + "\n")
	}
	if string(data) != want.String() {
		t.Fatalf("unexpected supervisor calls:\n%s", data)
	}
}
