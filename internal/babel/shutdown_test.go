package babel

import (
	"context"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
)

// A daemon with no usable control socket still gets its five-second cleanup
// budget after SIGTERM. Re-exec exercises actual signal delivery and reaping.
func TestSlowShutdownProcessHelper(t *testing.T) {
	marker := os.Getenv("VELVET_TEST_SLOW_SHUTDOWN")
	if marker == "" {
		return
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM)
	if err := os.WriteFile(marker+".ready", []byte("ready"), 0o600); err != nil {
		os.Exit(2)
	}
	<-signals
	time.Sleep(4 * time.Second)
	if err := os.WriteFile(marker, []byte("cleaned"), 0o600); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestStopAllowsBabelShutdownBudgetWithoutControl(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "cleaned")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestSlowShutdownProcessHelper$")
	command.Env = append(os.Environ(), "VELVET_TEST_SLOW_SHUTDOWN="+marker, "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	done := make(chan struct{})
	go func() { waited <- command.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = command.Process.Kill()
			<-done
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(marker + ".ready"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	record := serviceRecord{Plan: reconcile.BabelPlan{StatePath: filepath.Join(dir, "state"), ControlPath: filepath.Join(dir, "missing-control")}, PID: command.Process.Pid, Start: processStart(command.Process.Pid), Namespace: currentNamespace()}
	if err := saveService(record); err != nil {
		t.Fatal(err)
	}
	if err := StopInstance(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	<-done
	if data, err := os.ReadFile(marker); err != nil || string(data) != "cleaned" || !command.ProcessState.Success() {
		t.Fatalf("child was interrupted before its cleanup budget: marker=%q error=%v state=%s", data, err, command.ProcessState)
	}
}

func TestIdenticalServiceRecordIsNotReplaced(t *testing.T) {
	record := serviceRecord{Plan: reconcile.BabelPlan{StatePath: filepath.Join(t.TempDir(), "state")}, PID: 1}
	if err := saveService(record); err != nil {
		t.Fatal(err)
	}
	path := servicePath(&record.Plan)
	old, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveService(record); err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(old, current) || !old.ModTime().Equal(current.ModTime()) {
		t.Fatal("unchanged service record was rewritten", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := saveService(record); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("incorrect service record permissions", err)
	}
	record.PID++
	if err := saveService(record); err != nil {
		t.Fatal(err)
	}
	updated, err := readService(path)
	if err != nil || updated.PID != record.PID {
		t.Fatal("changed PID was not recorded", err)
	}
}
