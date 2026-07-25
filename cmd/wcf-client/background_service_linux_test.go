//go:build linux

package main

import (
	"os"
	"strconv"
	"testing"
)

func TestRunningAsBackgroundServiceRequiresExactSystemdExecPID(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "direct systemd process", value: strconv.Itoa(os.Getpid()), want: true},
		{name: "inherited parent marker", value: strconv.Itoa(os.Getpid() + 1), want: false},
		{name: "missing", value: "", want: false},
		{name: "invalid", value: "not-a-pid", want: false},
		{name: "zero", value: "0", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("SYSTEMD_EXEC_PID", test.value)
			if got := runningAsBackgroundService(); got != test.want {
				t.Fatalf("runningAsBackgroundService() = %v, want %v", got, test.want)
			}
		})
	}
}
