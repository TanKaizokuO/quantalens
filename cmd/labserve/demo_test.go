package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The demo must exit 0 only when the gate fails and names the right server.
func TestDemo(t *testing.T) {
	for _, test := range []struct {
		name string
		env  []string
		want int
		says string
	}{
		{"server B loses hybrid", nil, 0, "demo: OK"},
		{"nothing is lost", []string{"DEMO_GROUPS=X25519MLKEM768,X25519"}, 1, "the gate exited 0, expected 1"},
		{"the other server loses it", []string{"DEMO_DOWNGRADE=a"}, 1, "did not say that server B lost hybrid"},
		{"the server does not start", []string{"DEMO_GROUPS=nonsense"}, 1, "server b did not start"},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := exec.CommandContext(t.Context(), "bash", "../../scripts/demo.sh")
			command.Env = append(os.Environ(), test.env...)
			out, err := command.CombinedOutput()
			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != test.want || !strings.Contains(string(out), test.says) {
				t.Errorf("exit %d, want %d with %q:\n%s", code, test.want, test.says, out)
			}
		})
	}
}
