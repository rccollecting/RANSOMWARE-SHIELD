package main

import (
	"context"
	"strings"
	"testing"

	"ransomware-shield/server/internal/app"
)

func TestSecretsCommandUsageAndMissingKey(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		args []string
		cfg  app.Config
		want string
	}{
		"no subcommand": {nil, app.Config{}, "usage"},
		"unknown":       {[]string{"rotate-everything"}, app.Config{}, "usage"},
		"no master key": {[]string{"rotate-master"}, app.Config{}, "SHIELD_MASTER_KEY_FILE"},
	} {
		err := secretsCommand(context.Background(), c.cfg, c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want mention of %q", name, err, c.want)
		}
	}
}

func TestSecretsRotateRefusesAPreviousKeyThatIsNotOlder(t *testing.T) {
	t.Parallel()
	const k = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	err := secretsCommand(context.Background(), app.Config{MasterKey: k, PreviousKey: k}, []string{"rotate-master"})
	if err == nil || !strings.Contains(err.Error(), "older") {
		t.Errorf("err = %v, want a version ordering error", err)
	}
}
