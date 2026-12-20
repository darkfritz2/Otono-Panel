package api

import (
	"testing"

	"otonopanel/v3/internal/containers"
	"otonopanel/v3/internal/store"
)

func TestContainersStartOff(t *testing.T) {
	if store.FeatureDefault("containers") || !store.FeatureAvailable("containers") || !store.FeatureDefault("app_manager") {
		t.Error("containers must start off in every feature list, and nothing else")
	}
}

func TestShownEnvHidesSecrets(t *testing.T) {
	env := []containers.Env{{Name: "KEY", Value: "hidden", Secret: true}, {Name: "MODE", Value: "plain"}}
	got := shownEnv(env)
	if got[0].Value != "" || !got[0].Secret || got[1].Value != "plain" || env[0].Value != "hidden" {
		t.Error(got, env)
	}
}
