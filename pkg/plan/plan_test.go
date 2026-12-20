package plan

import (
	"testing"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func TestBuild_skipsPassing(t *testing.T) {
	results := []checks.Result{
		{ID: "VPS-UPD-001", Status: checks.StatusPass},
		{ID: "VPS-SSH-002", Status: checks.StatusFail},
	}
	f := facts.Facts{
		SSH: facts.SSHFacts{
			Available: true,
			AuthorizedKeys: []facts.UserKeys{
				{User: "deploy", Keys: 1, Login: true},
			},
		},
	}
	actions := Build(f, results, Options{})
	foundSSH := false
	for _, a := range actions {
		if a.RuleID == "VPS-SSH-002" {
			foundSSH = true
		}
		if a.RuleID == "VPS-UPD-001" {
			t.Fatal("should not plan updates when passing")
		}
	}
	if !foundSSH {
		t.Fatal("expected ssh action")
	}
}