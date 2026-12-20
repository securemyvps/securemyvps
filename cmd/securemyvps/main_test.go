package main

import (
	"testing"

	"github.com/securemyvps/securemyvps/pkg/version"
)

func TestVersionConstant(t *testing.T) {
	if version.Version == "" {
		t.Fatal("version must not be empty")
	}
}