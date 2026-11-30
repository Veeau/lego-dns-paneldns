package main

import (
	"testing"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/hostingsimple/lego-dns-paneldns/internal/stub"
)

func setEnv(t *testing.T, s *stub.Server) {
	t.Setenv("PANELDNS_URL", s.URL)
	t.Setenv("PANELDNS_TOKEN", s.Token)
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
}

// The README's Traefik path: lego's exec provider runs
// `EXEC_PATH present <fqdn-with-trailing-dot> <value>`, then cleanup, as two processes.
func TestRun_ExecModeWildcardAndApex(t *testing.T) {
	s := stub.New(t, "example.com")
	setEnv(t, s)

	for _, v := range []string{"apex-value", "wildcard-value"} {
		if err := run([]string{"present", "_acme-challenge.example.com.", v}); err != nil {
			t.Fatalf("present %s: %v", v, err)
		}
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 2 {
		t.Fatalf("want 2 TXT records, got %+v", got)
	}
	for _, v := range []string{"apex-value", "wildcard-value"} {
		if err := run([]string{"cleanup", "_acme-challenge.example.com.", v}); err != nil {
			t.Fatalf("cleanup %s: %v", v, err)
		}
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind: %+v", got)
	}
	for _, q := range s.ZoneQueries {
		if q[len(q)-1] == '.' {
			t.Errorf("zone lookup sent trailing dot: %q", q)
		}
	}
}

func TestRun_RawMode(t *testing.T) {
	s := stub.New(t, "example.com")
	setEnv(t, s)

	if err := run([]string{"present", "--", "example.com", "tok", "keyAuth"}); err != nil {
		t.Fatalf("present: %v", err)
	}
	got := s.TXT("example.com", "_acme-challenge")
	if len(got) != 1 || got[0].Content != dns01.GetChallengeInfo("example.com", "keyAuth").Value {
		t.Fatalf("unexpected records %+v", got)
	}
	if err := run([]string{"cleanup", "--", "example.com", "tok", "keyAuth"}); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind: %+v", got)
	}
}

func TestRun_BadArgs(t *testing.T) {
	s := stub.New(t, "example.com")
	setEnv(t, s)
	for _, args := range [][]string{nil, {"present"}, {"bogus", "a", "b"}, {"present", "a", "b", "c"}, {"present", "--", "a"}} {
		if err := run(args); err == nil {
			t.Errorf("run(%q) succeeded, want error", args)
		}
	}
}
