package paneldns

import (
	"strings"
	"testing"
)

func TestErrorMessage_TokenRestricted(t *testing.T) {
	body := []byte(`{"ok":false,"error":"This token may not create a A record named 'www' in this zone.","code":403,"reason":"token_restricted"}`)
	got := errorMessage(body)
	for _, want := range []string{"This token may not create", "token_restricted", "ACME DNS-01"} {
		if !strings.Contains(got, want) {
			t.Errorf("errorMessage = %q, missing %q", got, want)
		}
	}
}

func TestErrorMessage_PlainErrorUnchanged(t *testing.T) {
	got := errorMessage([]byte(`{"ok":false,"error":"Zone not found.","code":404}`))
	if got != "Zone not found." {
		t.Errorf("errorMessage = %q", got)
	}
}
