package paneldns

import (
	"fmt"
	"strings"
	"testing"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/hostingsimple/lego-dns-paneldns/internal/stub"
)

func newTestProvider(t *testing.T, s *stub.Server) *DNSProvider {
	t.Helper()
	cfg := NewDefaultConfig()
	cfg.APIURL = s.URL
	cfg.APIToken = s.Token
	cfg.HTTPClient = s.Client()

	p, err := NewDNSProviderConfig(cfg)
	if err != nil {
		t.Fatalf("NewDNSProviderConfig: %v", err)
	}
	return p
}

// noCNAME keeps dns01.GetChallengeInfo from resolving _acme-challenge over the
// network; the CNAME-delegated case is covered with an explicit FQDN below.
func noCNAME(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
}

func assertNoTrailingDot(t *testing.T, s *stub.Server) {
	t.Helper()
	for _, q := range s.ZoneQueries {
		if strings.HasSuffix(q, ".") {
			t.Errorf("zone lookup sent %q; PanelDNS matches ?name= exactly, without a trailing dot", q)
		}
	}
}

func TestPresentCleanUp_DeletesRememberedRecord(t *testing.T) {
	noCNAME(t)
	s := stub.New(t, "example.com")
	p := newTestProvider(t, s)

	if err := p.Present("example.com", "tok", "keyAuth"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	txt := s.TXT("example.com", "_acme-challenge")
	if len(txt) != 1 {
		t.Fatalf("want 1 TXT record, got %+v", txt)
	}
	if want := dns01.GetChallengeInfo("example.com", "keyAuth").Value; txt[0].Content != want {
		t.Errorf("content = %q, want %q", txt[0].Content, want)
	}
	if txt[0].TTL != 60 {
		t.Errorf("TTL = %d, want default 60", txt[0].TTL)
	}

	s.RecordPages = nil
	if err := p.CleanUp("example.com", "tok", "keyAuth"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind: %+v", got)
	}
	if len(s.Deleted) != 1 || s.Deleted[0] != txt[0].ID {
		t.Errorf("deleted %v, want [%d]", s.Deleted, txt[0].ID)
	}
	if len(s.RecordPages) != 0 {
		t.Errorf("cleanup listed records %v; it should delete the remembered ID", s.RecordPages)
	}
	assertNoTrailingDot(t, s)
}

// -d example.com -d *.example.com: lego calls Present twice with the same
// domain (the ACME authorisation for *.example.com names example.com) and two
// key authorisations. Each cleanup must delete its own record.
func TestPresentCleanUp_WildcardAndApex(t *testing.T) {
	noCNAME(t)
	s := stub.New(t, "example.com")
	p := newTestProvider(t, s)

	if err := p.Present("example.com", "t1", "keyAuthApex"); err != nil {
		t.Fatalf("Present apex: %v", err)
	}
	if err := p.Present("example.com", "t2", "keyAuthWild"); err != nil {
		t.Fatalf("Present wildcard: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 2 {
		t.Fatalf("want 2 TXT records, got %+v", got)
	}

	if err := p.CleanUp("example.com", "t1", "keyAuthApex"); err != nil {
		t.Fatalf("CleanUp apex: %v", err)
	}
	left := s.TXT("example.com", "_acme-challenge")
	if len(left) != 1 || left[0].Content != dns01.GetChallengeInfo("example.com", "keyAuthWild").Value {
		t.Fatalf("after apex cleanup want only the wildcard value, got %+v", left)
	}
	if err := p.CleanUp("example.com", "t2", "keyAuthWild"); err != nil {
		t.Fatalf("CleanUp wildcard: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind: %+v", got)
	}
}

// lego's exec provider passes info.EffectiveFQDN, which ends in a dot.
func TestExecMode_TrailingDotFQDN(t *testing.T) {
	s := stub.New(t, "example.com")

	present := newTestProvider(t, s)
	if err := present.ExecPresent("_acme-challenge.example.com.", "value-1"); err != nil {
		t.Fatalf("ExecPresent: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 1 || got[0].Content != "value-1" {
		t.Fatalf("want one TXT value-1 at _acme-challenge, got %+v", got)
	}

	// Cleanup runs in a new process with no memory of the record ID.
	cleanup := newTestProvider(t, s)
	if err := cleanup.ExecCleanup("_acme-challenge.example.com.", "value-1"); err != nil {
		t.Fatalf("ExecCleanup: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind: %+v", got)
	}
	assertNoTrailingDot(t, s)
	if len(s.ZoneQueries) == 0 || s.ZoneQueries[0] != "_acme-challenge.example.com" {
		t.Errorf("zone queries = %v", s.ZoneQueries)
	}
}

func TestExecMode_NoTrailingDotAndMixedCase(t *testing.T) {
	s := stub.New(t, "example.com")
	p := newTestProvider(t, s)
	if err := p.ExecPresent("_acme-challenge.WWW.Example.com", "v"); err != nil {
		t.Fatalf("ExecPresent: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge.www"); len(got) != 1 {
		t.Fatalf("want TXT at _acme-challenge.www, got %+v", got)
	}
	assertNoTrailingDot(t, s)
}

// The value-match fallback must read every page, not only the first.
func TestExecCleanup_PagesThroughRecords(t *testing.T) {
	s := stub.New(t, "example.com")
	// 1 200 TXT records sorted before the challenge ("_a" < "_acme-challenge"),
	// so the target lands on page 3 at per_page=500.
	for i := 0; i < 1200; i++ {
		s.Add("example.com", fmt.Sprintf("_a%04d", i), "TXT", fmt.Sprintf("other-%d", i))
	}
	target := s.Add("example.com", "_acme-challenge", "TXT", "the-value")

	p := newTestProvider(t, s)
	if err := p.ExecCleanup("_acme-challenge.example.com.", "the-value"); err != nil {
		t.Fatalf("ExecCleanup: %v", err)
	}
	if len(s.Deleted) != 1 || s.Deleted[0] != target {
		t.Fatalf("deleted %v, want [%d]", s.Deleted, target)
	}
	want := []string{"1/500", "2/500", "3/500"}
	if strings.Join(s.RecordPages, ",") != strings.Join(want, ",") {
		t.Errorf("record pages read = %v, want %v", s.RecordPages, want)
	}
}

func TestCleanUp_MissingRecordIsNotAnError(t *testing.T) {
	noCNAME(t)
	s := stub.New(t, "example.com")
	s.Add("example.com", "_acme-challenge", "TXT", "some-other-value")
	p := newTestProvider(t, s)

	if err := p.CleanUp("example.com", "tok", "keyAuth"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if len(s.Deleted) != 0 {
		t.Errorf("deleted %v; nothing matched", s.Deleted)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 1 {
		t.Errorf("unrelated TXT record was removed: %+v", got)
	}
}

func TestCleanUp_AlreadyDeletedRememberedRecord(t *testing.T) {
	noCNAME(t)
	s := stub.New(t, "example.com")
	p := newTestProvider(t, s)
	if err := p.Present("example.com", "tok", "keyAuth"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	id := s.TXT("example.com", "_acme-challenge")[0].ID
	// Someone removed it by hand: DELETE answers 404, which cleanup accepts.
	if err := newTestProvider(t, s).ExecCleanup("_acme-challenge.example.com", dns01.GetChallengeInfo("example.com", "keyAuth").Value); err != nil {
		t.Fatalf("pre-delete: %v", err)
	}
	if err := p.CleanUp("example.com", "tok", "keyAuth"); err != nil {
		t.Fatalf("CleanUp after manual delete: %v", err)
	}
	if s.Deleted[len(s.Deleted)-1] != id {
		t.Errorf("last delete %v, want %d", s.Deleted, id)
	}
}

func TestFindZone_LongestMatchAndDelegatedTarget(t *testing.T) {
	s := stub.New(t, "example.com", "sub.example.com", "acme-delegate.net")
	p := newTestProvider(t, s)

	if err := p.ExecPresent("_acme-challenge.a.sub.example.com.", "v1"); err != nil {
		t.Fatalf("ExecPresent subzone: %v", err)
	}
	if got := s.TXT("sub.example.com", "_acme-challenge.a"); len(got) != 1 {
		t.Errorf("want TXT in sub.example.com at _acme-challenge.a, got %+v", got)
	}

	// _acme-challenge.example.com CNAME example.com.acme-delegate.net.: lego
	// hands the provider the CNAME target as the effective FQDN.
	if err := p.ExecPresent("example.com.acme-delegate.net.", "v2"); err != nil {
		t.Fatalf("ExecPresent delegated: %v", err)
	}
	if got := s.TXT("acme-delegate.net", "example.com"); len(got) != 1 {
		t.Errorf("want TXT in acme-delegate.net at example.com, got %+v", got)
	}

	// A CNAME straight at a zone apex writes the TXT at "@".
	if err := p.ExecPresent("acme-delegate.net.", "v3"); err != nil {
		t.Fatalf("ExecPresent apex: %v", err)
	}
	if got := s.TXT("acme-delegate.net", "@"); len(got) != 1 {
		t.Errorf("want TXT at @ in acme-delegate.net, got %+v", got)
	}
}

func TestPresent_ZoneNotFound(t *testing.T) {
	s := stub.New(t, "example.com")
	p := newTestProvider(t, s)
	err := p.ExecPresent("_acme-challenge.example.org.", "v")
	if err == nil || !strings.Contains(err.Error(), "no PanelDNS zone") {
		t.Fatalf("want zone-not-found error, got %v", err)
	}
}

func TestPresent_TTLClampedToPanelDNSRange(t *testing.T) {
	for _, tc := range []struct{ in, want int }{{0, 60}, {30, 60}, {300, 300}, {100000, 86400}} {
		s := stub.New(t, "example.com")
		cfg := NewDefaultConfig()
		cfg.APIURL, cfg.APIToken, cfg.HTTPClient, cfg.TTL = s.URL, s.Token, s.Client(), tc.in
		p, err := NewDNSProviderConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.ExecPresent("_acme-challenge.example.com.", "v"); err != nil {
			t.Fatalf("TTL %d: %v", tc.in, err)
		}
		if got := s.TXT("example.com", "_acme-challenge")[0].TTL; got != tc.want {
			t.Errorf("TTL %d sent as %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestPresent_TTLFromEnv(t *testing.T) {
	t.Setenv("PANELDNS_TOKEN", "1|pdns_test")
	t.Setenv("PANELDNS_TTL", "120")
	cfg := NewDefaultConfig()
	if cfg.TTL != 120 {
		t.Errorf("TTL = %d, want 120", cfg.TTL)
	}
}

func TestPresent_ApprovalQueueIsAnError(t *testing.T) {
	s := stub.New(t, "example.com")
	s.QueueWrites = true
	p := newTestProvider(t, s)
	err := p.ExecPresent("_acme-challenge.example.com.", "v")
	if err == nil || !strings.Contains(err.Error(), "approval") {
		t.Fatalf("want approval error, got %v", err)
	}
}

func TestPresent_SurfacesPanelDNSError(t *testing.T) {
	s := stub.New(t, "example.com")
	s.RefuseCreate = map[string]any{"error": "Record type TXT is not allowed on this package."}
	p := newTestProvider(t, s)
	err := p.ExecPresent("_acme-challenge.example.com", "v")
	if err == nil || !strings.Contains(err.Error(), "422") || !strings.Contains(err.Error(), "not allowed on this package") {
		t.Fatalf("want 422 with PanelDNS's message, got %v", err)
	}
}

// A Present whose response was lost (the record was created, the client timed
// out) is retried by lego; PanelDNS refuses the second create as a duplicate,
// and the provider adopts the record its first create made.
func TestPresent_RetryAfterLostResponseAdoptsRecord(t *testing.T) {
	noCNAME(t)
	s := stub.New(t, "example.com")
	s.LoseNextCreate = true
	p := newTestProvider(t, s)
	info := dns01.GetChallengeInfo("example.com", "token.keyauth")

	if err := p.Present("example.com", "token", "token.keyauth"); err == nil {
		t.Fatal("first Present: want an error for the lost response")
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 1 {
		t.Fatalf("after the lost response: want the 1 record it created, got %+v", got)
	}

	if err := p.Present("example.com", "token", "token.keyauth"); err != nil {
		t.Fatalf("retried Present: %v", err)
	}
	got := s.TXT("example.com", "_acme-challenge")
	if len(got) != 1 || got[0].Content != info.Value {
		t.Fatalf("after the retry: want exactly the 1 record, got %+v", got)
	}
	if len(s.RecordPages) != 0 {
		t.Errorf("adopted by record_id, want no record listing, got %v", s.RecordPages)
	}

	if err := p.CleanUp("example.com", "token", "token.keyauth"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if fmt.Sprint(s.Deleted) != fmt.Sprint([]int{got[0].ID}) {
		t.Errorf("want exactly one DELETE of record %d, got %v", got[0].ID, s.Deleted)
	}
	if left := s.Records(); len(left) != 0 {
		t.Errorf("want no record left, got %+v", left)
	}
}

// PanelDNS before DUP-RECORD-02 sends no reason or record_id: the record is
// found by its value, and only that record is cleaned up.
func TestPresent_RetryAgainstLegacyDuplicateFindsByValue(t *testing.T) {
	s := stub.New(t, "example.com")
	s.LegacyDuplicate = true
	s.LoseNextCreate = true
	other := s.Add("example.com", "_acme-challenge", "TXT", "the-other-challenge")
	p := newTestProvider(t, s)

	if err := p.ExecPresent("_acme-challenge.example.com", "mine"); err == nil {
		t.Fatal("first Present: want an error for the lost response")
	}
	if err := p.ExecPresent("_acme-challenge.example.com", "mine"); err != nil {
		t.Fatalf("retried Present: %v", err)
	}
	if len(s.RecordPages) != 1 {
		t.Errorf("want one record listing to find the value, got %v", s.RecordPages)
	}
	if err := p.ExecCleanup("_acme-challenge.example.com", "mine"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if left := s.Records(); len(left) != 1 || left[0].ID != other {
		t.Errorf("want only the other challenge's record left, got %+v", left)
	}
	if len(s.Deleted) != 1 {
		t.Errorf("want exactly one DELETE, got %v", s.Deleted)
	}
}

func TestPresent_OtherUnprocessableIsAnError(t *testing.T) {
	for name, refusal := range map[string]map[string]any{
		"with another reason": {"error": "Record type TXT is not allowed on this package.", "reason": "type_not_allowed"},
		"without a reason":    {"error": "Record limit reached."},
		// duplicate_record naming no record, and no record holds the value.
		"duplicate without an id": {"error": "This zone already has the record.", "reason": "duplicate_record"},
	} {
		t.Run(name, func(t *testing.T) {
			s := stub.New(t, "example.com")
			s.RefuseCreate = refusal
			p := newTestProvider(t, s)
			err := p.ExecPresent("_acme-challenge.example.com", "v")
			if err == nil || !strings.Contains(err.Error(), "422") || !strings.Contains(err.Error(), refusal["error"].(string)) {
				t.Fatalf("want the 422 as an error, got %v", err)
			}
			if _, ok := refusal["reason"]; ok && refusal["reason"] != "duplicate_record" && len(s.RecordPages) != 0 {
				t.Errorf("another reason: want no record listing, got %v", s.RecordPages)
			}
			if err := p.ExecCleanup("_acme-challenge.example.com", "v"); err != nil {
				t.Fatalf("CleanUp: %v", err)
			}
			if len(s.Deleted) != 0 {
				t.Errorf("nothing was created, want no DELETE, got %v", s.Deleted)
			}
		})
	}
}

func TestBadToken(t *testing.T) {
	s := stub.New(t, "example.com")
	cfg := NewDefaultConfig()
	cfg.APIURL, cfg.APIToken, cfg.HTTPClient = s.URL, "wrong", s.Client()
	p, _ := NewDNSProviderConfig(cfg)
	err := p.ExecPresent("_acme-challenge.example.com", "v")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want 401 error, got %v", err)
	}
}

func TestNewDNSProvider_MissingToken(t *testing.T) {
	t.Setenv("PANELDNS_TOKEN", "")
	if _, err := NewDNSProvider(); err == nil {
		t.Fatal("expected error when token is missing")
	}
}

func TestNormaliseFQDN(t *testing.T) {
	for in, want := range map[string]string{
		"_acme-challenge.example.com.":  "_acme-challenge.example.com",
		"_acme-challenge.example.com":   "_acme-challenge.example.com",
		"_acme-challenge.Example.COM..": "_acme-challenge.example.com",
	} {
		if got := normaliseFQDN(in); got != want {
			t.Errorf("normaliseFQDN(%q) = %q, want %q", in, got, want)
		}
	}
}

// The remembered ID can go stale (a zone sync may store the record under a
// new ID); a 404 on it must fall back to the value search, not report success.
func TestCleanUp_StaleRememberedIDFallsBackToValue(t *testing.T) {
	noCNAME(t)
	s := stub.New(t, "example.com")
	p := newTestProvider(t, s)
	if err := p.Present("example.com", "tok", "keyAuth"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	value := dns01.GetChallengeInfo("example.com", "keyAuth").Value
	key := cacheKey("_acme-challenge.example.com", value)
	p.recordIDs[key] = createdRecord{zoneID: 1, recordID: 999999}

	if err := p.CleanUp("example.com", "tok", "keyAuth"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind after stale-ID cleanup: %+v", got)
	}
}
