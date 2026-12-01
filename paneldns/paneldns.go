// Package paneldns implements a lego DNS provider for PanelDNS.
// https://github.com/hostingsimple/lego-dns-paneldns
package paneldns

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/platform/config/env"
)

const (
	envAPIURL             = "PANELDNS_URL"
	envAPIToken           = "PANELDNS_TOKEN"
	envTTL                = "PANELDNS_TTL"
	envPropagationTimeout = "PANELDNS_PROPAGATION_TIMEOUT"
	envPollingInterval    = "PANELDNS_POLLING_INTERVAL"
	envHTTPTimeout        = "PANELDNS_HTTP_TIMEOUT"

	defaultAPIURL             = "https://app.paneldns.com"
	defaultTTL                = 60
	defaultHTTPTimeout        = 30 * time.Second
	defaultPropagationTimeout = 120 * time.Second
	defaultPollingInterval    = 5 * time.Second

	// PanelDNS rejects a record TTL outside 60-86400 seconds with 422.
	minTTL = 60
	maxTTL = 86400

	// recordsPerPage is the largest page GET /zones/{id}/records accepts.
	recordsPerPage = 500
	// maxRecordPages bounds the cleanup scan (500 x 200 = 100 000 records).
	maxRecordPages = 200
	// maxResponseBytes bounds how much of a response body is read.
	maxResponseBytes = 8 << 20
)

// Config holds the DNS provider configuration.
type Config struct {
	APIURL             string
	APIToken           string
	TTL                int
	PropagationTimeout time.Duration
	PollingInterval    time.Duration
	HTTPClient         *http.Client
}

// NewDefaultConfig returns a Config populated from environment variables.
func NewDefaultConfig() *Config {
	return &Config{
		APIURL:             env.GetOrDefaultString(envAPIURL, defaultAPIURL),
		APIToken:           os.Getenv(envAPIToken),
		TTL:                env.GetOrDefaultInt(envTTL, defaultTTL),
		PropagationTimeout: env.GetOrDefaultSecond(envPropagationTimeout, defaultPropagationTimeout),
		PollingInterval:    env.GetOrDefaultSecond(envPollingInterval, defaultPollingInterval),
		HTTPClient:         &http.Client{Timeout: env.GetOrDefaultSecond(envHTTPTimeout, defaultHTTPTimeout)},
	}
}

// DNSProvider implements challenge.Provider and challenge.ProviderTimeout for PanelDNS.
type DNSProvider struct {
	config *Config

	// recordIDs remembers the record each Present created, keyed by the
	// challenge FQDN and value, so CleanUp deletes exactly that record.
	// Two challenges for one name (example.com and *.example.com) share
	// an FQDN but never a value.
	recordIDs   map[string]createdRecord
	recordIDsMu sync.Mutex
}

type createdRecord struct {
	zoneID   int
	recordID int
}

// NewDNSProvider returns a DNSProvider using environment variables.
func NewDNSProvider() (*DNSProvider, error) {
	cfg := NewDefaultConfig()
	if cfg.APIToken == "" {
		return nil, fmt.Errorf("paneldns: %s environment variable is required", envAPIToken)
	}
	return NewDNSProviderConfig(cfg)
}

// NewDNSProviderConfig returns a DNSProvider from an explicit Config.
func NewDNSProviderConfig(config *Config) (*DNSProvider, error) {
	if config == nil {
		return nil, errors.New("paneldns: config is nil")
	}
	if config.APIToken == "" {
		return nil, errors.New("paneldns: API token is required")
	}
	if config.APIURL == "" {
		config.APIURL = defaultAPIURL
	}
	config.APIURL = strings.TrimRight(config.APIURL, "/")
	if _, err := url.ParseRequestURI(config.APIURL); err != nil {
		return nil, fmt.Errorf("paneldns: invalid %s: %w", envAPIURL, err)
	}
	config.TTL = clampTTL(config.TTL)
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &DNSProvider{config: config, recordIDs: map[string]createdRecord{}}, nil
}

func clampTTL(ttl int) int {
	switch {
	case ttl < minTTL:
		return minTTL
	case ttl > maxTTL:
		return maxTTL
	default:
		return ttl
	}
}

// Timeout returns propagation timeout and polling interval.
func (d *DNSProvider) Timeout() (timeout, interval time.Duration) {
	return d.config.PropagationTimeout, d.config.PollingInterval
}

// Present creates a TXT record for the DNS-01 challenge.
//
// The record is written at the effective FQDN: when _acme-challenge.<domain>
// is a CNAME to another zone, lego resolves it and the TXT record goes in the
// zone the CNAME points to.
func (d *DNSProvider) Present(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return d.present(info.EffectiveFQDN, info.Value)
}

// CleanUp removes the TXT record after validation.
func (d *DNSProvider) CleanUp(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return d.cleanup(info.EffectiveFQDN, info.Value)
}

// ExecPresent creates a TXT record from an FQDN and value, as passed by lego's
// exec provider (EXEC_PATH). The FQDN may or may not end in a dot.
func (d *DNSProvider) ExecPresent(fqdn, value string) error {
	return d.present(fqdn, value)
}

// ExecCleanup removes the TXT record created by ExecPresent. Each exec call is
// a separate process, so the record is found by its value.
func (d *DNSProvider) ExecCleanup(fqdn, value string) error {
	return d.cleanup(fqdn, value)
}

func (d *DNSProvider) present(fqdn, value string) error {
	fqdn = normaliseFQDN(fqdn)
	if fqdn == "" {
		return errors.New("paneldns: empty FQDN")
	}

	z, err := d.findZone(fqdn)
	if err != nil {
		return fmt.Errorf("paneldns: %w", err)
	}

	id, err := d.createRecord(z.ID, recordName(fqdn, z.Name), value)
	if err != nil {
		return fmt.Errorf("paneldns: create TXT record %q in zone %q: %w", fqdn, z.Name, err)
	}

	d.recordIDsMu.Lock()
	d.recordIDs[cacheKey(fqdn, value)] = createdRecord{zoneID: z.ID, recordID: id}
	d.recordIDsMu.Unlock()
	return nil
}

func (d *DNSProvider) cleanup(fqdn, value string) error {
	fqdn = normaliseFQDN(fqdn)
	key := cacheKey(fqdn, value)

	d.recordIDsMu.Lock()
	created, ok := d.recordIDs[key]
	d.recordIDsMu.Unlock()

	if ok && created.recordID > 0 {
		err := d.deleteRecord(created.zoneID, created.recordID)
		if err == nil {
			d.forget(key)
			return nil
		}
		if !isNotFound(err) {
			return fmt.Errorf("paneldns: delete record %d: %w", created.recordID, err)
		}
		// 404: that ID is gone, but a zone sync may have stored the record
		// under a new ID, so look for it by value below.
	}

	// Not created by this process (exec mode, a restart, or a 404 above): find it by value.
	z, err := d.findZone(fqdn)
	if err != nil {
		return fmt.Errorf("paneldns: %w", err)
	}
	ids, err := d.findRecords(z.ID, value)
	if err != nil {
		return fmt.Errorf("paneldns: %w", err)
	}
	for _, id := range ids {
		if err := d.deleteRecord(z.ID, id); err != nil && !isNotFound(err) {
			return fmt.Errorf("paneldns: delete record %d: %w", id, err)
		}
	}
	d.forget(key)
	return nil
}

func (d *DNSProvider) forget(key string) {
	d.recordIDsMu.Lock()
	delete(d.recordIDs, key)
	d.recordIDsMu.Unlock()
}

// normaliseFQDN lower-cases the name and strips any trailing dots, so
// "_acme-challenge.Example.com." and "_acme-challenge.example.com" compare equal
// and the zone lookup never sends a trailing dot (PanelDNS matches ?name= exactly).
func normaliseFQDN(fqdn string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(fqdn), "."))
}

func cacheKey(fqdn, value string) string {
	return fqdn + "|" + value
}

// recordName returns fqdn relative to zone, or "@" for the apex.
func recordName(fqdn, zone string) string {
	if fqdn == zone {
		return "@"
	}
	return strings.TrimSuffix(fqdn, "."+zone)
}

// ── API types ─────────────────────────────────────────────────────────────────

type pageMeta struct {
	Page    int `json:"page"`
	PerPage int `json:"per_page"`
	Total   int `json:"total"`
}

type zone struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

type record struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
}

type createRecordRequest struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

// reasonDuplicateRecord is the "reason" PanelDNS puts on the 422 refusing a
// record the zone already holds, with the existing record's "record_id".
const reasonDuplicateRecord = "duplicate_record"

// apiError is a non-2xx answer from PanelDNS.
type apiError struct {
	Status  int
	Message string
	// Reason and RecordID are PanelDNS's machine-readable refusal, when it
	// sends one ("reason":"duplicate_record" with "record_id").
	Reason   string
	RecordID int
}

func (e *apiError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("PanelDNS API returned HTTP %d", e.Status)
	}
	return fmt.Sprintf("PanelDNS API returned HTTP %d: %s", e.Status, e.Message)
}

func isNotFound(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// ── API helpers ───────────────────────────────────────────────────────────────

// findZone walks up the FQDN's labels and returns the longest zone PanelDNS
// holds that contains it.
func (d *DNSProvider) findZone(fqdn string) (zone, error) {
	labels := strings.Split(fqdn, ".")
	for i := 0; i < len(labels)-1; i++ {
		candidate := strings.Join(labels[i:], ".")
		zones, err := d.listZones(candidate)
		if err != nil {
			return zone{}, fmt.Errorf("look up zone %q: %w", candidate, err)
		}
		for _, z := range zones {
			if strings.EqualFold(strings.TrimSuffix(z.Name, "."), candidate) {
				z.Name = candidate
				return z, nil
			}
		}
	}
	return zone{}, fmt.Errorf("no PanelDNS zone found for %q; check the zone exists and the token's org owns it", fqdn)
}

func (d *DNSProvider) listZones(name string) ([]zone, error) {
	endpoint := fmt.Sprintf("%s/api/v1/zones?name=%s", d.config.APIURL, url.QueryEscape(name))

	var envelope struct {
		Data []zone `json:"data"`
	}
	if _, err := d.doRequest(http.MethodGet, endpoint, nil, &envelope); err != nil {
		return nil, err
	}
	return envelope.Data, nil
}

func (d *DNSProvider) createRecord(zoneID int, name, content string) (int, error) {
	endpoint := fmt.Sprintf("%s/api/v1/zones/%d/records", d.config.APIURL, zoneID)
	body := createRecordRequest{Type: "TXT", Name: name, Content: content, TTL: d.config.TTL}

	var envelope struct {
		Data record `json:"data"`
	}
	status, err := d.doRequest(http.MethodPost, endpoint, body, &envelope)
	if err != nil {
		if id, ok := d.adoptDuplicate(err, zoneID, content); ok {
			return id, nil
		}
		return 0, err
	}
	if status == http.StatusAccepted {
		// SEC-APPROVAL-GATE-01: the org queues API writes for an owner's approval,
		// so the record does not exist yet and the challenge cannot succeed.
		return 0, errors.New("PanelDNS queued the record for approval (HTTP 202); use a token whose user can write records without approval")
	}
	return envelope.Data.ID, nil
}

// adoptDuplicate returns the record the zone already holds when err is
// PanelDNS's 422 refusing the TXT record as a duplicate: an earlier Present
// whose response was lost (a timeout, a dropped connection) created it, and
// lego is trying again. The record is adopted, so CleanUp deletes it.
//
// PanelDNS names a duplicate with "reason":"duplicate_record" and its
// "record_id". Without a reason (older PanelDNS) the zone's records are
// searched for the value: a challenge value is a fresh random digest, so a TXT
// record holding it is the one an earlier Present made, never someone else's.
// Any other 422, and any other status, is not adopted.
func (d *DNSProvider) adoptDuplicate(err error, zoneID int, content string) (int, bool) {
	var ae *apiError
	if !errors.As(err, &ae) || ae.Status != http.StatusUnprocessableEntity {
		return 0, false
	}
	switch ae.Reason {
	case reasonDuplicateRecord:
		if ae.RecordID > 0 {
			return ae.RecordID, true
		}
	case "":
	default:
		return 0, false
	}
	ids, ferr := d.findRecords(zoneID, content)
	if ferr != nil || len(ids) == 0 {
		return 0, false
	}
	return ids[0], true
}

// findRecords pages through the zone's records and returns the IDs of the
// TXT records holding content. A challenge value is a fresh SHA-256 digest,
// so matching on content alone cannot hit another record.
func (d *DNSProvider) findRecords(zoneID int, content string) ([]int, error) {
	var ids []int
	for page := 1; page <= maxRecordPages; page++ {
		endpoint := fmt.Sprintf("%s/api/v1/zones/%d/records?per_page=%d&page=%d",
			d.config.APIURL, zoneID, recordsPerPage, page)

		var envelope struct {
			Data []record `json:"data"`
			Meta pageMeta `json:"meta"`
		}
		if _, err := d.doRequest(http.MethodGet, endpoint, nil, &envelope); err != nil {
			return nil, err
		}
		for _, r := range envelope.Data {
			if strings.EqualFold(r.Type, "TXT") && unquote(r.Content) == content {
				ids = append(ids, r.ID)
			}
		}

		perPage := envelope.Meta.PerPage
		if perPage <= 0 {
			perPage = recordsPerPage
		}
		if len(envelope.Data) == 0 || len(envelope.Data) < perPage || page*perPage >= envelope.Meta.Total {
			return ids, nil
		}
	}
	return ids, nil
}

// unquote strips the double quotes some DNS servers return around TXT data.
func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func (d *DNSProvider) deleteRecord(zoneID, recordID int) error {
	endpoint := fmt.Sprintf("%s/api/v1/zones/%d/records/%d", d.config.APIURL, zoneID, recordID)
	status, err := d.doRequest(http.MethodDelete, endpoint, nil, nil)
	if err != nil {
		return err
	}
	if status == http.StatusAccepted {
		return errors.New("PanelDNS queued the delete for approval (HTTP 202); the TXT record is still published")
	}
	return nil
}

func (d *DNSProvider) doRequest(method, endpoint string, body, result any) (int, error) {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, endpoint, reqBody)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+d.config.APIToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lego-dns-paneldns")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := d.config.HTTPClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, err
	}

	if resp.StatusCode >= 300 {
		ae := &apiError{Status: resp.StatusCode, Message: errorMessage(respBody)}
		var refusal struct {
			Reason   string `json:"reason"`
			RecordID int    `json:"record_id"`
		}
		if json.Unmarshal(respBody, &refusal) == nil {
			ae.Reason, ae.RecordID = refusal.Reason, refusal.RecordID
		}
		return resp.StatusCode, ae
	}

	if result != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, result); err != nil {
			return resp.StatusCode, fmt.Errorf("decode PanelDNS response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// errorMessage extracts PanelDNS's {"error": "..."} or Laravel's
// {"message": "..."} from an error body, falling back to a short raw excerpt.
func errorMessage(body []byte) string {
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if json.Unmarshal(body, &e) == nil {
		if e.Error != "" {
			if e.Reason == "token_restricted" {
				return e.Error + " (token_restricted: this API token is limited to certain zones and records; " +
					"create it with the \"ACME DNS-01\" preset for the zone being validated, " +
					"and for the CNAME target zone if the challenge is delegated)"
			}
			return e.Error
		}
		if e.Message != "" {
			return e.Message
		}
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
