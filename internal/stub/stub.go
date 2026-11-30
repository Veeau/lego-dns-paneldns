// Package stub is an in-memory stand-in for the parts of the PanelDNS v1 API
// the provider uses, for tests only. It follows PanelDNS 3.152.0, and
// DUP-RECORD-02 for the duplicate refusal:
//
//   - GET /api/v1/zones?name=<zone> matches the name exactly (no trailing dot).
//   - GET /api/v1/zones/{id}/records honours per_page (1-500, default 200) and page,
//     and answers {"ok":true,"data":[...],"meta":{"page","per_page","total"}}.
//   - POST /api/v1/zones/{id}/records needs name, type, content and ttl 60-86400 (else 422)
//     and refuses a duplicate name+type+content with 422, "reason":"duplicate_record"
//     and the existing record's "record_id".
//   - DELETE /api/v1/zones/{id}/records/{rid} answers 200 {"ok":true,"data":null}, or 404 for an unknown record.
package stub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Record is a stored DNS record.
type Record struct {
	ID      int    `json:"id"`
	ZoneID  int    `json:"zone_id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

// Server is a fake PanelDNS.
type Server struct {
	*httptest.Server
	Token string

	mu      sync.Mutex
	zones   map[string]int // name -> id
	records map[int]*Record
	nextID  int

	// ZoneQueries records every ?name= the provider asked for.
	ZoneQueries []string
	// RecordPages records every "page/per_page" listing request.
	RecordPages []string
	// Deleted records the IDs passed to DELETE.
	Deleted []int
	// QueueWrites makes record writes answer 202, as PanelDNS does when the
	// org's approval workflow queues the token user's changes.
	QueueWrites bool
	// LoseNextCreate stores the next created record, then closes the
	// connection without a response: the client never learns it succeeded.
	LoseNextCreate bool
	// LegacyDuplicate answers a duplicate with a bare 422 (no reason or
	// record_id), as PanelDNS did before DUP-RECORD-02.
	LegacyDuplicate bool
	// RefuseCreate, when set, is the body of a 422 every create answers
	// ("error" and optionally "reason").
	RefuseCreate map[string]any
	// Creates counts POST /records requests.
	Creates int
}

// New starts a stub holding the given zones (IDs from 1 in order).
func New(t *testing.T, zones ...string) *Server {
	t.Helper()
	s := &Server{Token: "1|pdns_test", zones: map[string]int{}, records: map[int]*Record{}, nextID: 1000}
	for i, z := range zones {
		s.zones[z] = i + 1
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.Close)
	return s
}

// Add stores a record directly and returns its ID.
func (s *Server) Add(zone, name, typ, content string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	s.records[s.nextID] = &Record{ID: s.nextID, ZoneID: s.zones[zone], Name: name, Type: typ, Content: content, TTL: 3600}
	return s.nextID
}

// TXT returns the TXT records stored in zone at name, sorted by ID.
func (s *Server) TXT(zone, name string) []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Record
	for _, r := range s.records {
		if r.ZoneID == s.zones[zone] && r.Type == "TXT" && r.Name == name {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Records returns every stored record, sorted by ID.
func (s *Server) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg, "code": code})
}

func (s *Server) ok(w http.ResponseWriter, code int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	body["ok"] = true
	_ = json.NewEncoder(w).Encode(body)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+s.Token {
		s.fail(w, http.StatusUnauthorized, "Unauthenticated.")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// api v1 zones [id] [records] [rid]
	if len(parts) < 3 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "zones" {
		s.fail(w, http.StatusNotFound, "Not found.")
		return
	}

	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		name := r.URL.Query().Get("name")
		s.ZoneQueries = append(s.ZoneQueries, name)
		data := []map[string]any{}
		if id, ok := s.zones[strings.ToLower(strings.TrimSpace(name))]; ok {
			data = append(data, map[string]any{"id": id, "name": strings.ToLower(name)})
		}
		s.ok(w, http.StatusOK, map[string]any{"data": data, "meta": map[string]any{"page": 1, "per_page": 50, "total": len(data)}})

	case len(parts) == 5 && parts[4] == "records":
		zoneID, _ := strconv.Atoi(parts[3])
		if !s.zoneExists(zoneID) {
			s.fail(w, http.StatusNotFound, "Not found.")
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.list(w, r, zoneID)
		case http.MethodPost:
			s.create(w, r, zoneID)
		default:
			s.fail(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}

	case len(parts) == 6 && parts[4] == "records" && r.Method == http.MethodDelete:
		zoneID, _ := strconv.Atoi(parts[3])
		rid, _ := strconv.Atoi(parts[5])
		s.Deleted = append(s.Deleted, rid)
		rec, ok := s.records[rid]
		if !ok || rec.ZoneID != zoneID {
			s.fail(w, http.StatusNotFound, "Not found.")
			return
		}
		if s.QueueWrites {
			s.ok(w, http.StatusAccepted, map[string]any{"data": map[string]any{"pending_change_id": 1}})
			return
		}
		delete(s.records, rid)
		s.ok(w, http.StatusOK, map[string]any{"data": nil})

	default:
		s.fail(w, http.StatusNotFound, "Not found.")
	}
}

func (s *Server) zoneExists(id int) bool {
	for _, zid := range s.zones {
		if zid == id {
			return true
		}
	}
	return false
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, zoneID int) {
	perPage := 200
	if v := r.URL.Query().Get("per_page"); v != "" {
		perPage, _ = strconv.Atoi(v)
	}
	perPage = min(500, max(1, perPage))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(1, page)
	s.RecordPages = append(s.RecordPages, fmt.Sprintf("%d/%d", page, perPage))

	var all []*Record
	for _, rec := range s.records {
		if rec.ZoneID == zoneID {
			all = append(all, rec)
		}
	}
	// PanelDNS orders by type then name; ID breaks ties so pages are stable.
	sort.Slice(all, func(i, j int) bool {
		if all[i].Type != all[j].Type {
			return all[i].Type < all[j].Type
		}
		if all[i].Name != all[j].Name {
			return all[i].Name < all[j].Name
		}
		return all[i].ID < all[j].ID
	})
	start := min(len(all), (page-1)*perPage)
	end := min(len(all), start+perPage)
	data := []*Record{}
	data = append(data, all[start:end]...)
	s.ok(w, http.StatusOK, map[string]any{"data": data, "meta": map[string]any{"page": page, "per_page": perPage, "total": len(all)}})
}

func (s *Server) create(w http.ResponseWriter, r *http.Request, zoneID int) {
	var in struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
		TTL     *int   `json:"ttl"`
	}
	s.Creates++
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		s.fail(w, http.StatusUnprocessableEntity, "Invalid JSON.")
		return
	}
	switch {
	case in.Name == "" || in.Type == "" || in.Content == "":
		s.fail(w, http.StatusUnprocessableEntity, "The name, type and content fields are required.")
		return
	case in.TTL == nil || *in.TTL < 60 || *in.TTL > 86400:
		s.fail(w, http.StatusUnprocessableEntity, "The ttl field must be between 60 and 86400.")
		return
	case strings.HasSuffix(in.Name, "."):
		s.fail(w, http.StatusUnprocessableEntity, "Record name must be relative to the zone.")
		return
	}
	if s.RefuseCreate != nil {
		body := map[string]any{"ok": false, "code": http.StatusUnprocessableEntity}
		for k, v := range s.RefuseCreate {
			body[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(body)
		return
	}
	for _, rec := range s.records {
		if rec.ZoneID == zoneID && rec.Name == in.Name && rec.Type == in.Type && rec.Content == in.Content {
			msg := fmt.Sprintf("This zone already has the record %s %s %s. A zone holds each record once: edit the existing record to change its TTL.", in.Name, in.Type, in.Content)
			if s.LegacyDuplicate {
				s.fail(w, http.StatusUnprocessableEntity, msg)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg, "code": http.StatusUnprocessableEntity,
				"reason": "duplicate_record", "record_id": rec.ID})
			return
		}
	}
	if s.QueueWrites {
		s.ok(w, http.StatusAccepted, map[string]any{"data": map[string]any{"pending_change_id": 1, "action": "create", "status": "pending"}})
		return
	}
	s.nextID++
	rec := &Record{ID: s.nextID, ZoneID: zoneID, Name: in.Name, Type: in.Type, Content: in.Content, TTL: *in.TTL}
	s.records[rec.ID] = rec
	if s.LoseNextCreate {
		// Stored, but the client never hears back: close with no response.
		s.LoseNextCreate = false
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	s.ok(w, http.StatusCreated, map[string]any{"data": rec})
}
