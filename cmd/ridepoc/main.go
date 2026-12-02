// Command ridepoc is the Phase 1 proof of concept: riders search for a track
// and request it, the request is appended to a TIDAL playlist, and the ride
// display shows the requests in order.
//
// Limit: TIDAL does not push playlist changes into a playing queue (see the
// spike notes), so the host reloads the playlist in the TIDAL app to play
// requests. The "up next" card shows the oldest request not yet marked played.
//
// Run it with TIDAL_CLIENT_ID set and a stored login from cmd/spike:
//
//	TIDAL_CLIENT_ID=... go run ./cmd/ridepoc -playlist <playlist id>
package main

import (
	"embed"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"

	"remote-tide/internal/tidal"
)

//go:embed rider.html
var riderFS embed.FS

type request struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

type server struct {
	tidal       *tidal.Client
	playlistID  string
	displayHTML string

	mu        sync.Mutex
	queue     []request       // requests not yet marked played, oldest first
	requested map[string]bool // track IDs ever requested this run, to block duplicates
}

func main() {
	var (
		addr        = flag.String("addr", defaultAddr(), "listen address")
		playlistID  = flag.String("playlist", "", "TIDAL playlist id that requests are appended to (required)")
		tokenPath   = flag.String("token", envOr("TIDAL_TOKEN_FILE", ".tidal-token.json"), "stored TIDAL token file")
		displayPath = flag.String("display", "ride-display.html", "path to the display page")
	)
	flag.Parse()

	clientID := os.Getenv("TIDAL_CLIENT_ID")
	if clientID == "" {
		log.Fatal("set TIDAL_CLIENT_ID")
	}
	if *playlistID == "" {
		log.Fatal("set -playlist to the playlist id requests are added to")
	}
	// On Fly the token comes from a secret instead of a file on disk.
	if raw := os.Getenv("TIDAL_TOKEN_JSON"); raw != "" {
		if err := os.WriteFile(*tokenPath, []byte(raw), 0o600); err != nil {
			log.Fatalf("write token from TIDAL_TOKEN_JSON: %v", err)
		}
	}
	client, err := tidal.New(clientID, *tokenPath, envOr("TIDAL_COUNTRY", "US"))
	if err != nil {
		log.Fatal(err)
	}
	display, err := os.ReadFile(*displayPath)
	if err != nil {
		log.Fatalf("read display page: %v", err)
	}

	s := &server{
		tidal:       client,
		playlistID:  *playlistID,
		displayHTML: string(display),
		requested:   map[string]bool{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.rider)
	mux.HandleFunc("GET /display", s.displayPage)
	mux.HandleFunc("GET /config", s.config)
	mux.HandleFunc("GET /now", s.now)
	mux.HandleFunc("GET /api/search", s.search)
	mux.HandleFunc("POST /api/request", s.requestTrack)
	mux.HandleFunc("POST /api/played", s.played)

	log.Printf("ride POC on http://localhost%s  (rider: /  display: /display)", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func (s *server) rider(w http.ResponseWriter, r *http.Request) {
	page, err := riderFS.ReadFile("rider.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(page)
}

func (s *server) displayPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(s.displayHTML))
}

// config is the display's card list. Kept short; the display falls back to its own defaults if this fails.
func (s *server) config(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"cards": "Requests | Scan the code and pick a song\nQR | Scan to request a song",
		"secs":  8,
	})
}

// now is the display's up-next card: the oldest request not yet marked played.
func (s *server) now(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		writeJSON(w, map[string]any{"up_next": nil})
		return
	}
	writeJSON(w, map[string]any{"up_next": map[string]any{"title": s.queue[0].Title, "artist": ""}})
}

func (s *server) search(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeJSON(w, map[string]any{"tracks": []tidal.Track{}})
		return
	}
	tracks, err := s.tidal.Search(q, 10)
	if err != nil {
		httpError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, map[string]any{"tracks": tracks})
}

// requestTrack appends a track to the playlist and the up-next queue.
func (s *server) requestTrack(w http.ResponseWriter, r *http.Request) {
	var req request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		httpError(w, http.StatusBadRequest, errString("body must be JSON with id and title"))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.requested[req.ID] {
		writeJSON(w, map[string]any{"status": "duplicate"})
		return
	}
	if err := s.tidal.AppendToPlaylist(s.playlistID, req.ID); err != nil {
		httpError(w, http.StatusBadGateway, err)
		return
	}
	s.requested[req.ID] = true
	s.queue = append(s.queue, req)
	log.Printf("requested %q (%s)", req.Title, req.ID)
	writeJSON(w, map[string]any{"status": "added"})
}

// played drops the oldest request from the up-next queue. The host calls it after the track has played.
func (s *server) played(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) > 0 {
		log.Printf("played %q", s.queue[0].Title)
		s.queue = s.queue[1:]
	}
	writeJSON(w, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, err error) {
	log.Print(err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
}

type errString string

func (e errString) Error() string { return string(e) }

// defaultAddr listens on $PORT when the platform sets it (Fly does), else :8090.
func defaultAddr() string {
	if p := os.Getenv("PORT"); p != "" {
		return ":" + p
	}
	return ":8090"
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
