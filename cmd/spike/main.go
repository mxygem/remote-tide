// Command spike is the Phase 0 TIDAL probe. It is throwaway code that answers
// two questions before the app is built:
//
//  1. Can a third-party app use the playQueues endpoints at all?
//  2. How does a track added to a playlist behave while that playlist plays?
//
// Run it with TIDAL_CLIENT_ID set. The first run opens a PKCE login and stores
// the refresh token in a local file. Later runs reuse and refresh that token.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	authorizeURL = "https://login.tidal.com/authorize"
	tokenURL     = "https://auth.tidal.com/v1/oauth2/token"
	apiBase      = "https://openapi.tidal.com/v2"
	jsonAPI      = "application/vnd.api+json"
)

// tokenFile is what we persist between runs. Keep it out of git (see .gitignore).
type tokenFile struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	Expiry       time.Time `json:"expiry"`
	Scope        string    `json:"scope,omitempty"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

type config struct {
	clientID  string
	redirect  string
	scopes    string
	tokenPath string
	country   string
}

func main() {
	var (
		query      = flag.String("q", "Radiohead", "search query for the probe track")
		playlistID = flag.String("playlist", "", "existing playlist id to use; empty creates a spike playlist")
		steps      = flag.String("steps", "search,queue,playlist", "comma-separated probes to run")
		mode       = flag.String("mode", "ADD_TO_BACK", "playQueue future-add mode")
		forceLogin = flag.Bool("login", false, "ignore the stored token and log in again")
	)
	flag.Parse()

	cfg := config{
		clientID:  os.Getenv("TIDAL_CLIENT_ID"),
		redirect:  envOr("TIDAL_REDIRECT_URI", "http://127.0.0.1:8080/callback"),
		scopes:    envOr("TIDAL_SCOPES", "user.read playlists.read playlists.write search.read playback"),
		tokenPath: envOr("TIDAL_TOKEN_FILE", ".tidal-token.json"),
		country:   envOr("TIDAL_COUNTRY", "US"),
	}
	if cfg.clientID == "" {
		log.Fatal("set TIDAL_CLIENT_ID to your TIDAL developer app's client ID")
	}

	tok, err := ensureToken(cfg, *forceLogin)
	if err != nil {
		log.Fatalf("auth: %v", err)
	}
	fmt.Printf("token ok, expires %s, scopes granted: %q\n\n", tok.Expiry.Format(time.RFC3339), tok.Scope)

	trackID := ""
	for _, step := range strings.Split(*steps, ",") {
		switch strings.TrimSpace(step) {
		case "search":
			trackID = probeSearch(cfg, tok, *query)
		case "queue":
			if trackID == "" {
				trackID = probeSearch(cfg, tok, *query)
			}
			probeQueue(tok, trackID, *mode)
		case "playlist":
			if trackID == "" {
				trackID = probeSearch(cfg, tok, *query)
			}
			probePlaylist(tok, trackID, *playlistID)
		}
		fmt.Println()
	}
}

// ensureToken returns a usable access token, logging in or refreshing as needed.
func ensureToken(cfg config, forceLogin bool) (*tokenFile, error) {
	var tok *tokenFile
	if !forceLogin {
		if raw, err := os.ReadFile(cfg.tokenPath); err == nil {
			tok = &tokenFile{}
			if err := json.Unmarshal(raw, tok); err != nil {
				return nil, fmt.Errorf("read %s: %w", cfg.tokenPath, err)
			}
		}
	}
	if tok == nil {
		fresh, err := login(cfg)
		if err != nil {
			return nil, err
		}
		tok = fresh
	} else if time.Until(tok.Expiry) < time.Minute {
		refreshed, err := refresh(cfg, tok.RefreshToken)
		if err != nil {
			return nil, err
		}
		tok = refreshed
	}
	return tok, saveToken(cfg.tokenPath, tok)
}

// login runs the authorization code flow with PKCE against a loopback listener.
func login(cfg config) (*tokenFile, error) {
	verifier, err := randomString(64)
	if err != nil {
		return nil, err
	}
	state, err := randomString(16)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	redirectURL, err := url.Parse(cfg.redirect)
	if err != nil {
		return nil, fmt.Errorf("TIDAL_REDIRECT_URI: %w", err)
	}

	auth, _ := url.Parse(authorizeURL)
	q := auth.Query()
	q.Set("client_id", cfg.clientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", cfg.redirect)
	q.Set("scope", cfg.scopes)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	auth.RawQuery = q.Encode()

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(redirectURL.Path, func(w http.ResponseWriter, r *http.Request) {
		params := r.URL.Query()
		switch {
		case params.Get("state") != state:
			http.Error(w, "state mismatch", http.StatusBadRequest)
			errCh <- errors.New("callback state did not match; possible CSRF, aborting")
		case params.Get("error") != "":
			http.Error(w, "login failed", http.StatusBadRequest)
			errCh <- fmt.Errorf("authorization error: %s", params.Get("error"))
		default:
			fmt.Fprintln(w, "TIDAL login received. You can close this tab.")
			codeCh <- params.Get("code")
		}
	})
	srv := &http.Server{Addr: redirectURL.Host, Handler: mux}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	defer srv.Close()

	fmt.Printf("Open this URL in your browser and approve access:\n\n%s\n\nWaiting for the redirect...\n", auth.String())

	var code string
	select {
	case code = <-codeCh:
	case err := <-errCh:
		return nil, err
	case <-time.After(5 * time.Minute):
		return nil, errors.New("timed out waiting for the browser login")
	}

	return exchange(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {cfg.redirect},
		"client_id":     {cfg.clientID},
		"code_verifier": {verifier},
	})
}

func refresh(cfg config, refreshToken string) (*tokenFile, error) {
	fresh, err := exchange(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {cfg.clientID},
	})
	if err != nil {
		return nil, err
	}
	// The token endpoint may or may not rotate the refresh token. Keep the old one if it does not send a new one.
	if fresh.RefreshToken == "" {
		fresh.RefreshToken = refreshToken
	}
	return fresh, nil
}

func exchange(form url.Values) (*tokenFile, error) {
	resp, err := http.PostForm(tokenURL, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, truncate(body, 400))
	}
	var t tokenResponse
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	return &tokenFile{
		AccessToken:  t.AccessToken,
		RefreshToken: t.RefreshToken,
		Expiry:       time.Now().Add(time.Duration(t.ExpiresIn) * time.Second),
		Scope:        t.Scope,
	}, nil
}

func saveToken(path string, tok *tokenFile) error {
	raw, err := json.MarshalIndent(tok, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// probeSearch finds one track id for the query. It returns "" if none is found.
func probeSearch(cfg config, tok *tokenFile, query string) string {
	fmt.Printf("== search %q\n", query)
	status, body, err := api(tok, http.MethodGet, "/searchResults", url.Values{
		"filter[query]": {query},
		"countryCode":   {cfg.country},
		"include":       {"tracks"},
	}, nil)
	if err != nil {
		fmt.Println("error:", err)
		return ""
	}
	fmt.Printf("status %d\n%s\n", status, truncate(body, 300))
	var doc any
	if json.Unmarshal(body, &doc) != nil {
		return ""
	}
	id := findFirstID(doc, "tracks")
	fmt.Printf("first track id: %q\n", id)
	return id
}

// probeQueue tests the playQueues endpoints: create a queue, then add a track to its future.
func probeQueue(tok *tokenFile, trackID, mode string) {
	fmt.Println("== playQueues: create queue")
	createBody := map[string]any{"data": map[string]any{"type": "playQueues"}}
	status, body, err := api(tok, http.MethodPost, "/playQueues", nil, createBody)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("status %d\n%s\n", status, truncate(body, 400))
	queueID := findFirstID(decode(body), "playQueues")
	if queueID == "" {
		fmt.Println("no queue id returned; stopping queue probe")
		return
	}
	fmt.Printf("queue id %s\n\n", queueID)

	if trackID == "" {
		fmt.Println("no track id; skipping future-add")
		return
	}
	fmt.Printf("== playQueues: POST future relationship (track %s, mode %s)\n", trackID, mode)
	addBody := map[string]any{
		"data": []map[string]any{{"id": trackID, "type": "tracks"}},
		"meta": map[string]any{"mode": mode},
	}
	status, body, err = api(tok, http.MethodPost, "/playQueues/"+queueID+"/relationships/future", nil, addBody)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("status %d\n%s\n\n", status, truncate(body, 400))

	fmt.Println("== playQueues: GET future relationship")
	status, body, err = api(tok, http.MethodGet, "/playQueues/"+queueID+"/relationships/future", nil, nil)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("status %d\n%s\n", status, truncate(body, 400))
}

// probePlaylist adds a track to a playlist and times the call. Watch the iOS app to see when it shows up.
func probePlaylist(tok *tokenFile, trackID, playlistID string) {
	if playlistID == "" {
		fmt.Println("== playlists: create spike playlist")
		createBody := map[string]any{"data": map[string]any{
			"type":       "playlists",
			"attributes": map[string]any{"name": "Rider Requests (spike)", "description": "Phase 0 spike. Safe to delete.", "accessType": "UNLISTED"},
		}}
		status, body, err := api(tok, http.MethodPost, "/playlists", nil, createBody)
		if err != nil {
			fmt.Println("error:", err)
			return
		}
		fmt.Printf("status %d\n%s\n", status, truncate(body, 300))
		playlistID = findFirstID(decode(body), "playlists")
		if playlistID == "" {
			fmt.Println("no playlist id returned; stopping playlist probe")
			return
		}
	}
	fmt.Printf("playlist id %s\n", playlistID)
	if trackID == "" {
		fmt.Println("no track id; skipping add")
		return
	}

	fmt.Printf("== playlists: POST items (track %s) at %s\n", trackID, time.Now().Format("15:04:05.000"))
	addBody := map[string]any{"data": []map[string]any{{"id": trackID, "type": "tracks"}}}
	start := time.Now()
	status, body, err := api(tok, http.MethodPost, "/playlists/"+playlistID+"/relationships/items", nil, addBody)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("status %d in %s\n%s\n", status, time.Since(start).Round(time.Millisecond), truncate(body, 300))
}

// api performs one JSON:API request. Mutations carry an Idempotency-Key.
func api(tok *tokenFile, method, path string, query url.Values, body any) (int, []byte, error) {
	target := apiBase + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	var key string
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
		key, err = randomString(16)
		if err != nil {
			return 0, nil, err
		}
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Accept", jsonAPI)
	if body != nil {
		req.Header.Set("Content-Type", jsonAPI)
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	return resp.StatusCode, out, err
}

// findFirstID walks a decoded JSON:API document and returns the first object of the given type.
func findFirstID(v any, typ string) string {
	switch t := v.(type) {
	case map[string]any:
		if t["type"] == typ {
			if id, ok := t["id"].(string); ok {
				return id
			}
		}
		for _, child := range t {
			if id := findFirstID(child, typ); id != "" {
				return id
			}
		}
	case []any:
		for _, child := range t {
			if id := findFirstID(child, typ); id != "" {
				return id
			}
		}
	}
	return ""
}

func decode(raw []byte) any {
	var v any
	_ = json.Unmarshal(raw, &v)
	return v
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b)[:n], nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "...(truncated)"
}
