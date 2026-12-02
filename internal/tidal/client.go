// Package tidal is the minimal TIDAL Open API client the POC needs: stored
// login with refresh, track search, and appending tracks to a playlist.
package tidal

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

const (
	tokenURL = "https://auth.tidal.com/v1/oauth2/token"
	apiBase  = "https://openapi.tidal.com/v2"
	jsonAPI  = "application/vnd.api+json"
)

// Track is the subset of a TIDAL track the POC shows.
type Track struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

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

// Client holds the stored token and refreshes it when it is close to expiry.
type Client struct {
	ClientID  string
	TokenPath string
	Country   string

	mu  sync.Mutex
	tok tokenFile
}

// New loads the token file written by the spike's login. It does not log in.
func New(clientID, tokenPath, country string) (*Client, error) {
	raw, err := os.ReadFile(tokenPath)
	if err != nil {
		return nil, fmt.Errorf("no stored TIDAL login at %s (run cmd/spike first): %w", tokenPath, err)
	}
	c := &Client{ClientID: clientID, TokenPath: tokenPath, Country: country}
	if err := json.Unmarshal(raw, &c.tok); err != nil {
		return nil, fmt.Errorf("read %s: %w", tokenPath, err)
	}
	return c, nil
}

// Search returns up to limit tracks matching query.
func (c *Client) Search(query string, limit int) ([]Track, error) {
	status, body, err := c.do(http.MethodGet, "/searchResults", url.Values{
		"filter[query]": {query},
		"countryCode":   {c.Country},
		"include":       {"tracks"},
	}, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("search: TIDAL returned %d: %s", status, truncate(body, 200))
	}
	var doc struct {
		Included []struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			Attributes struct {
				Title string `json:"title"`
			} `json:"attributes"`
		} `json:"included"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("search: decode: %w", err)
	}
	var out []Track
	for _, inc := range doc.Included {
		if inc.Type != "tracks" {
			continue
		}
		out = append(out, Track{ID: inc.ID, Title: inc.Attributes.Title})
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// AppendToPlaylist adds one track to the end of a playlist.
func (c *Client) AppendToPlaylist(playlistID, trackID string) error {
	body := map[string]any{"data": []map[string]any{{"id": trackID, "type": "tracks"}}}
	status, resp, err := c.do(http.MethodPost, "/playlists/"+playlistID+"/relationships/items", nil, body)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("append: TIDAL returned %d: %s", status, truncate(resp, 200))
	}
	return nil
}

// do performs one JSON:API request with a valid access token.
func (c *Client) do(method, path string, query url.Values, body any) (int, []byte, error) {
	token, err := c.accessToken()
	if err != nil {
		return 0, nil, err
	}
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
		key, err = randomHex(16)
		if err != nil {
			return 0, nil, err
		}
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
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

// accessToken returns a token that is valid for at least a minute, refreshing if needed.
func (c *Client) accessToken() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Until(c.tok.Expiry) >= time.Minute {
		return c.tok.AccessToken, nil
	}
	if c.tok.RefreshToken == "" {
		return "", errors.New("stored TIDAL token has no refresh token; log in again with cmd/spike -login")
	}
	resp, err := http.PostForm(tokenURL, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {c.tok.RefreshToken},
		"client_id":     {c.ClientID},
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("token refresh returned %d: %s", resp.StatusCode, truncate(raw, 200))
	}
	var t tokenResponse
	if err := json.Unmarshal(raw, &t); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	c.tok.AccessToken = t.AccessToken
	if t.RefreshToken != "" {
		c.tok.RefreshToken = t.RefreshToken
	}
	c.tok.Expiry = time.Now().Add(time.Duration(t.ExpiresIn) * time.Second)
	c.tok.Scope = t.Scope
	out, err := json.MarshalIndent(c.tok, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(c.TokenPath, out, 0o600); err != nil {
		return "", fmt.Errorf("save refreshed token: %w", err)
	}
	return c.tok.AccessToken, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "...(truncated)"
}
