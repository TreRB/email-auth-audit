// Package httpfetch provides a tiny HTTP GET wrapper used to fetch the
// MTA-STS policy file. Kept as an interface so tests can stub it.
package httpfetch

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"time"
)

// Response is the subset of http.Response we care about.
type Response struct {
	Status     int
	TLS        bool
	Body       string
	ContentLen int64
}

// Fetcher retrieves a URL over HTTPS.
type Fetcher interface {
	Get(ctx context.Context, url string) (*Response, error)
}

// HTTPFetcher wraps *http.Client with a fixed read cap.
type HTTPFetcher struct {
	Client  *http.Client
	MaxRead int64
}

// New builds an HTTPFetcher with timeout and MaxRead (65 KiB by default).
func New(timeout time.Duration) *HTTPFetcher {
	return &HTTPFetcher{
		Client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				return nil
			},
		},
		MaxRead: 65 * 1024,
	}
}

// Get implements Fetcher.
func (h *HTTPFetcher) Get(ctx context.Context, url string) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "valtik-email-auth-audit/0.1.0")
	resp, err := h.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	max := h.MaxRead
	if max <= 0 {
		max = 65 * 1024
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, max))
	return &Response{
		Status:     resp.StatusCode,
		TLS:        resp.TLS != nil,
		Body:       string(body),
		ContentLen: resp.ContentLength,
	}, nil
}

// MockFetcher is a map-backed Fetcher for tests.
type MockFetcher struct {
	Responses map[string]*Response
	Errors    map[string]error
}

// NewMock builds an empty MockFetcher.
func NewMock() *MockFetcher {
	return &MockFetcher{
		Responses: map[string]*Response{},
		Errors:    map[string]error{},
	}
}

// Get implements Fetcher.
func (m *MockFetcher) Get(_ context.Context, url string) (*Response, error) {
	if err, ok := m.Errors[url]; ok {
		return nil, err
	}
	if r, ok := m.Responses[url]; ok {
		return r, nil
	}
	return nil, errors.New("mock: no response for " + url)
}
