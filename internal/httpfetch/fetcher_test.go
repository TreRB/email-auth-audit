package httpfetch

import (
	"context"
	"errors"
	"testing"
)

func TestMockReturnsResponse(t *testing.T) {
	m := NewMock()
	m.Responses["https://example.com/"] = &Response{Status: 200, TLS: true, Body: "ok"}
	got, err := m.Get(context.Background(), "https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != 200 || got.Body != "ok" || !got.TLS {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestMockErrorsPassThrough(t *testing.T) {
	m := NewMock()
	m.Errors["https://fail/"] = errors.New("refused")
	_, err := m.Get(context.Background(), "https://fail/")
	if err == nil || err.Error() != "refused" {
		t.Fatalf("want refused, got %v", err)
	}
}

func TestMockUnknownURL(t *testing.T) {
	m := NewMock()
	_, err := m.Get(context.Background(), "https://unknown/")
	if err == nil {
		t.Fatal("want error for unknown URL")
	}
}
