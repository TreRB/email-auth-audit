package dnsutil

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestMockTXT(t *testing.T) {
	m := NewMock()
	m.SetTXT("example.com", "hello", "world")
	got, err := m.LookupTXT(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "hello" {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestMockMissingReturnsNotFound(t *testing.T) {
	m := NewMock()
	_, err := m.LookupTXT(context.Background(), "missing.example.com")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("want IsNotFound, got %v", err)
	}
}

func TestMockForcedError(t *testing.T) {
	m := NewMock()
	m.SetErr("TXT:err.example.com", errors.New("timeout"))
	_, err := m.LookupTXT(context.Background(), "err.example.com")
	if err == nil || err.Error() != "timeout" {
		t.Fatalf("want timeout error, got %v", err)
	}
}
