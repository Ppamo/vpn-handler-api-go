package network

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchPublicIP(t *testing.T) {
	body, status := "", 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer server.Close()
	for _, tc := range []struct {
		body   string
		status int
		ok     bool
	}{
		{"192.0.2.20\n", 200, true}, {"192.0.2.20", 500, false}, {"2001:db8::1", 200, false},
		{"10.0.0.1", 200, false}, {"127.0.0.1", 200, false}, {"<html>", 200, false}, {"", 200, false},
	} {
		body, status = tc.body, tc.status
		ip, err := fetchPublicIP(context.Background(), &net.Dialer{}, server.URL)
		if (err == nil) != tc.ok || tc.ok && ip.String() != "192.0.2.20" {
			t.Errorf("%q %d: %v, %v", tc.body, tc.status, ip, err)
		}
	}
}
