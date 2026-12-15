package crl

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/wazuh/wazuh/tools/manager_benchmark/tool_simulator/internal/wire"
)

const (
	crlPEM  = "-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----\n"
	certPEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
)

// serve stands up a TLS server answering status/contentType/body and returns a client pointed at
// it plus a pointer to the method and path the server saw last.
func serve(t *testing.T, status int, contentType, body, prefix string) (*wire.Client, *[2]string) {
	t.Helper()
	got := &[2]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got[0], got[1] = r.Method, r.URL.Path
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	return wire.NewEnrollClient(u.Hostname(), port, 5*time.Second, false, prefix), got
}

func TestRequestSendsGetCrl(t *testing.T) {
	for _, tc := range []struct{ prefix, wantPath string }{
		{"", "/crl"},
		{"/wazuh", "/wazuh/crl"},
	} {
		c, got := serve(t, 200, "application/x-pem-file", crlPEM, tc.prefix)
		if _, err := Request(c, 1); err != nil {
			t.Fatalf("prefix %q: %v", tc.prefix, err)
		}
		if got[0] != "GET" || got[1] != tc.wantPath {
			t.Errorf("prefix %q: server saw %s %s, want GET %s", tc.prefix, got[0], got[1], tc.wantPath)
		}
	}
}

func TestRequestClassifiesAnswers(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		contentType string
		body        string
		protocolErr bool
	}{
		{"200 CRL", 200, "application/x-pem-file", crlPEM, false},
		{"200 media type normalised", 200, "Application/X-PEM-File; charset=utf-8", crlPEM, false},
		{"200 wrong media type", 200, "text/plain", crlPEM, true},
		{"200 certificate block only", 200, "application/x-pem-file", certPEM, true},
		{"404", 404, "application/json", `{"error":"not_found"}`, false},
		{"429", 429, "application/json", `{"error":"too_many_requests"}`, false},
		{"503", 503, "application/json", `{"error":"unavailable"}`, true},
		{"500", 500, "text/plain", "boom", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := serve(t, tc.status, tc.contentType, tc.body, "")
			res, err := Request(c, 1)
			if res.Status != tc.status {
				t.Errorf("Status = %d, want %d", res.Status, tc.status)
			}
			var perr *ErrProtocol
			if got := errors.As(err, &perr); got != tc.protocolErr {
				t.Errorf("err = %v, want protocol error %v", err, tc.protocolErr)
			}
			if !tc.protocolErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}
