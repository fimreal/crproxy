//go:build !lite
// +build !lite

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFindRegistryURL_WithDomainSuffix(t *testing.T) {
	// Ensure tests don't depend on external state.
	origSuffix := DomainSuffix
	t.Cleanup(func() { DomainSuffix = origSuffix })

	SetRegistryMap(map[string]string{
		"default": "https://registry-1.docker.io",
		"gcr":     "https://gcr.io",
	})

	DomainSuffix = "example.com"

	u, err := findRegistryURL("gcr.example.com")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got := u.String(); got != "https://gcr.io" {
		t.Fatalf("unexpected url: %s", got)
	}

	u, err = findRegistryURL("example.com")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got := u.String(); got != "https://registry-1.docker.io" {
		t.Fatalf("unexpected default url: %s", got)
	}
}

func TestFindRegistryURL_WithoutDomainSuffix(t *testing.T) {
	origSuffix := DomainSuffix
	t.Cleanup(func() { DomainSuffix = origSuffix })

	SetRegistryMap(map[string]string{
		"default": "https://registry-1.docker.io",
	})

	DomainSuffix = ""
	if _, err := findRegistryURL("anything.example.com"); err == nil {
		t.Fatalf("expected error when DomainSuffix is empty")
	}
}

func TestRedirectTransport_SameHostRelativeAndCrossHost(t *testing.T) {
	var cdnGotAuth string
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnGotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("cdn-payload"))
	}))
	defer cdn.Close()

	var sameHostGotAuth string
	var registryURL string
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/app/blobs/same-host":
			http.Redirect(w, r, registryURL+"/internal/blob", http.StatusTemporaryRedirect)
		case "/internal/blob":
			sameHostGotAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("same-host-payload"))
		case "/v2/app/blobs/relative":
			http.Redirect(w, r, "/internal/relative-blob", http.StatusFound)
		case "/internal/relative-blob":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("relative-payload"))
		case "/v2/app/blobs/cross-host":
			http.Redirect(w, r, cdn.URL+"/signed-object", http.StatusTemporaryRedirect)
		case "/v2/app/blobs/self-loop":
			http.Redirect(w, r, registryURL+"/v2/app/blobs/self-loop", http.StatusTemporaryRedirect)
		default:
			http.NotFound(w, r)
		}
	}))
	defer registry.Close()
	registryURL = registry.URL

	rt := &redirectTransport{transport: http.DefaultTransport}
	do := func(path string) (*http.Response, string) {
		req, err := http.NewRequest("GET", registry.URL+path, nil)
		if err != nil {
			t.Fatalf("new request failed: %v", err)
		}
		req.Header.Set("Authorization", "Bearer secret-token")
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip(%s) failed: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(body)
	}

	// 同源绝对重定向：在代理内部跟随并保留 Authorization
	resp, body := do("/v2/app/blobs/same-host")
	if resp.StatusCode != http.StatusOK || body != "same-host-payload" {
		t.Fatalf("same-host redirect got status=%d body=%q", resp.StatusCode, body)
	}
	if sameHostGotAuth != "Bearer secret-token" {
		t.Errorf("same-host redirect should keep Authorization, got %q", sameHostGotAuth)
	}

	// 相对路径重定向：解析并跟随
	resp, body = do("/v2/app/blobs/relative")
	if resp.StatusCode != http.StatusOK || body != "relative-payload" {
		t.Fatalf("relative redirect got status=%d body=%q", resp.StatusCode, body)
	}

	// 跨源 CDN 重定向：在代理内部跟随且剥离 Authorization
	resp, body = do("/v2/app/blobs/cross-host")
	if resp.StatusCode != http.StatusOK || body != "cdn-payload" {
		t.Fatalf("cross-host redirect got status=%d body=%q", resp.StatusCode, body)
	}
	if cdnGotAuth != "" {
		t.Errorf("cross-host redirect must strip Authorization, got %q", cdnGotAuth)
	}

	// 指向自身的重定向：停止跟随避免死循环
	resp, _ = do("/v2/app/blobs/self-loop")
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("self-loop redirect should stop and return 307, got %d", resp.StatusCode)
	}
}
