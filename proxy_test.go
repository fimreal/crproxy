//go:build !lite
// +build !lite

package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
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

func TestForward_RedirectNonBlobResponseNotCached(t *testing.T) {
	origDir := CacheDir
	origSuffix := DomainSuffix
	origMap := GetRegistryMap()
	origLive := live
	origLiveRate := liveRate
	t.Cleanup(func() {
		CacheDir = origDir
		DomainSuffix = origSuffix
		SetRegistryMap(origMap)
		live = origLive
		liveRate = origLiveRate
	})

	CacheDir = t.TempDir()
	DomainSuffix = ""
	live = newLiveTracker()
	liveRate = live.rate

	const data = "example layer data"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
	blobPath := "/v2/demo/blobs/sha256:" + digest

	var cdnReads atomic.Int32
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnReads.Add(1)
		w.Header().Set("X-Upstream-Private", fmt.Sprintf("read-%d", cdnReads.Load()))
		_, _ = io.WriteString(w, data)
	}))
	defer cdn.Close()

	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, cdn.URL+"/objects/layer", http.StatusTemporaryRedirect)
	}))
	defer reg.Close()

	SetRegistryMap(map[string]string{"default": reg.URL})

	sc := NewStatsCollector()
	sc.SetLiveTracker(live)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(requestIDMiddleware())
	router.Use(accessLogMiddleware(sc))
	router.GET("/v2/*path", forward)

	doGet := func() (cacheHeader, privHeader string) {
		w := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, blobPath, nil)
		req.Header.Set("User-Agent", "docker/26.1.0")
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK || w.Body.String() != data {
			t.Fatalf("unexpected download response: status=%d body=%q", w.Code, w.Body.String())
		}
		return w.Header().Get("X-Cache"), w.Header().Get("X-Upstream-Private")
	}

	firstCache, firstPriv := doGet()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, busy := activeCacheWrites.Load(digest); !busy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cache write did not finish before deadline")
		}
		time.Sleep(time.Millisecond)
	}

	metaPath, blobFilePath := getCachePaths(digest)
	if _, err := os.Stat(metaPath); !os.IsNotExist(err) {
		t.Fatalf("redirect response must not create cache meta file, err=%v", err)
	}
	if _, err := os.Stat(blobFilePath); !os.IsNotExist(err) {
		t.Fatalf("redirect response must not create cache blob file, err=%v", err)
	}

	secondCache, secondPriv := doGet()
	if firstCache != "" || secondCache != "" {
		t.Errorf("expected no X-Cache header for redirected non-blob path, got %q -> %q", firstCache, secondCache)
	}
	if firstPriv != "read-1" || secondPriv != "read-2" {
		t.Errorf("expected fresh upstream response headers on each request, got %q -> %q", firstPriv, secondPriv)
	}
	if got := cdnReads.Load(); got != 2 {
		t.Errorf("expected CDN to be read twice without caching, got %d", got)
	}

	// 重定向响应不落盘的同时，流量统计仍应准确计入两次下载。
	snap := sc.GetStats()
	wantBytes := int64(2 * len(data))
	if got := snap["totalRequests"].(int64); got != 2 {
		t.Errorf("expected totalRequests=2, got %d", got)
	}
	if got := snap["cacheHits"].(int64); got != 0 {
		t.Errorf("expected cacheHits=0, got %d", got)
	}
	if got := snap["cacheMisses"].(int64); got != 0 {
		t.Errorf("expected cacheMisses=0, got %d", got)
	}
	if got := snap["bytesSent"].(int64); got < wantBytes {
		t.Errorf("expected bytesSent>=%d, got %d", wantBytes, got)
	}
	if got := snap["bytesReceived"].(int64); got < wantBytes {
		t.Errorf("expected bytesReceived>=%d, got %d", wantBytes, got)
	}
}
