//go:build !lite
// +build !lite

package main

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestIsProbeClientBoundaries(t *testing.T) {
	cases := []struct {
		name      string
		requests  int64
		bytes     int64
		successes int64
		want      bool
	}{
		{"典型扫描：4 次请求 464B 无成功", 4, 464, 0, true},
		{"阈值内：5 次请求 1024B 无成功", probeMaxRequests, probeMaxBytes, 0, true},
		{"请求数超阈值", probeMaxRequests + 1, 100, 0, false},
		{"流量超阈值", 3, probeMaxBytes + 1, 0, false},
		{"有成功响应（docker login 类小请求）", 3, 2, 1, false},
		{"HEAD 类客户端：无流量但有成功", 2, 0, 2, false},
	}
	for _, tc := range cases {
		if got := isProbeClient(tc.requests, tc.bytes, tc.successes); got != tc.want {
			t.Errorf("%s: isProbeClient(%d, %d, %d) = %v, want %v",
				tc.name, tc.requests, tc.bytes, tc.successes, got, tc.want)
		}
	}
}

func TestGetStatsFiltersProbeIPs(t *testing.T) {
	sc := NewStatsCollector()

	// 扫描器：只有失败请求，无成功响应
	for i := 0; i < 4; i++ {
		sc.IncrementClientIP("203.0.113.7")
	}
	// docker login 类正常小客户端：请求少、流量小，但有 200 响应
	sc.IncrementClientIP("198.51.100.2")
	sc.IncrementClientIP("198.51.100.2")
	sc.IncrementClientIPSuccess("198.51.100.2")
	sc.AddClientIPBytes("198.51.100.2", 2)

	clientIPs := sc.GetStats()["clientIPs"].(map[string]ClientStats)
	if _, ok := clientIPs["203.0.113.7"]; ok {
		t.Error("探测 IP 不应出现在客户端统计中")
	}
	if s, ok := clientIPs["198.51.100.2"]; !ok || s.Requests != 2 {
		t.Errorf("正常小客户端被误杀: %+v, ok=%v", s, ok)
	}

	// 探测 IP 一旦拿到成功响应，应连同历史请求数重新出现
	sc.IncrementClientIPSuccess("203.0.113.7")
	clientIPs = sc.GetStats()["clientIPs"].(map[string]ClientStats)
	if s, ok := clientIPs["203.0.113.7"]; !ok || s.Requests != 4 {
		t.Errorf("转为正常的 IP 应保留完整历史: %+v, ok=%v", s, ok)
	}
}

func TestStatsPersistSuccesses(t *testing.T) {
	dir := t.TempDir()
	sc := NewStatsCollector()
	sc.SetStatsDir(dir)
	sc.IncrementClientIP("198.51.100.9")
	sc.IncrementClientIPSuccess("198.51.100.9")
	sc.AddClientIPBytes("198.51.100.9", 2)
	for i := 0; i < 4; i++ {
		sc.IncrementClientIP("203.0.113.9")
	}
	if err := sc.SaveToFile(); err != nil {
		t.Fatalf("保存统计失败: %v", err)
	}

	restored := NewStatsCollector()
	restored.SetStatsDir(dir)
	if err := restored.LoadFromFile(); err != nil {
		t.Fatalf("加载统计失败: %v", err)
	}
	clientIPs := restored.GetStats()["clientIPs"].(map[string]ClientStats)
	if _, ok := clientIPs["203.0.113.9"]; ok {
		t.Error("重启后探测 IP 不应出现在客户端统计中")
	}
	if s, ok := clientIPs["198.51.100.9"]; !ok || s.Successes != 1 {
		t.Errorf("成功响应数未随持久化恢复: %+v, ok=%v", s, ok)
	}
}

func TestLiveSnapshotFiltersProbeIPs(t *testing.T) {
	lt := newLiveTracker()

	// 扫描器：4 次 /v2/ 探测，全部 404，响应体极小
	for i := 0; i < 4; i++ {
		c := newTestContext("GET", "/v2/", "curl/8.5.0")
		c.Request.RemoteAddr = "203.0.113.20:40000"
		task := lt.Begin(c)
		task.addSent(116)
		lt.Finish(c, 404)
	}
	// 正常小客户端：401 ping 后拿到 200（docker login 流程）
	c := newTestContext("GET", "/v2/", "docker/24.0.0")
	c.Request.RemoteAddr = "198.51.100.20:40001"
	task := lt.Begin(c)
	task.addSent(80)
	lt.Finish(c, 401)
	c = newTestContext("GET", "/v2/", "docker/24.0.0")
	c.Request.RemoteAddr = "198.51.100.20:40001"
	task = lt.Begin(c)
	task.addSent(2)
	lt.Finish(c, 200)

	snapshot := lt.Snapshot()
	for _, row := range snapshot.ClientIPs {
		if row.Key == "203.0.113.20" {
			t.Error("探测 IP 不应出现在实时客户端列表")
		}
	}
	found := false
	for _, row := range snapshot.ClientIPs {
		if row.Key == "198.51.100.20" {
			found = true
			if row.Requests != 2 {
				t.Errorf("正常客户端请求数 = %d, want 2", row.Requests)
			}
		}
	}
	if !found {
		t.Error("正常小客户端被误杀，未出现在实时客户端列表")
	}

	// 探测 IP 后续拿到成功响应，应连同历史重新出现
	c = newTestContext("GET", "/v2/library/alpine/manifests/latest", "curl/8.5.0")
	c.Request.RemoteAddr = "203.0.113.20:40000"
	task = lt.Begin(c)
	task.addSent(500)
	lt.Finish(c, 200)

	snapshot = lt.Snapshot()
	found = false
	for _, row := range snapshot.ClientIPs {
		if row.Key == "203.0.113.20" {
			found = true
			if row.Requests != 5 {
				t.Errorf("转为正常的 IP 历史请求数 = %d, want 5", row.Requests)
			}
		}
	}
	if !found {
		t.Error("拿到成功响应后 IP 应重新出现在实时客户端列表")
	}
}

// 走完整中间件链路：logger 的成功响应记账必须同时喂给持久统计与实时聚合。
func TestAccessLogProbeFiltering(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sc := NewStatsCollector()
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(requestIDMiddleware())
	r.Use(accessLogMiddleware(sc))
	r.GET("/v2/", func(c *gin.Context) {
		c.String(401, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`)
	})
	r.GET("/v2/library/alpine/manifests/latest", func(c *gin.Context) {
		c.String(200, "manifest-body")
	})

	do := func(ip, path string) {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = ip + ":41000"
		r.ServeHTTP(httptest.NewRecorder(), req)
	}

	probeIP := "203.0.113.50"
	for i := 0; i < 4; i++ {
		do(probeIP, "/v2/")
	}
	loginIP := "203.0.113.51"
	do(loginIP, "/v2/")
	do(loginIP, "/v2/library/alpine/manifests/latest")

	clientIPs := sc.GetStats()["clientIPs"].(map[string]ClientStats)
	if _, ok := clientIPs[probeIP]; ok {
		t.Error("中间件链路下探测 IP 未被过滤")
	}
	if s, ok := clientIPs[loginIP]; !ok || s.Requests != 2 || s.Successes != 1 {
		t.Errorf("正常客户端统计异常: %+v, ok=%v", s, ok)
	}
}
