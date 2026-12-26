//go:build !lite
// +build !lite

package main

import (
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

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

func assertStatsSnapshot(
	t *testing.T,
	label string,
	snap map[string]any,
	wantReqs, wantSent, wantRecv int64,
	clientType string, wantClient ClientStats,
	clientIP string, wantIP ClientStats,
	image string, wantImage int64,
) {
	t.Helper()
	if got := snap["totalRequests"]; got != wantReqs {
		t.Errorf("%s: totalRequests = %v, want %d", label, got, wantReqs)
	}
	if got := snap["bytesSent"]; got != wantSent {
		t.Errorf("%s: bytesSent = %v, want %d", label, got, wantSent)
	}
	if got := snap["bytesReceived"]; got != wantRecv {
		t.Errorf("%s: bytesReceived = %v, want %d", label, got, wantRecv)
	}
	clients := snap["clients"].(map[string]ClientStats)
	if got := clients[clientType]; got != wantClient {
		t.Errorf("%s: clients[%q] = %+v, want %+v", label, clientType, got, wantClient)
	}
	clientIPs := snap["clientIPs"].(map[string]ClientStats)
	if got := clientIPs[clientIP]; got != wantIP {
		t.Errorf("%s: clientIPs[%q] = %+v, want %+v", label, clientIP, got, wantIP)
	}
	images := snap["images"].(map[string]int64)
	if got := images[image]; got != wantImage {
		t.Errorf("%s: images[%q] = %d, want %d", label, image, got, wantImage)
	}
}

// 回归：大量历史 IP 使 GetStats 扫描耗时与请求结束重叠时，
// 每笔已完成写入在下载中、结算重叠、结算后任意快照中都必须恰好计一次（不双计、不漏计）。
func TestStatsFinishOverlap(t *testing.T) {
	gin.SetMode(gin.TestMode)
	lt := newLiveTracker()
	sc := NewStatsCollector()
	sc.SetLiveTracker(lt)

	const historyCount = 4096
	for i := 0; i < historyCount; i++ {
		sc.IncrementClientIP(fmt.Sprintf("2001:db8::%x", i))
		sc.IncrementRequests()
	}

	const (
		size     = 65536
		clientIP = "198.51.100.42"
	)
	written, finish, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	r := gin.New()
	r.Use(accessLogMiddleware(sc))
	r.GET("/v2/*path", func(c *gin.Context) {
		metricAttachWriter(c)
		_, _ = c.Writer.Write(make([]byte, size))
		close(written)
		<-finish
	})

	req := httptest.NewRequest("GET", "/v2/demo/blobs/sha256:abc", nil)
	req.Header.Set("User-Agent", "docker/26.1.0")
	req.RemoteAddr = clientIP + ":54321"
	go func() {
		defer close(done)
		r.ServeHTTP(httptest.NewRecorder(), req)
	}()

	<-written
	before := sc.GetStats()
	timer := time.AfterFunc(time.Millisecond, func() { close(finish) })
	defer timer.Stop()
	during := sc.GetStats()
	<-done
	after := sc.GetStats()

	wantClient := ClientStats{Requests: 1, Bytes: size}
	wantIP := ClientStats{Requests: 1, Bytes: size, Successes: 1}
	for _, tc := range []struct {
		name string
		snap map[string]any
	}{
		{"before", before},
		{"during", during},
		{"after", after},
	} {
		assertStatsSnapshot(t, tc.name, tc.snap,
			historyCount+1, size, size,
			"docker", wantClient,
			clientIP, wantIP,
			"demo", 1,
		)
	}
	if got := before["activeConns"]; got != int64(1) {
		t.Errorf("before: activeConns = %v, want 1", got)
	}
	if got := after["activeConns"]; got != int64(0) {
		t.Errorf("after: activeConns = %v, want 0", got)
	}
}

// 确定性时序回归测试：通过钩子精确控制「在途采样 -> 累计扫描」与「移出在途 -> 写入累计」两个重叠窗口，
// 验证双向互斥，确保既不会双计也不会漏计，同时覆盖收发字节、缓存命中及客户端/IP/镜像分项。
func TestStatsFinishOverlapControlled(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("SnapshotBlocksFinishNoDoubleCount", func(t *testing.T) {
		lt := newLiveTracker()
		sc := NewStatsCollector()
		sc.SetLiveTracker(lt)

		const (
			sentSize = 65536
			recvSize = 70000
			clientIP = "198.51.100.50"
		)
		written, finish, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		r := gin.New()
		r.Use(accessLogMiddleware(sc))
		r.GET("/v2/*path", func(c *gin.Context) {
			metricAttachWriter(c)
			liveTaskOf(c).addRecv(recvSize)
			_, _ = c.Writer.Write(make([]byte, sentSize))
			close(written)
			<-finish
		})

		req := httptest.NewRequest("GET", "/v2/library/alpine/blobs/sha256:aaa", nil)
		req.Header.Set("User-Agent", "docker/26.1.0")
		req.RemoteAddr = clientIP + ":50001"
		go func() {
			defer close(done)
			r.ServeHTTP(httptest.NewRecorder(), req)
		}()

		<-written
		before := sc.GetStats()

		// 让 GetStats 在采样完在途数据、读取累计数据前暂停，同时触发请求结算
		enteredScan, releaseScan := make(chan struct{}), make(chan struct{})
		var hookOnce sync.Once
		sc.onAfterPendingScan = func() {
			hookOnce.Do(func() {
				close(enteredScan)
				<-releaseScan
			})
		}

		duringCh := make(chan map[string]any, 1)
		go func() {
			duringCh <- sc.GetStats()
		}()

		<-enteredScan
		close(finish)

		// 结算必须等待 GetStats 释放读锁，绝不能在快照中途落库造成双计
		select {
		case <-done:
			t.Fatal("请求结算在 GetStats 持锁期间提前完成，存在双计风险")
		case <-time.After(20 * time.Millisecond):
		}

		close(releaseScan)
		during := <-duringCh
		<-done
		sc.onAfterPendingScan = nil
		after := sc.GetStats()

		wantClient := ClientStats{Requests: 1, Bytes: sentSize}
		wantIP := ClientStats{Requests: 1, Bytes: sentSize, Successes: 1}
		for _, tc := range []struct {
			name        string
			snap        map[string]any
			activeConns int64
		}{
			{"before", before, 1},
			{"during", during, 1},
			{"after", after, 0},
		} {
			assertStatsSnapshot(t, tc.name, tc.snap,
				1, sentSize, recvSize,
				"docker", wantClient,
				clientIP, wantIP,
				"library/alpine", 1,
			)
			if got := tc.snap["activeConns"]; got != tc.activeConns {
				t.Errorf("%s: activeConns = %v, want %d", tc.name, got, tc.activeConns)
			}
		}
	})

	t.Run("FinishBlocksSnapshotNoUndercount", func(t *testing.T) {
		lt := newLiveTracker()
		sc := NewStatsCollector()
		sc.SetLiveTracker(lt)

		const (
			sentSize = 65536
			recvSize = 65536
			clientIP = "198.51.100.51"
		)
		written, finish, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		r := gin.New()
		r.Use(accessLogMiddleware(sc))
		r.GET("/v2/*path", func(c *gin.Context) {
			metricAttachWriter(c)
			liveTaskOf(c).addRecv(recvSize)
			_, _ = c.Writer.Write(make([]byte, sentSize))
			close(written)
			<-finish
		})

		req := httptest.NewRequest("GET", "/v2/library/nginx/blobs/sha256:bbb", nil)
		req.Header.Set("User-Agent", "containerd/1.7.0")
		req.RemoteAddr = clientIP + ":50002"
		go func() {
			defer close(done)
			r.ServeHTTP(httptest.NewRecorder(), req)
		}()

		<-written
		before := sc.GetStats()

		// 让结算在「已移出在途表、尚未写入累计统计」之间暂停，同时触发 GetStats
		afterLiveFinish, releaseCommit := make(chan struct{}), make(chan struct{})
		var hookOnce sync.Once
		sc.onAfterLiveFinish = func() {
			hookOnce.Do(func() {
				close(afterLiveFinish)
				<-releaseCommit
			})
		}

		close(finish)
		<-afterLiveFinish

		duringCh := make(chan map[string]any, 1)
		go func() {
			duringCh <- sc.GetStats()
		}()

		// GetStats 必须等待结算写完累计统计后再读取，绝不能看到「移出在途但未入累计」的空窗
		select {
		case snap := <-duringCh:
			t.Fatalf("GetStats 在结算空窗期提前返回，存在漏计风险: %+v", snap)
		case <-time.After(20 * time.Millisecond):
		}

		close(releaseCommit)
		during := <-duringCh
		<-done
		sc.onAfterLiveFinish = nil
		after := sc.GetStats()

		wantClient := ClientStats{Requests: 1, Bytes: sentSize}
		wantIP := ClientStats{Requests: 1, Bytes: sentSize, Successes: 1}
		for _, tc := range []struct {
			name        string
			snap        map[string]any
			activeConns int64
		}{
			{"before", before, 1},
			{"during", during, 0},
			{"after", after, 0},
		} {
			assertStatsSnapshot(t, tc.name, tc.snap,
				1, sentSize, recvSize,
				"containerd", wantClient,
				clientIP, wantIP,
				"library/nginx", 1,
			)
			if got := tc.snap["activeConns"]; got != tc.activeConns {
				t.Errorf("%s: activeConns = %v, want %d", tc.name, got, tc.activeConns)
			}
		}
	})

	t.Run("CacheHitOverlapKeepsZeroBytesReceived", func(t *testing.T) {
		lt := newLiveTracker()
		sc := NewStatsCollector()
		sc.SetLiveTracker(lt)

		const (
			sentSize = 32768
			clientIP = "198.51.100.52"
		)
		written, finish, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		r := gin.New()
		r.Use(accessLogMiddleware(sc))
		r.GET("/v2/*path", func(c *gin.Context) {
			metricAttachWriter(c)
			c.Header("X-Cache", "HIT")
			_, _ = c.Writer.Write(make([]byte, sentSize))
			close(written)
			<-finish
		})

		req := httptest.NewRequest("GET", "/v2/library/redis/blobs/sha256:ccc", nil)
		req.Header.Set("User-Agent", "podman/5.0.0")
		req.RemoteAddr = clientIP + ":50003"
		go func() {
			defer close(done)
			r.ServeHTTP(httptest.NewRecorder(), req)
		}()

		<-written
		before := sc.GetStats()

		afterLiveFinish, releaseCommit := make(chan struct{}), make(chan struct{})
		var hookOnce sync.Once
		sc.onAfterLiveFinish = func() {
			hookOnce.Do(func() {
				close(afterLiveFinish)
				<-releaseCommit
			})
		}
		close(finish)
		<-afterLiveFinish

		duringCh := make(chan map[string]any, 1)
		go func() { duringCh <- sc.GetStats() }()
		time.Sleep(10 * time.Millisecond)
		close(releaseCommit)

		during := <-duringCh
		<-done
		sc.onAfterLiveFinish = nil
		after := sc.GetStats()

		wantClient := ClientStats{Requests: 1, Bytes: sentSize}
		wantIP := ClientStats{Requests: 1, Bytes: sentSize, Successes: 1}
		for _, tc := range []struct {
			name string
			snap map[string]any
		}{
			{"before", before},
			{"during", during},
			{"after", after},
		} {
			assertStatsSnapshot(t, tc.name, tc.snap,
				1, sentSize, 0,
				"podman", wantClient,
				clientIP, wantIP,
				"library/redis", 1,
			)
		}
		if got := after["cacheHits"]; got != int64(1) {
			t.Errorf("after: cacheHits = %v, want 1", got)
		}
	})

	t.Run("ConcurrentFinishesSnapshotsAndPersistenceInvariants", func(t *testing.T) {
		lt := newLiveTracker()
		sc := NewStatsCollector()
		sc.SetLiveTracker(lt)
		dir := t.TempDir()
		sc.SetStatsDir(dir)

		const (
			workers   = 12
			chunkSize = 4096
		)
		r := gin.New()
		r.Use(accessLogMiddleware(sc))
		r.GET("/v2/*path", func(c *gin.Context) {
			metricAttachWriter(c)
			if c.Query("hit") == "1" {
				c.Header("X-Cache", "HIT")
			} else {
				liveTaskOf(c).addRecv(chunkSize)
			}
			_, _ = c.Writer.Write(make([]byte, chunkSize))
		})

		var expectedSent, expectedRecv int64
		for i := 0; i < workers; i++ {
			expectedSent += chunkSize
			if i%2 != 0 {
				expectedRecv += chunkSize
			}
		}

		stop := make(chan struct{})
		errCh := make(chan string, 1)
		reportErr := func(msg string) {
			select {
			case errCh <- msg:
			default:
			}
		}

		var poller sync.WaitGroup
		poller.Add(1)
		go func() {
			defer poller.Done()
			for {
				select {
				case <-stop:
					return
				default:
					snap := sc.GetStats()
					reqs := snap["totalRequests"].(int64)
					sent := snap["bytesSent"].(int64)
					recv := snap["bytesReceived"].(int64)
					clients := snap["clients"].(map[string]ClientStats)
					clientIPs := snap["clientIPs"].(map[string]ClientStats)

					var sumClientReqs, sumClientBytes, sumIPBytes int64
					for _, cs := range clients {
						sumClientReqs += cs.Requests
						sumClientBytes += cs.Bytes
					}
					for _, cs := range clientIPs {
						sumIPBytes += cs.Bytes
					}

					if reqs > workers {
						reportErr(fmt.Sprintf("totalRequests=%d 超过上限 %d（疑似双计）", reqs, workers))
						return
					}
					if sent > expectedSent {
						reportErr(fmt.Sprintf("bytesSent=%d 超过上限 %d（疑似双计）", sent, expectedSent))
						return
					}
					if recv > expectedRecv {
						reportErr(fmt.Sprintf("bytesReceived=%d 超过上限 %d（疑似双计）", recv, expectedRecv))
						return
					}
					if sumClientReqs != reqs {
						reportErr(fmt.Sprintf("客户端请求和=%d != totalRequests=%d", sumClientReqs, reqs))
						return
					}
					if sumClientBytes != sent {
						reportErr(fmt.Sprintf("客户端字节和=%d != bytesSent=%d", sumClientBytes, sent))
						return
					}
					if sumIPBytes != sent {
						reportErr(fmt.Sprintf("IP字节和=%d != bytesSent=%d", sumIPBytes, sent))
						return
					}
					_ = sc.SaveToFile()
				}
			}
		}()

		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				path := fmt.Sprintf("/v2/org/app%d/blobs/sha256:layer%d", i%3, i)
				if i%2 == 0 {
					path += "?hit=1"
				}
				req := httptest.NewRequest("GET", path, nil)
				if i%2 == 0 {
					req.Header.Set("User-Agent", "docker/26.1.0")
				} else {
					req.Header.Set("User-Agent", "containerd/1.7.0")
				}
				req.RemoteAddr = fmt.Sprintf("198.51.100.%d:45000", 100+i%4)
				r.ServeHTTP(httptest.NewRecorder(), req)
			}(i)
		}
		wg.Wait()
		close(stop)
		poller.Wait()

		select {
		case msg := <-errCh:
			t.Fatal(msg)
		default:
		}

		final := sc.GetStats()
		if got := final["totalRequests"]; got != int64(workers) {
			t.Errorf("final totalRequests = %v, want %d", got, workers)
		}
		if got := final["bytesSent"]; got != expectedSent {
			t.Errorf("final bytesSent = %v, want %d", got, expectedSent)
		}
		if got := final["bytesReceived"]; got != expectedRecv {
			t.Errorf("final bytesReceived = %v, want %d", got, expectedRecv)
		}
		if got := final["activeConns"]; got != int64(0) {
			t.Errorf("final activeConns = %v, want 0", got)
		}

		// 最终持久化并重加载，确认持久累计值同样无重复或丢失
		if err := sc.SaveToFile(); err != nil {
			t.Fatalf("SaveToFile 失败: %v", err)
		}
		restored := NewStatsCollector()
		restored.SetStatsDir(dir)
		if err := restored.LoadFromFile(); err != nil {
			t.Fatalf("LoadFromFile 失败: %v", err)
		}
		restoredStats := restored.GetStats()
		if got := restoredStats["totalRequests"]; got != int64(workers) {
			t.Errorf("restored totalRequests = %v, want %d", got, workers)
		}
		if got := restoredStats["bytesSent"]; got != expectedSent {
			t.Errorf("restored bytesSent = %v, want %d", got, expectedSent)
		}
		if got := restoredStats["bytesReceived"]; got != expectedRecv {
			t.Errorf("restored bytesReceived = %v, want %d", got, expectedRecv)
		}
	})
}
