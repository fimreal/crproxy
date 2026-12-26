//go:build !lite
// +build !lite

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// newTestContext 构造一个走代理路径的 gin 上下文（可指定 UA）。
func newTestContext(method, target, ua string) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	req := httptest.NewRequest(method, target, nil)
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	c.Request = req
	return c
}

// 未挂载 liveWriter 的代理请求（如 token 直答）：任务照样登记并结算，
// 字节数回落到 gin 自己记的 c.Writer.Size()。
func TestLiveFallsBackToWriterSize(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sc := NewStatsCollector()
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(requestIDMiddleware())
	r.Use(accessLogMiddleware(sc))
	r.GET("/v2/library/alpine/blobs/sha256:aaa", func(c *gin.Context) {
		c.String(200, "hello")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/v2/library/alpine/blobs/sha256:aaa", nil))

	if got := sc.GetActiveConns(); got != 0 {
		t.Errorf("activeConns = %d, want 0", got)
	}
	snapshot := live.Snapshot()
	if snapshot.Totals.Active != 0 {
		t.Errorf("实时活跃任务 = %d, want 0", snapshot.Totals.Active)
	}
	if got := sc.GetStats()["bytesSent"]; got != int64(5) {
		t.Errorf("统计发送字节 = %v, want 5（未挂载 liveWriter 时的兜底）", got)
	}

	found := findRecentByImage(snapshot, "library/alpine")
	if found == nil {
		t.Fatal("最近完成任务里找不到本次请求")
	}
	if found.Kind != "blob" || found.Status != 200 || !found.Finished {
		t.Errorf("任务视图异常: kind=%q status=%d finished=%v", found.Kind, found.Status, found.Finished)
	}
}

// 挂载 liveWriter 后（正常 blob 下载路径），任务记录的是实测字节数。
func TestLiveMeasuresStreamedBytes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sc := NewStatsCollector()
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(requestIDMiddleware())
	r.Use(accessLogMiddleware(sc))
	r.GET("/v2/library/busybox/blobs/sha256:eee", func(c *gin.Context) {
		metricAttachWriter(c) // forward() 里做的事
		c.Writer.WriteHeader(200)
		c.Writer.Write([]byte("0123456789"))
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/v2/library/busybox/blobs/sha256:eee", nil))

	found := findRecentByImage(live.Snapshot(), "library/busybox")
	if found == nil {
		t.Fatal("最近完成任务里找不到本次请求")
	}
	if found.Sent != 10 {
		t.Errorf("实测发送字节 = %d, want 10", found.Sent)
	}
	if got := sc.GetStats()["bytesSent"]; got != int64(10) {
		t.Errorf("统计发送字节 = %v, want 10", got)
	}
}

func findRecentByImage(snapshot liveSnapshot, image string) *liveTaskView {
	for i := range snapshot.RecentTasks {
		if snapshot.RecentTasks[i].Image == image {
			return &snapshot.RecentTasks[i]
		}
	}
	return nil
}

// 回归：IP 聚合表满员时，clients 聚合表的 Active 不能泄漏。
// （原实现用 `A && B` 登记两张表，B 失败会把 A 的结算一起短路掉。）
func TestLiveAggNoLeakWhenIPTableFull(t *testing.T) {
	lt := newLiveTracker()
	for i := 0; i < liveMapLimit; i++ {
		lt.aggBeginLocked(lt.ips, fmt.Sprintf("10.0.%d.%d", i/250, i%250), "docker")
	}
	if len(lt.ips) != liveMapLimit {
		t.Fatalf("准备失败：ips 表 = %d 条", len(lt.ips))
	}

	c := newTestContext("GET", "/v2/library/alpine/blobs/sha256:deadbeef", "docker/24.0.0")
	lt.Begin(c)
	task := liveTaskOf(c)
	if task == nil {
		t.Fatal("Begin 未登记任务")
	}
	if task.aggIP {
		t.Fatal("前置条件不符：IP 表已满且无空闲条目，aggIP 应为 false")
	}
	if !task.aggClient {
		t.Fatal("前置条件不符：客户端表未满，aggClient 应为 true")
	}
	if got := lt.clients["docker"].Active; got != 1 {
		t.Fatalf("Begin 后 clients.Active = %d, want 1", got)
	}
	task.addSent(1000)

	lt.Finish(c, 200)

	if got := lt.clients["docker"].Active; got != 0 {
		t.Errorf("clients.Active = %d, want 0（聚合计数泄漏）", got)
	}
	if got := lt.clients["docker"].Bytes; got != 1000 {
		t.Errorf("clients.Bytes = %d, want 1000", got)
	}
}

// 表满但条目都已空闲时，应淘汰它们给新客户端/新镜像腾位置。
func TestLiveAggEvictsIdleEntries(t *testing.T) {
	lt := newLiveTracker()
	for i := 0; i < liveMapLimit; i++ {
		lt.aggBeginLocked(lt.ips, fmt.Sprintf("10.2.%d.%d", i/250, i%250), "docker")
	}
	for _, a := range lt.ips {
		a.Active = 0 // 这些 IP 上的请求都已结束
		a.LastSeen = time.Now().Add(-2 * liveAggTTL)
	}

	c := newTestContext("GET", "/v2/library/redis/blobs/sha256:fff", "crane/0.20.0")
	c.Request.RemoteAddr = "192.168.9.9:1234"
	lt.Begin(c)
	task := liveTaskOf(c)
	if task == nil {
		t.Fatal("Begin 未登记任务")
	}
	if !task.aggIP {
		t.Error("空闲条目已被淘汰，新 IP 应能登记进聚合表")
	}
	if _, ok := lt.ips["192.168.9.9"]; !ok {
		t.Error("新 IP 未出现在聚合表中")
	}
	if len(lt.ips) >= liveMapLimit {
		t.Errorf("ips 表仍为 %d 条，空闲条目未被淘汰", len(lt.ips))
	}
}

// 有请求在途的条目不能被淘汰。
func TestLiveAggKeepsActiveEntries(t *testing.T) {
	lt := newLiveTracker()
	for i := 0; i < liveMapLimit; i++ {
		lt.aggBeginLocked(lt.ips, fmt.Sprintf("10.3.%d.%d", i/250, i%250), "docker")
	}
	for _, a := range lt.ips {
		a.LastSeen = time.Now().Add(-2 * liveAggTTL)
		a.Active = 1 // 模拟这些 IP 上仍有请求在途
	}

	c := newTestContext("GET", "/v2/library/nginx/blobs/sha256:aaa", "docker/24.0.0")
	c.Request.RemoteAddr = "192.168.9.10:1234"
	lt.Begin(c)
	if task := liveTaskOf(c); task == nil || task.aggIP {
		t.Error("在途条目不可淘汰，新 IP 本次应放弃登记")
	}
	if len(lt.ips) != liveMapLimit {
		t.Errorf("ips 表被误淘汰，剩余 %d 条", len(lt.ips))
	}
}

// 长时间没有新请求时，快照本身也应能把过期条目清掉。
func TestLiveSnapshotSweepsIdleAgg(t *testing.T) {
	lt := newLiveTracker()
	for i := 0; i < liveMapLimit; i++ {
		lt.aggBeginLocked(lt.ips, fmt.Sprintf("10.4.%d.%d", i/250, i%250), "docker")
	}
	for _, a := range lt.ips {
		a.Active = 0 // 请求都已结束，只剩过期数据
		a.LastSeen = time.Now().Add(-2 * liveAggTTL)
	}

	snapshot := lt.Snapshot()

	if len(lt.ips) != 0 {
		t.Errorf("快照后空闲条目应被清空，剩余 %d 条", len(lt.ips))
	}
	if len(snapshot.ClientIPs) != 0 {
		t.Errorf("快照不应再包含过期条目，实际 %d 条", len(snapshot.ClientIPs))
	}
}

// 回归：下游 handler panic 时，活跃连接数与实时任务都必须被结算。
// （清理逻辑若不用 defer，panic 会跳过它，计数只增不减、任务永久滞留。）
func TestLivePanicDoesNotLeak(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sc := NewStatsCollector()
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(requestIDMiddleware())
	r.Use(accessLogMiddleware(sc))
	r.GET("/v2/panic/blobs/sha256:bbb", func(c *gin.Context) {
		liveTaskOf(c).addSent(42) // 已经向客户端写过字节
		panic("boom")
	})

	before := live.Snapshot()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/v2/panic/blobs/sha256:bbb", nil))

	if got := sc.GetActiveConns(); got != 0 {
		t.Errorf("panic 后 activeConns = %d, want 0", got)
	}
	after := live.Snapshot()
	if after.Totals.Active != before.Totals.Active {
		t.Errorf("panic 后实时活跃任务 = %d, want %d（任务滞留）", after.Totals.Active, before.Totals.Active)
	}
	if len(after.RecentTasks) == 0 || after.RecentTasks[0].Sent != 42 {
		t.Errorf("panic 的任务未被结算落历史: %+v", after.RecentTasks[:min(1, len(after.RecentTasks))])
	}
}

// Finish 必须幂等：正常收尾与 defer 兜底都会调用它，缓存命中不能被记两次。
func TestLiveFinishIdempotent(t *testing.T) {
	lt := newLiveTracker()
	c := newTestContext("GET", "/v2/library/redis/blobs/sha256:ccc", "crane/0.20.0")
	c.Writer.Header().Set("X-Cache", "HIT")
	lt.Begin(c)

	if lt.Finish(c, 200) == nil {
		t.Fatal("首次 Finish 应返回任务")
	}
	if lt.Finish(c, 200) != nil {
		t.Error("重复 Finish 应返回 nil")
	}
	if got := lt.cacheHits.Load(); got != 1 {
		t.Errorf("cacheHits = %d, want 1（重复结算）", got)
	}
	if len(lt.history) != 1 {
		t.Errorf("history = %d 条, want 1", len(lt.history))
	}
	if got := lt.clients["crane"].Requests; got != 1 {
		t.Errorf("clients.Requests = %d, want 1", got)
	}
}

// 并发记账 + 并发快照：配合 -race 检验数据路径上的原子计数与锁。
func TestLiveConcurrentTracking(t *testing.T) {
	lt := newLiveTracker()
	const (
		workers = 24
		rounds  = 40
	)

	stop := make(chan struct{})
	var snapshotter sync.WaitGroup
	snapshotter.Add(1)
	go func() {
		defer snapshotter.Done()
		for {
			select {
			case <-stop:
				return
			default:
				lt.Snapshot()
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < rounds; j++ {
				ip := fmt.Sprintf("10.1.%d.%d", i, j)
				c := newTestContext("GET", "/v2/library/nginx/blobs/sha256:ddd", "skopeo/1.14")
				c.Request.RemoteAddr = ip + ":12345"
				task := lt.Begin(c)
				task.addSent(512)
				task.addRecv(512)
				lt.Finish(c, 200)
			}
		}(i)
	}
	wg.Wait()
	close(stop)
	snapshotter.Wait()

	snapshot := lt.Snapshot()
	if snapshot.Totals.Active != 0 {
		t.Errorf("并发结束后活跃任务 = %d, want 0", snapshot.Totals.Active)
	}
	if snapshot.Totals.Requests != workers*rounds {
		t.Errorf("请求数 = %d, want %d", snapshot.Totals.Requests, workers*rounds)
	}
	if len(lt.history) > liveHistoryLimit {
		t.Errorf("history = %d 条, 超过上限 %d", len(lt.history), liveHistoryLimit)
	}
	if got := lt.clients["skopeo"].Active; got != 0 {
		t.Errorf("clients.Active = %d, want 0（并发下泄漏）", got)
	}
}

// 速率表：窗口内应有读数，长时间空闲后衰减为 0。
func TestRateMeterDecays(t *testing.T) {
	m := newRateMeter(4, 50*time.Millisecond) // 窗口 200ms
	m.add(1000, 500)

	tx, rx := m.rates()
	if tx <= 0 || rx <= 0 {
		t.Fatalf("窗口内速率应为正: tx=%v rx=%v", tx, rx)
	}

	time.Sleep(300 * time.Millisecond) // 超过整个窗口
	tx, rx = m.rates()
	if tx != 0 || rx != 0 {
		t.Errorf("空闲超窗口后速率应归零: tx=%v rx=%v", tx, rx)
	}
}

// 假死的 blob 任务（客户端消失、连接空闲超时尚未触发）不能计入在途下载：
// 它永远不会自己结束，算进去会让重启前的等待永久卡住。
func TestActiveDownloadsIgnoresStaleTasks(t *testing.T) {
	gin.SetMode(gin.TestMode)
	lt := newLiveTracker()

	live1 := lt.Begin(newTestContext("GET", "/v2/library/alpine/blobs/sha256:aaa", ""))
	zombie := lt.Begin(newTestContext("GET", "/v2/library/alpine/blobs/sha256:bbb", ""))
	if got := lt.ActiveDownloads(); got != 2 {
		t.Fatalf("初始在途下载 = %d, want 2", got)
	}

	live1.addSent(1) // 还在传字节
	zombie.lastMove.Store(time.Now().Add(-2 * downloadStaleIdle).UnixNano())

	if got := lt.ActiveDownloads(); got != 1 {
		t.Errorf("假死任务应被排除：在途下载 = %d, want 1", got)
	}
}

// 在途真实客户端（Active > 0）即使尚未收到首个 2xx 响应、字节数 <= 1KB，也不应被探测过滤隐藏；
// 而在途结束后如果仍是探测特征（Active == 0 且无成功响应），则照常隐藏。
func TestLiveActiveClientNotHiddenByProbeFilter(t *testing.T) {
	gin.SetMode(gin.TestMode)
	lt := newLiveTracker()

	c := newTestContext("GET", "/v2/library/alpine/blobs/sha256:1111", "docker/26.0.0")
	c.Request.RemoteAddr = "198.51.100.77:50000"
	lt.Begin(c)

	snap := lt.Snapshot()
	found := false
	for _, row := range snap.ClientIPs {
		if row.Key == "198.51.100.77" {
			found = true
			if row.Active != 1 {
				t.Errorf("在途客户端 Active = %d, want 1", row.Active)
			}
		}
	}
	if !found {
		t.Fatal("正在下载镜像的活跃客户端 IP 被探测过滤误隐藏")
	}

	// 若该请求最终是 404 且流量极小，结束后应被过滤掉
	lt.Finish(c, 404)
	snap = lt.Snapshot()
	for _, row := range snap.ClientIPs {
		if row.Key == "198.51.100.77" {
			t.Errorf("已结束的探测 IP 不应继续出现在实时客户端列表: %+v", row)
		}
	}
}

// 回归：公网扫描产生大量短时探测 IP 填满 liveMapLimit（500）时，新来的真实下载客户端
// 必须能淘汰空闲探测 IP 并正常登记进 lt.ips，不能因为表满而丢失流量展示。
func TestLiveProbeFloodDoesNotEvictRealDownloadingClient(t *testing.T) {
	gin.SetMode(gin.TestMode)
	lt := newLiveTracker()

	for i := 0; i < liveMapLimit; i++ {
		c := newTestContext("GET", "/v2/", "curl/8.5.0")
		c.Request.RemoteAddr = fmt.Sprintf("203.0.%d.%d:40000", i/250, i%250)
		task := lt.Begin(c)
		task.addSent(80)
		lt.Finish(c, 401)
	}
	if len(lt.ips) != liveMapLimit {
		t.Fatalf("准备失败：ips 表 = %d 条, want %d", len(lt.ips), liveMapLimit)
	}

	realCtx := newTestContext("GET", "/v2/library/nginx/blobs/sha256:2222", "docker/26.0.0")
	realCtx.Request.RemoteAddr = "198.51.100.88:50001"
	task := lt.Begin(realCtx)
	if !task.aggIP {
		t.Fatal("探测 IP 占满表时，真实下载客户端未能成功登记进 IP 聚合表")
	}
	task.addSent(64 * 1024)

	snap := lt.Snapshot()
	found := false
	for _, row := range snap.ClientIPs {
		if row.Key == "198.51.100.88" {
			found = true
			if row.Bytes != 64*1024 || row.Active != 1 {
				t.Errorf("真实客户端实时统计异常: %+v", row)
			}
		}
	}
	if !found {
		t.Fatal("真实下载客户端未出现在实时客户端列表")
	}
}

// 并发请求携带相同 X-Request-ID 时，在途任务不能互相覆盖丢失。
func TestLiveDuplicateRequestIDDoesNotOverwriteActiveTask(t *testing.T) {
	gin.SetMode(gin.TestMode)
	lt := newLiveTracker()

	c1 := newTestContext("GET", "/v2/library/alpine/blobs/sha256:aaaa", "docker/26.0.0")
	c1.Set("requestID", "dup-req-id")
	c2 := newTestContext("GET", "/v2/library/alpine/blobs/sha256:bbbb", "docker/26.0.0")
	c2.Set("requestID", "dup-req-id")

	t1 := lt.Begin(c1)
	t2 := lt.Begin(c2)
	if t1.ID == t2.ID {
		t.Fatalf("并发重复 requestID 应分配不同的任务 ID，均得到 %q", t1.ID)
	}
	if got := lt.Snapshot().Totals.Active; got != 2 {
		t.Fatalf("活跃任务数 = %d, want 2", got)
	}

	lt.Finish(c1, 200)
	if got := lt.Snapshot().Totals.Active; got != 1 {
		t.Errorf("结束一个任务后剩余活跃任务数 = %d, want 1", got)
	}
	lt.Finish(c2, 200)
	if got := lt.Snapshot().Totals.Active; got != 0 {
		t.Errorf("全部结束后活跃任务数 = %d, want 0", got)
	}
}

// 回归：当活跃任务中已同时存在 "x" 与 "x-1" 时，再登记 "x" 不能因候选 "x-1" 已被占用而覆盖已有任务，
// 三个任务必须持有互不冲突的 ID 并各自独立 Finish，聚合统计与历史记录保持准确。
func TestLiveDuplicateRequestIDSkipsTakenSuffixCandidate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	lt := newLiveTracker()

	c1 := newTestContext("GET", "/v2/library/alpine/blobs/sha256:1111", "docker/26.0.0")
	c1.Request.RemoteAddr = "198.51.100.10:50001"
	c1.Set("requestID", "x")

	c2 := newTestContext("GET", "/v2/library/alpine/blobs/sha256:2222", "docker/26.0.0")
	c2.Request.RemoteAddr = "198.51.100.10:50002"
	c2.Set("requestID", "x-1")

	c3 := newTestContext("GET", "/v2/library/alpine/blobs/sha256:3333", "docker/26.0.0")
	c3.Request.RemoteAddr = "198.51.100.10:50003"
	c3.Set("requestID", "x")

	t1 := lt.Begin(c1)
	t2 := lt.Begin(c2)
	t3 := lt.Begin(c3)

	if t1.ID != "x" || t2.ID != "x-1" {
		t.Fatalf("前两个任务 ID 异常: t1=%q, t2=%q", t1.ID, t2.ID)
	}
	if t3.ID == t1.ID || t3.ID == t2.ID {
		t.Fatalf("第三个任务 ID 与已有活跃任务碰撞: t1=%q, t2=%q, t3=%q", t1.ID, t2.ID, t3.ID)
	}
	if got := lt.Snapshot().Totals.Active; got != 3 {
		t.Fatalf("活跃任务数 = %d, want 3", got)
	}

	t1.addSent(100)
	t2.addSent(200)
	t3.addSent(300)

	// 先结束原先占着 "x-1" 的 t2，确认不会误删 t3
	if got := lt.Finish(c2, 200); got != t2 {
		t.Fatalf("Finish(c2) 返回异常: got=%v, want=%v", got, t2)
	}
	snap := lt.Snapshot()
	if snap.Totals.Active != 2 {
		t.Fatalf("结束 t2 后活跃任务数 = %d, want 2", snap.Totals.Active)
	}
	activeIDs := make(map[string]bool, len(snap.ActiveTasks))
	for _, a := range snap.ActiveTasks {
		activeIDs[a.ID] = true
	}
	if !activeIDs[t1.ID] || !activeIDs[t3.ID] || activeIDs[t2.ID] {
		t.Fatalf("结束 t2 后活跃任务集合异常: %v", activeIDs)
	}

	// 再依次独立结束 t3 与 t1
	if got := lt.Finish(c3, 200); got != t3 {
		t.Fatalf("Finish(c3) 返回异常: got=%v, want=%v", got, t3)
	}
	if got := lt.Snapshot().Totals.Active; got != 1 {
		t.Fatalf("结束 t3 后活跃任务数 = %d, want 1", got)
	}
	if got := lt.Finish(c1, 200); got != t1 {
		t.Fatalf("Finish(c1) 返回异常: got=%v, want=%v", got, t1)
	}

	final := lt.Snapshot()
	if final.Totals.Active != 0 {
		t.Errorf("全部结束后活跃任务数 = %d, want 0", final.Totals.Active)
	}
	if len(final.RecentTasks) != 3 {
		t.Errorf("历史任务数 = %d, want 3", len(final.RecentTasks))
	}
	if final.Totals.TX != 600 {
		t.Errorf("总发送字节 = %d, want 600", final.Totals.TX)
	}
	if got := lt.clients["docker"].Active; got != 0 {
		t.Errorf("clients.Active = %d, want 0", got)
	}
	if got := lt.clients["docker"].Bytes; got != 600 {
		t.Errorf("clients.Bytes = %d, want 600", got)
	}
	if got := lt.ips["198.51.100.10"].Active; got != 0 {
		t.Errorf("ips.Active = %d, want 0", got)
	}
	if got := lt.ips["198.51.100.10"].Bytes; got != 600 {
		t.Errorf("ips.Bytes = %d, want 600", got)
	}
}

// 速率表：TX 与 RX 分别计算有效跨度，较早的 RX 桶不能稀释刚刚发生的 TX 速率（如缓存命中）。
func TestRateMeterSeparateTxRxSpans(t *testing.T) {
	m := newRateMeter(8, 50*time.Millisecond) // 窗口 400ms
	m.add(0, 1000)                            // 早期只有 RX
	time.Sleep(220 * time.Millisecond)
	m.add(10000, 0) // 刚刚写入 10KB TX（1 个 50ms 桶内）

	tx, rx := m.rates()
	// TX 跨度应接近 50ms（约 200KB/s），而不是被 220ms 前的 RX 拉低到 <50KB/s
	if tx < 100000 {
		t.Errorf("TX 速率被较早的 RX 桶稀释: tx=%v, want >= 100000", tx)
	}
	if rx <= 0 {
		t.Errorf("RX 速率应为正: rx=%v", rx)
	}
}

// 端到端验证：模拟真实 blob 流式下载（经过 307 重定向 -> forward -> liveWriter/liveReadCloser），
// 在下载进行中查询 /admin/api/live 与 /admin/api/stats，均应及时返回在途流量与速率，
// 下载结束后累计统计准确且无重复计账。
func TestLiveAndStatsDuringInFlightBlobDownload(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const (
		chunk1Size = 64 * 1024
		chunk2Size = 64 * 1024
		totalSize  = chunk1Size + chunk2Size
	)
	chunk1Sent := make(chan struct{})
	releaseChunk2 := make(chan struct{})

	// 模拟上游 registry：blob 请求先 307 同域重定向，再分段流式返回数据
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/library/alpine/blobs/") {
			http.Redirect(w, r, "/cdn/blob-data", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/cdn/blob-data" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", totalSize))
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)

			_, _ = w.Write(make([]byte, chunk1Size))
			if flusher != nil {
				flusher.Flush()
			}
			close(chunk1Sent)
			<-releaseChunk2
			_, _ = w.Write(make([]byte, chunk2Size))
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()

	// 隔离全局状态，测试结束恢复
	origMap := GetRegistryMap()
	origSuffix := DomainSuffix
	origCacheDir := CacheDir
	origLive := live
	origLiveRate := liveRate
	t.Cleanup(func() {
		SetRegistryMap(origMap)
		DomainSuffix = origSuffix
		CacheDir = origCacheDir
		live = origLive
		liveRate = origLiveRate
	})

	DomainSuffix = ""
	CacheDir = ""
	SetRegistryMap(map[string]string{"default": upstream.URL})
	live = newLiveTracker()
	liveRate = live.rate

	sc := NewStatsCollector()
	sc.SetLiveTracker(live)
	authMgr := NewAuthManager("test-secret")
	token, err := authMgr.Login("test-secret")
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}

	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(requestIDMiddleware())
	r.Use(accessLogMiddleware(sc))
	r.Any("/v2/*path", forward)
	r.Any("/token/*path", forward)
	setupAdminRoutes(r, authMgr, NewConfigManager(t.TempDir()+"/cfg.json"), sc)

	proxySrv := httptest.NewServer(r)
	defer proxySrv.Close()

	// 启动并发 blob 下载，读完第一段后暂停等待检查监控接口
	readChunk1 := make(chan struct{})
	downloadDone := make(chan error, 1)
	go func() {
		req, err := http.NewRequest("GET", proxySrv.URL+"/v2/library/alpine/blobs/sha256:abcdef123456", nil)
		if err != nil {
			downloadDone <- err
			return
		}
		req.Header.Set("User-Agent", "docker/26.1.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			downloadDone <- err
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			downloadDone <- fmt.Errorf("unexpected status %d", resp.StatusCode)
			return
		}
		buf := make([]byte, chunk1Size)
		if _, err := io.ReadFull(resp.Body, buf); err != nil {
			downloadDone <- err
			return
		}
		close(readChunk1)
		rest, err := io.ReadAll(resp.Body)
		if err != nil {
			downloadDone <- err
			return
		}
		if len(rest) != chunk2Size {
			downloadDone <- fmt.Errorf("rest len = %d, want %d", len(rest), chunk2Size)
			return
		}
		downloadDone <- nil
	}()

	<-chunk1Sent
	<-readChunk1

	// 1. 下载进行中查询 /admin/api/live
	liveReq, _ := http.NewRequest("GET", proxySrv.URL+"/admin/api/live", nil)
	liveReq.Header.Set("Authorization", "Bearer "+token)
	liveResp, err := http.DefaultClient.Do(liveReq)
	if err != nil {
		t.Fatalf("请求 /admin/api/live 失败: %v", err)
	}
	if cc := liveResp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("/admin/api/live Cache-Control = %q, want no-store", cc)
	}
	var snap liveSnapshot
	if err := json.NewDecoder(liveResp.Body).Decode(&snap); err != nil {
		liveResp.Body.Close()
		t.Fatalf("解析 /admin/api/live 失败: %v", err)
	}
	liveResp.Body.Close()

	if snap.Totals.Active != 1 || len(snap.ActiveTasks) != 1 {
		t.Fatalf("下载进行中活跃任务异常: totals.active=%d len(activeTasks)=%d", snap.Totals.Active, len(snap.ActiveTasks))
	}
	if snap.Rate.TX <= 0 || snap.Rate.RX <= 0 {
		t.Errorf("下载进行中速率应大于 0: tx=%v rx=%v", snap.Rate.TX, snap.Rate.RX)
	}
	if snap.Totals.TX < chunk1Size || snap.Totals.RX < chunk1Size {
		t.Errorf("下载进行中会话流量偏小: tx=%d rx=%d, want >= %d", snap.Totals.TX, snap.Totals.RX, chunk1Size)
	}
	activeTask := snap.ActiveTasks[0]
	if activeTask.Kind != "blob" || activeTask.Image != "library/alpine" || activeTask.Status != 200 {
		t.Errorf("在途任务字段异常: %+v", activeTask)
	}
	if activeTask.Sent < chunk1Size || activeTask.Total != totalSize || activeTask.Progress <= 0 {
		t.Errorf("在途任务进度异常: sent=%d total=%d progress=%v", activeTask.Sent, activeTask.Total, activeTask.Progress)
	}
	if len(snap.ClientIPs) != 1 || snap.ClientIPs[0].Bytes < chunk1Size {
		t.Errorf("在途客户端 IP 流量缺失: %+v", snap.ClientIPs)
	}
	if len(snap.Images) != 1 || snap.Images[0].Key != "library/alpine" || snap.Images[0].Bytes < chunk1Size {
		t.Errorf("在途镜像流量缺失: %+v", snap.Images)
	}

	// 2. 下载进行中查询 /admin/api/stats
	statsReq, _ := http.NewRequest("GET", proxySrv.URL+"/admin/api/stats", nil)
	statsReq.Header.Set("Authorization", "Bearer "+token)
	statsResp, err := http.DefaultClient.Do(statsReq)
	if err != nil {
		t.Fatalf("请求 /admin/api/stats 失败: %v", err)
	}
	if cc := statsResp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("/admin/api/stats Cache-Control = %q, want no-store", cc)
	}
	var statsBody map[string]any
	if err := json.NewDecoder(statsResp.Body).Decode(&statsBody); err != nil {
		statsResp.Body.Close()
		t.Fatalf("解析 /admin/api/stats 失败: %v", err)
	}
	statsResp.Body.Close()

	if got := int64(statsBody["activeConns"].(float64)); got != 1 {
		t.Errorf("下载进行中 stats.activeConns = %d, want 1", got)
	}
	if got := statsBody["bytesRate"].(float64); got <= 0 {
		t.Errorf("下载进行中 stats.bytesRate = %v, want > 0", got)
	}
	if got := int64(statsBody["bytesSent"].(float64)); got < chunk1Size {
		t.Errorf("下载进行中 stats.bytesSent = %d, want >= %d", got, chunk1Size)
	}
	if got := int64(statsBody["bytesReceived"].(float64)); got < chunk1Size {
		t.Errorf("下载进行中 stats.bytesReceived = %d, want >= %d", got, chunk1Size)
	}
	clientIPsMap, _ := statsBody["clientIPs"].(map[string]any)
	if len(clientIPsMap) != 1 {
		t.Errorf("下载进行中 stats.clientIPs 应包含当前下载客户端: %+v", clientIPsMap)
	}

	// 放行剩余字节并等待下载完成
	close(releaseChunk2)
	if err := <-downloadDone; err != nil {
		t.Fatalf("blob 下载失败: %v", err)
	}

	// 稍等服务端 middleware 完成 Finish 收尾
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sc.GetActiveConns() == 0 && live.Snapshot().Totals.Active == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 3. 下载完成后核对最终统计（不能重复计账）
	finalStats := sc.GetStats()
	if got := finalStats["bytesSent"].(int64); got != totalSize {
		t.Errorf("完成后 stats.bytesSent = %d, want %d", got, totalSize)
	}
	if got := finalStats["bytesReceived"].(int64); got != totalSize {
		t.Errorf("完成后 stats.bytesReceived = %d, want %d", got, totalSize)
	}
	finalSnap := live.Snapshot()
	if finalSnap.Totals.TX != totalSize || finalSnap.Totals.RX != totalSize {
		t.Errorf("完成后 live totals = (tx=%d, rx=%d), want (%d, %d)", finalSnap.Totals.TX, finalSnap.Totals.RX, totalSize, totalSize)
	}
	if len(finalSnap.RecentTasks) == 0 || finalSnap.RecentTasks[0].Sent != totalSize || !finalSnap.RecentTasks[0].Finished {
		t.Errorf("完成后 recentTasks 异常: %+v", finalSnap.RecentTasks)
	}
}
