//go:build !lite
// +build !lite

package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// ClientStats 客户端统计（请求数 + 流量 + 成功响应数）
type ClientStats struct {
	Requests  int64 `json:"requests"`
	Bytes     int64 `json:"bytes"`
	Successes int64 `json:"successes,omitempty"`
}

// 探测流量判定阈值：请求数不超过 probeMaxRequests、流量不超过 probeMaxBytes、
// 且从未收到过成功响应（2xx/3xx）的客户端 IP 视为扫描/探测，不在客户端列表中
// 展示。原始计数完整保留：该 IP 之后一旦出现成功响应或流量增长，会连同历史
// 数据重新出现。正常的小请求客户端（如 docker login，请求少但有 200 响应）
// 不受影响。
const (
	probeMaxRequests int64 = 5
	probeMaxBytes    int64 = 1024
)

// isProbeClient 判定一个客户端聚合条目是否为探测流量。
func isProbeClient(requests, bytes, successes int64) bool {
	return successes == 0 && requests <= probeMaxRequests && bytes <= probeMaxBytes
}

// StatsCollector 统计收集器
type StatsCollector struct {
	mu            sync.RWMutex // 同步在途任务结算与累计统计快照/持久化，保证每笔流量在快照中恰好计一次
	totalRequests int64
	cacheHits     int64
	cacheMisses   int64
	startTime     time.Time
	clients       sync.Map // map[string]*ClientStats - client type -> stats
	upstreams     sync.Map // map[string]int64 - upstream host -> count
	images        sync.Map // map[string]int64 - image name -> count
	clientIPs     sync.Map // map[string]*ClientStats - client IP -> stats
	bytesSent     int64    // 发送给客户端的流量
	bytesReceived int64    // 从上游仓库接收的流量
	activeConns   int64    // 当前活跃连接数
	statsDir      string
	live          *LiveTracker // 可选：绑定实时采集器后，GetStats 会叠加在途下载字节

	// 可选测试钩子：仅用于确定性验证结算与快照重叠时序，生产路径始终为 nil。
	onAfterPendingScan func()
	onAfterLiveFinish  func()
}

// statsFileName 统计文件名
const statsFileName = "stats.json"

// NewStatsCollector 创建统计收集器
func NewStatsCollector() *StatsCollector {
	return &StatsCollector{
		startTime: time.Now(),
	}
}

// SetStatsDir 设置统计持久化目录
func (sc *StatsCollector) SetStatsDir(dir string) {
	sc.statsDir = dir
}

// SetLiveTracker 绑定实时采集器，使 GetStats 在请求进行期间也能反映在途流量。
func (sc *StatsCollector) SetLiveTracker(lt *LiveTracker) {
	sc.mu.Lock()
	sc.live = lt
	sc.mu.Unlock()
}

func (sc *StatsCollector) liveTracker() *LiveTracker {
	sc.mu.RLock()
	lt := sc.live
	sc.mu.RUnlock()
	return lt
}

// LoadFromFile 从文件加载统计数据
func (sc *StatsCollector) LoadFromFile() error {
	if sc.statsDir == "" {
		return nil
	}

	filePath := filepath.Join(sc.statsDir, statsFileName)
	data, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	// 支持新旧两种格式
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	sc.mu.Lock()
	// 恢复基本计数器
	if v, ok := raw["totalRequests"].(float64); ok {
		atomic.StoreInt64(&sc.totalRequests, int64(v))
	}
	if v, ok := raw["cacheHits"].(float64); ok {
		atomic.StoreInt64(&sc.cacheHits, int64(v))
	}
	if v, ok := raw["cacheMisses"].(float64); ok {
		atomic.StoreInt64(&sc.cacheMisses, int64(v))
	}
	if v, ok := raw["bytesSent"].(float64); ok {
		atomic.StoreInt64(&sc.bytesSent, int64(v))
	}
	if v, ok := raw["bytesReceived"].(float64); ok {
		atomic.StoreInt64(&sc.bytesReceived, int64(v))
	}

	// 恢复 clients（支持新旧格式）
	if clients, ok := raw["clients"].(map[string]any); ok {
		for k, v := range clients {
			s := new(ClientStats)
			switch val := v.(type) {
			case float64: // 旧格式：只有计数
				s.Requests = int64(val)
			case map[string]any: // 新格式：{requests, bytes}
				if r, ok := val["requests"].(float64); ok {
					s.Requests = int64(r)
				}
				if b, ok := val["bytes"].(float64); ok {
					s.Bytes = int64(b)
				}
			}
			sc.clients.Store(k, s)
		}
	}

	// 恢复 upstreams
	if upstreams, ok := raw["upstreams"].(map[string]any); ok {
		for k, v := range upstreams {
			if val, ok := v.(float64); ok {
				ptr := new(int64)
				*ptr = int64(val)
				sc.upstreams.Store(k, ptr)
			}
		}
	}

	// 恢复 images
	if images, ok := raw["images"].(map[string]any); ok {
		for k, v := range images {
			if val, ok := v.(float64); ok {
				ptr := new(int64)
				*ptr = int64(val)
				sc.images.Store(k, ptr)
			}
		}
	}

	// 恢复 clientIPs（支持新旧格式）
	if clientIPs, ok := raw["clientIPs"].(map[string]any); ok {
		for k, v := range clientIPs {
			s := new(ClientStats)
			switch val := v.(type) {
			case float64:
				s.Requests = int64(val)
			case map[string]any:
				if r, ok := val["requests"].(float64); ok {
					s.Requests = int64(r)
				}
				if b, ok := val["bytes"].(float64); ok {
					s.Bytes = int64(b)
				}
				if n, ok := val["successes"].(float64); ok {
					s.Successes = int64(n)
				}
			}
			sc.clientIPs.Store(k, s)
		}
	}
	sc.mu.Unlock()

	slog.Info("loaded stats from file", "path", filePath)
	return nil
}

// SaveToFile 保存统计数据到文件
func (sc *StatsCollector) SaveToFile() error {
	if sc.statsDir == "" {
		return nil
	}

	if err := os.MkdirAll(sc.statsDir, 0755); err != nil {
		return err
	}

	sc.mu.RLock()
	// 收集 clients
	clients := make(map[string]ClientStats)
	sc.clients.Range(func(key, value any) bool {
		s := value.(*ClientStats)
		clients[key.(string)] = ClientStats{
			Requests: atomic.LoadInt64(&s.Requests),
			Bytes:    atomic.LoadInt64(&s.Bytes),
		}
		return true
	})

	// 收集 upstreams
	upstreams := make(map[string]int64)
	sc.upstreams.Range(func(key, value any) bool {
		upstreams[key.(string)] = atomic.LoadInt64(value.(*int64))
		return true
	})

	// 收集 images
	images := make(map[string]int64)
	sc.images.Range(func(key, value any) bool {
		images[key.(string)] = atomic.LoadInt64(value.(*int64))
		return true
	})

	// 收集 clientIPs
	clientIPs := make(map[string]ClientStats)
	sc.clientIPs.Range(func(key, value any) bool {
		s := value.(*ClientStats)
		clientIPs[key.(string)] = ClientStats{
			Requests:  atomic.LoadInt64(&s.Requests),
			Bytes:     atomic.LoadInt64(&s.Bytes),
			Successes: atomic.LoadInt64(&s.Successes),
		}
		return true
	})

	saved := struct {
		TotalRequests int64                  `json:"totalRequests"`
		CacheHits     int64                  `json:"cacheHits"`
		CacheMisses   int64                  `json:"cacheMisses"`
		Clients       map[string]ClientStats `json:"clients"`
		Upstreams     map[string]int64       `json:"upstreams"`
		Images        map[string]int64       `json:"images"`
		ClientIPs     map[string]ClientStats `json:"clientIPs"`
		BytesSent     int64                  `json:"bytesSent"`
		BytesReceived int64                  `json:"bytesReceived"`
		SavedAt       string                 `json:"savedAt"`
	}{
		TotalRequests: atomic.LoadInt64(&sc.totalRequests),
		CacheHits:     atomic.LoadInt64(&sc.cacheHits),
		CacheMisses:   atomic.LoadInt64(&sc.cacheMisses),
		Clients:       clients,
		Upstreams:     upstreams,
		Images:        images,
		ClientIPs:     clientIPs,
		BytesSent:     atomic.LoadInt64(&sc.bytesSent),
		BytesReceived: atomic.LoadInt64(&sc.bytesReceived),
		SavedAt:       time.Now().Format(time.RFC3339),
	}
	sc.mu.RUnlock()

	data, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return err
	}

	filePath := filepath.Join(sc.statsDir, statsFileName)
	tmpFile := filePath + ".tmp"
	if err := os.WriteFile(tmpFile, data, 0644); err != nil {
		return err
	}

	return os.Rename(tmpFile, filePath)
}

// parseClientType 从 User-Agent 解析客户端类型
func parseClientType(userAgent string) string {
	if userAgent == "" {
		return "unknown"
	}
	ua := strings.ToLower(userAgent)

	if strings.Contains(ua, "docker") {
		return "docker"
	}
	if strings.Contains(ua, "podman") || strings.Contains(ua, "libpod") {
		return "podman"
	}
	if strings.Contains(ua, "containerd") {
		return "containerd"
	}
	if strings.Contains(ua, "crane") {
		return "crane"
	}
	if strings.Contains(ua, "skopeo") {
		return "skopeo"
	}
	if strings.Contains(ua, "buildah") {
		return "buildah"
	}
	if strings.Contains(ua, "nerdctl") {
		return "nerdctl"
	}
	if strings.Contains(ua, "go-http-client") {
		return "go-http-client"
	}
	if strings.Contains(ua, "python-requests") {
		return "python-requests"
	}
	if strings.Contains(ua, "curl") {
		return "curl"
	}
	if strings.Contains(ua, "wget") {
		return "wget"
	}
	if strings.Contains(ua, "harbor") {
		return "harbor"
	}
	if strings.Contains(ua, "aws-sdk") {
		return "aws-sdk"
	}

	return "other"
}

// parseImageName 从请求路径解析镜像名称
func parseImageName(path string) string {
	if !strings.HasPrefix(path, "/v2/") {
		return ""
	}

	path = strings.TrimPrefix(path, "/v2/")

	delimiters := []string{"/manifests/", "/blobs/", "/tags/", "/blobs/uploads/"}
	for _, delim := range delimiters {
		if idx := strings.Index(path, delim); idx > 0 {
			imageName := path[:idx]
			if len(imageName) > 100 {
				imageName = imageName[:100]
			}
			return imageName
		}
	}

	return ""
}

// IncrementRequests 增加请求计数
func (sc *StatsCollector) IncrementRequests() {
	atomic.AddInt64(&sc.totalRequests, 1)
}

// IncrementCacheHits 增加缓存命中计数
func (sc *StatsCollector) IncrementCacheHits() {
	atomic.AddInt64(&sc.cacheHits, 1)
}

// IncrementCacheMisses 增加缓存未命中计数
func (sc *StatsCollector) IncrementCacheMisses() {
	atomic.AddInt64(&sc.cacheMisses, 1)
}

// incrementMapCounter 通用的 map 计数器（用于 upstreams 和 images）
func (sc *StatsCollector) incrementMapCounter(m *sync.Map, key string) {
	for {
		val, loaded := m.LoadOrStore(key, new(int64))
		counter := val.(*int64)
		if loaded {
			old := atomic.LoadInt64(counter)
			if atomic.CompareAndSwapInt64(counter, old, old+1) {
				return
			}
		} else {
			atomic.AddInt64(counter, 1)
			return
		}
	}
}

// IncrementClient 增加客户端类型统计（请求+流量）
func (sc *StatsCollector) IncrementClient(clientType string) {
	for {
		val, loaded := sc.clients.LoadOrStore(clientType, &ClientStats{})
		s := val.(*ClientStats)
		if loaded {
			old := atomic.LoadInt64(&s.Requests)
			if atomic.CompareAndSwapInt64(&s.Requests, old, old+1) {
				return
			}
		} else {
			atomic.AddInt64(&s.Requests, 1)
			return
		}
	}
}

// AddClientBytes 增加客户端类型的流量统计
func (sc *StatsCollector) AddClientBytes(clientType string, bytes int) {
	sc.addClientBytes64(clientType, int64(bytes))
}

func (sc *StatsCollector) addClientBytes64(clientType string, bytes int64) {
	val, _ := sc.clients.LoadOrStore(clientType, &ClientStats{})
	s := val.(*ClientStats)
	atomic.AddInt64(&s.Bytes, bytes)
}

// IncrementUpstream 增加上游主机计数
func (sc *StatsCollector) IncrementUpstream(upstream string) {
	sc.incrementMapCounter(&sc.upstreams, upstream)
}

// IncrementImage 增加镜像计数
func (sc *StatsCollector) IncrementImage(imageName string) {
	if imageName == "" {
		return
	}
	sc.incrementMapCounter(&sc.images, imageName)
}

// IncrementClientIP 增加客户端 IP 统计（请求+流量）
func (sc *StatsCollector) IncrementClientIP(ip string) {
	if ip == "" {
		return
	}
	for {
		val, loaded := sc.clientIPs.LoadOrStore(ip, &ClientStats{})
		s := val.(*ClientStats)
		if loaded {
			old := atomic.LoadInt64(&s.Requests)
			if atomic.CompareAndSwapInt64(&s.Requests, old, old+1) {
				return
			}
		} else {
			atomic.AddInt64(&s.Requests, 1)
			return
		}
	}
}

// AddClientIPBytes 增加客户端 IP 的流量统计
func (sc *StatsCollector) AddClientIPBytes(ip string, bytes int) {
	sc.addClientIPBytes64(ip, int64(bytes))
}

func (sc *StatsCollector) addClientIPBytes64(ip string, bytes int64) {
	if ip == "" {
		return
	}
	val, _ := sc.clientIPs.LoadOrStore(ip, &ClientStats{})
	s := val.(*ClientStats)
	atomic.AddInt64(&s.Bytes, bytes)
}

// IncrementClientIPSuccess 记录客户端 IP 收到成功响应（2xx/3xx）的次数
func (sc *StatsCollector) IncrementClientIPSuccess(ip string) {
	if ip == "" {
		return
	}
	val, _ := sc.clientIPs.LoadOrStore(ip, &ClientStats{})
	s := val.(*ClientStats)
	atomic.AddInt64(&s.Successes, 1)
}

// AddBytesReceived 增加接收字节数（从上游下载的流量）
func (sc *StatsCollector) AddBytesReceived(bytes int) {
	atomic.AddInt64(&sc.bytesReceived, int64(bytes))
}

// IncrementActiveConns 增加活跃连接数
func (sc *StatsCollector) IncrementActiveConns() {
	atomic.AddInt64(&sc.activeConns, 1)
}

// DecrementActiveConns 减少活跃连接数
func (sc *StatsCollector) DecrementActiveConns() {
	atomic.AddInt64(&sc.activeConns, -1)
}

// AddBytesSent 累计发送给客户端的字节数。
// 瞬时速率不再在这里维护——旧的单桶 1 秒窗口在长下载场景下几乎恒为 0，
// 现在统一由 liveRate 滑动窗口统计（见 live.go）。
func (sc *StatsCollector) AddBytesSent(bytes int) {
	if bytes <= 0 {
		return
	}
	atomic.AddInt64(&sc.bytesSent, int64(bytes))
}

// GetActiveConns 获取当前活跃连接数
func (sc *StatsCollector) GetActiveConns() int64 {
	return atomic.LoadInt64(&sc.activeConns)
}

// GetBytesRate 获取当前上行速率（字节/秒，滑动窗口平均值）
func (sc *StatsCollector) GetBytesRate() int64 {
	tx, _ := liveRate.rates()
	return int64(tx)
}

// completedRequestStats 描述一次已完成代理请求要写入累计统计的数据。
type completedRequestStats struct {
	status       int
	fallbackSize int64
	cacheStatus  string
	clientType   string
	clientIP     string
	upstreamHost string
	imageName    string
}

// beginTrackedRequest 在写锁下登记在途任务并递增活跃连接数，
// 保证 GetStats 中的活跃连接数与在途任务数一致。
// 锁顺序恒定为 sc.mu -> tracker.mu，避免死锁。
func (sc *StatsCollector) beginTrackedRequest(tracker *LiveTracker, c *gin.Context) {
	sc.mu.Lock()
	if tracker != nil {
		tracker.Begin(c)
	}
	sc.IncrementActiveConns()
	sc.mu.Unlock()
}

// finishTrackedRequest 在同一写锁内原子完成「移出在途表」与「写入累计统计」，
// 与 GetStats 的读锁互斥，确保每笔请求在任意一次快照中恰好计一次（既不双计也不漏计）。
// 锁顺序恒定为 sc.mu -> tracker.mu。
func (sc *StatsCollector) finishTrackedRequest(
	tracker *LiveTracker,
	c *gin.Context,
	status int,
	recordStats bool,
	req *completedRequestStats,
) int64 {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.DecrementActiveConns()

	var task *liveTask
	if tracker != nil {
		task = tracker.Finish(c, status)
	}
	if task == nil {
		task = liveTaskOf(c)
	}

	if sc.onAfterLiveFinish != nil {
		sc.onAfterLiveFinish()
	}

	if !recordStats || req == nil {
		return 0
	}

	size := req.fallbackSize
	if task != nil && task.size() > 0 {
		size = task.size()
	}

	sc.IncrementRequests()

	// 缓存统计（只统计成功的请求）
	if req.status >= 200 && req.status < 400 {
		switch req.cacheStatus {
		case "HIT":
			sc.IncrementCacheHits()
		case "MISS":
			sc.IncrementCacheMisses()
		}
	}

	// 客户端类型统计（所有请求）
	sc.IncrementClient(req.clientType)

	// 上游统计（所有请求）
	if req.upstreamHost != "" {
		sc.IncrementUpstream(req.upstreamHost)
	}

	// 镜像统计（所有请求）
	sc.IncrementImage(req.imageName)

	// 客户端 IP 统计
	sc.IncrementClientIP(req.clientIP)
	if req.status >= 200 && req.status < 400 {
		sc.IncrementClientIPSuccess(req.clientIP)
	}

	// 流量统计（成功的请求）
	if req.status >= 200 && req.status < 400 && size > 0 {
		atomic.AddInt64(&sc.bytesSent, size)

		// 接收流量统计：优先用真正从上游读到的字节数，
		// 缓存命中的请求读到的上游字节为 0，天然不会计入。
		if recv := taskRecvBytes(task); recv > 0 {
			atomic.AddInt64(&sc.bytesReceived, recv)
		} else if req.cacheStatus != "HIT" {
			atomic.AddInt64(&sc.bytesReceived, size)
		}

		// 按客户端类型和 IP 统计流量
		sc.addClientBytes64(req.clientType, size)
		sc.addClientIPBytes64(req.clientIP, size)
	}

	return size
}

// GetStats 获取统计数据
func (sc *StatsCollector) GetStats() map[string]any {
	uptime := time.Since(sc.startTime)

	// 持读锁同时采样在途任务与累计统计，与 finishTrackedRequest 的写锁互斥，
	// 保证在途→累计切换期间不会出现双计或漏计。
	sc.mu.RLock()
	lt := sc.live

	var pending livePendingStats
	if lt != nil {
		pending = lt.pendingStats()
	}

	if sc.onAfterPendingScan != nil {
		sc.onAfterPendingScan()
	}

	// 收集 clients（累计部分）
	clients := make(map[string]ClientStats)
	sc.clients.Range(func(key, value any) bool {
		s := value.(*ClientStats)
		clients[key.(string)] = ClientStats{
			Requests: atomic.LoadInt64(&s.Requests),
			Bytes:    atomic.LoadInt64(&s.Bytes),
		}
		return true
	})

	// 收集 upstreams
	upstreams := make(map[string]int64)
	sc.upstreams.Range(func(key, value any) bool {
		upstreams[key.(string)] = atomic.LoadInt64(value.(*int64))
		return true
	})

	// 收集 images（累计部分）
	images := make(map[string]int64)
	sc.images.Range(func(key, value any) bool {
		images[key.(string)] = atomic.LoadInt64(value.(*int64))
		return true
	})

	// 收集 clientIPs（累计部分）
	mergedIPs := make(map[string]ClientStats)
	sc.clientIPs.Range(func(key, value any) bool {
		s := value.(*ClientStats)
		mergedIPs[key.(string)] = ClientStats{
			Requests:  atomic.LoadInt64(&s.Requests),
			Bytes:     atomic.LoadInt64(&s.Bytes),
			Successes: atomic.LoadInt64(&s.Successes),
		}
		return true
	})

	totalRequests := atomic.LoadInt64(&sc.totalRequests) + pending.activeRequests
	cacheHits := atomic.LoadInt64(&sc.cacheHits)
	cacheMisses := atomic.LoadInt64(&sc.cacheMisses)
	bytesSent := atomic.LoadInt64(&sc.bytesSent) + pending.bytesSent
	bytesReceived := atomic.LoadInt64(&sc.bytesReceived) + pending.bytesReceived
	activeConns := atomic.LoadInt64(&sc.activeConns)
	sc.mu.RUnlock()

	// 锁外叠加在途分项、过滤探测 IP 与读取滑动速率，缩短持锁时长并避免嵌套 rateMeter.mu
	for k, p := range pending.clients {
		cur := clients[k]
		cur.Requests += p.Requests
		cur.Bytes += p.Bytes
		clients[k] = cur
	}

	for k, count := range pending.images {
		images[k] += count
	}

	for k, p := range pending.clientIPs {
		cur := mergedIPs[k]
		cur.Requests += p.Requests
		cur.Bytes += p.Bytes
		cur.Successes += p.Successes
		mergedIPs[k] = cur
	}

	clientIPs := make(map[string]ClientStats, len(mergedIPs))
	for ip, s := range mergedIPs {
		if !pending.activeIPs[ip] && isProbeClient(s.Requests, s.Bytes, s.Successes) {
			continue
		}
		clientIPs[ip] = s
	}

	rateSource := liveRate
	if lt != nil {
		rateSource = lt.rate
	}
	txRate, rxRate := rateSource.rates()

	return map[string]any{
		"totalRequests": totalRequests,
		"cacheHits":     cacheHits,
		"cacheMisses":   cacheMisses,
		"uptime":        uptime.Seconds(),
		"clients":       clients,
		"upstreams":     upstreams,
		"images":        images,
		"clientIPs":     clientIPs,
		"bytesSent":     bytesSent,
		"bytesReceived": bytesReceived,
		"activeConns":   activeConns,
		"bytesRate":     txRate,
		"bytesRateRx":   rxRate,
		"rateWindow":    rateSource.windowSeconds(),
	}
}
