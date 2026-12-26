//go:build !lite
// +build !lite

package main

import (
	"log/slog"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// accessLogMiddleware 访问日志中间件（完整版，带统计）
func accessLogMiddleware(statsCollector *StatsCollector) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path
		query := c.Request.URL.RawQuery

		// 排除不需要统计和记录日志的路径
		excludePaths := []string{"/healthz", "/admin", "/help", "/favicon.ico"}
		shouldSkip := false
		for _, excludePath := range excludePaths {
			if path == excludePath || strings.HasPrefix(path, excludePath+"/") {
				shouldSkip = true
				break
			}
		}

		// 只统计代理请求（/v2/ 和 /token/ 路径）
		isProxyRequest := strings.HasPrefix(path, "/v2/") || strings.HasPrefix(path, "/token/")

		// 登记实时任务并统计活跃连接（只统计代理请求）
		track := statsCollector != nil && isProxyRequest && !shouldSkip
		tracker := live
		if track {
			if bound := statsCollector.liveTracker(); bound != nil {
				tracker = bound
			}
			statsCollector.beginTrackedRequest(tracker, c)
		}

		// 清理必须放在 defer 里：下游 handler 若 panic，c.Next() 之后的语句
		// 不会执行（panic 由更外层的 gin.Recovery 兜住），不 defer 的话活跃
		// 连接数会只增不减，实时任务也会永久滞留在 active 表中。
		// 正常路径通过 finishTrackedRequest 在同一把锁内完成「移出在途表」与
		// 「写入累计统计」，避免 GetStats 在切换瞬间双计或漏计；defer 仅作异常兜底。
		settled := false
		defer func() {
			if settled || !track {
				return
			}
			settled = true
			statsCollector.finishTrackedRequest(tracker, c, c.Writer.Status(), false, nil)
		}()

		// 处理请求
		c.Next()

		if shouldSkip {
			return
		}

		status := c.Writer.Status()
		size := int64(c.Writer.Size())
		cacheStatus := cacheStateOf(c)

		// 收集统计数据（所有代理请求，不管状态码）
		if track {
			settled = true
			var upstreamHost string
			if v, exists := c.Get("upstreamHost"); exists {
				if s, ok := v.(string); ok {
					upstreamHost = s
				}
			}
			size = statsCollector.finishTrackedRequest(tracker, c, status, true, &completedRequestStats{
				status:       status,
				fallbackSize: size,
				cacheStatus:  cacheStatus,
				clientType:   parseClientType(c.GetHeader("User-Agent")),
				clientIP:     c.ClientIP(),
				upstreamHost: upstreamHost,
				imageName:    parseImageName(path),
			})
		}

		// 记录访问日志
		latency := time.Since(start)
		requestID, _ := c.Get("requestID")

		slog.Info("request",
			"request_id", requestID,
			"method", c.Request.Method,
			"path", path,
			"query", query,
			"status", status,
			"latency_ms", latency.Milliseconds(),
			"size", size,
			"client_ip", c.ClientIP(),
			"cache", cacheStatus,
		)
	}
}

// taskRecvBytes 安全地读取任务的上游接收字节数。
func taskRecvBytes(task *liveTask) int64 {
	if task == nil {
		return 0
	}
	return task.recvBytes()
}
