package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	// maxRedirects 最大重定向次数
	maxRedirects = 10
)

var tr = &http.Transport{
	MaxIdleConns:          100,
	IdleConnTimeout:       30 * time.Second,
	MaxIdleConnsPerHost:   10,
	TLSHandshakeTimeout:   10 * time.Second,
	ResponseHeaderTimeout: 30 * time.Second,
	Proxy:                 http.ProxyFromEnvironment,
}

// urlCache 缓存解析后的 URL，避免重复解析
var urlCache sync.Map // map[string]*url.URL

// getURLCached 获取缓存的 URL，如果不存在则解析并缓存
func getURLCached(urlStr string) (*url.URL, error) {
	if cached, ok := urlCache.Load(urlStr); ok {
		return cached.(*url.URL), nil
	}

	u, err := url.Parse(urlStr)
	if err != nil {
		return nil, err
	}

	// 尝试存储到缓存（如果已有其他 goroutine 存储了，使用那个）
	actual, _ := urlCache.LoadOrStore(urlStr, u)
	return actual.(*url.URL), nil
}

func findRegistryURL(host string) (*url.URL, error) {
	registryMap := GetRegistryMap()

	if DomainSuffix != "" {
		// 当请求域名等于 DomainSuffix 时，使用默认 registry
		if DomainSuffix == host {
			if defaultRegistry := registryMap["default"]; defaultRegistry != "" {
				return getURLCached(defaultRegistry)
			}
		} else if suffix, found := strings.CutSuffix(host, "."+DomainSuffix); found {
			// 处理带前缀的镜像仓库域名
			registryURL := registryMap[suffix]
			if registryURL != "" {
				return getURLCached(registryURL)
			}
		}
	}
	return nil, fmt.Errorf("invalid registry [%s] given", host)
}

// redirectContextKey 在请求上下文中记录代理内部重定向状态（仅限单次请求链）。
type redirectContextKey struct{}

type redirectState struct {
	redirected      bool
	skipSharedCache bool
}

func redirectStateFromRequest(req *http.Request) redirectState {
	if req == nil {
		return redirectState{}
	}
	state, _ := req.Context().Value(redirectContextKey{}).(redirectState)
	return state
}

// sanitizeURLForLog 去除 URL 中的用户凭据、查询参数与片段，避免将签名或令牌写入日志。
func sanitizeURLForLog(u *url.URL) string {
	if u == nil {
		return ""
	}
	sanitized := url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
		Path:   u.Path,
	}
	return sanitized.String()
}

// redirectTransport 包装 Transport 以支持在代理内部处理重定向
type redirectTransport struct {
	transport http.RoundTripper
}

func hasRequestBody(req *http.Request) bool {
	if req == nil {
		return false
	}
	if req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
		return true
	}
	return req.Body != nil && req.Body != http.NoBody
}

func isBodylessGetOrHead(req *http.Request) bool {
	if req == nil {
		return false
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	return !hasRequestBody(req)
}

func (rt *redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// 跟踪重定向次数
	redirectCount := 0
	currentReq := req
	state := redirectStateFromRequest(req)

	for {
		// 执行原始请求
		resp, err := rt.transport.RoundTrip(currentReq)
		if err != nil {
			return nil, err
		}

		// 如果不是重定向响应，直接返回
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			return resp, nil
		}

		location := resp.Header.Get("Location")
		if location == "" {
			return resp, nil
		}

		redirectURL, err := url.Parse(location)
		if err != nil {
			return resp, nil // 返回原始响应，让客户端处理
		}
		resolvedURL := currentReq.URL.ResolveReference(redirectURL)
		if resolvedURL.Scheme != "http" && resolvedURL.Scheme != "https" {
			return resp, nil
		}

		// 指向完全相同的 URL 时停止跟随，避免死循环
		if resolvedURL.String() == currentReq.URL.String() {
			return resp, nil
		}

		// 相对重定向和同主机重定向属于新增的内部跟随分支：
		// 在关闭原响应体之前，限定仅对无请求体的 GET/HEAD 内部跟随；
		// 其余方法或带请求体的请求直接原样返回重定向响应，避免丢弃流式上传数据。
		newlyFollowed := !redirectURL.IsAbs() || strings.EqualFold(resolvedURL.Host, currentReq.URL.Host)
		if newlyFollowed && !isBodylessGetOrHead(currentReq) {
			return resp, nil
		}

		// 检查重定向次数
		redirectCount++
		if redirectCount >= maxRedirects {
			slog.Warn("too many redirects, returning response to client", "count", redirectCount)
			return resp, nil
		}

		debugLog("following redirect", "count", redirectCount, "from", currentReq.URL.Host, "to", resolvedURL.Host)

		// 创建新的重定向请求（不能使用 req.Clone，因为会复制 RequestURI）
		var body io.Reader
		var bodyCloser io.Closer
		// 307和308重定向需要保持原始请求方法和请求体；
		// 若请求带请求体且无法无损重放，直接返回原始重定向响应给客户端。
		if (resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusPermanentRedirect) && hasRequestBody(currentReq) {
			if currentReq.GetBody == nil {
				return resp, nil
			}
			bodyCopy, err := currentReq.GetBody()
			if err != nil {
				return resp, nil
			}
			body = bodyCopy
			bodyCloser = bodyCopy
		}
		// 相对重定向和同主机重定向标记整条重定向链跳过共享缓存写入，
		// 避免把原本不会落盘的响应或带鉴权语义的响应头写入共享缓存。
		nextState := redirectState{
			redirected:      true,
			skipSharedCache: state.skipSharedCache || newlyFollowed,
		}
		nextCtx := context.WithValue(currentReq.Context(), redirectContextKey{}, nextState)

		redirectReq, err := http.NewRequestWithContext(nextCtx, currentReq.Method, resolvedURL.String(), body)
		if err != nil {
			if bodyCloser != nil {
				bodyCloser.Close()
			}
			slog.Error("failed to create redirect request", "error", err)
			return resp, nil // 返回原始响应
		}

		// 确认会发起下一跳后再关闭原始响应体，保证未跟随或构造失败时响应体完整可读
		resp.Body.Close()
		if bodyCloser != nil {
			defer bodyCloser.Close()
		}

		sameOrigin := resolvedURL.Scheme == currentReq.URL.Scheme && strings.EqualFold(resolvedURL.Host, currentReq.URL.Host)
		// 复制原始请求的头部（除了 Host）
		// 注意：跨域重定向不要复制 Authorization，因为 presigned URL 已经包含了签名，
		// 额外的 header 会导致签名验证失败（如 Cloudflare R2 等）；同源重定向则保留。
		for k, v := range currentReq.Header {
			// 跳过一些不应该复制的头部
			lowerKey := strings.ToLower(k)
			if lowerKey == "host" || lowerKey == "connection" {
				continue
			}
			if lowerKey == "authorization" && !sameOrigin {
				continue
			}
			redirectReq.Header[k] = v
		}

		// 设置 Host header
		redirectReq.Host = resolvedURL.Host

		// 继续处理下一次重定向
		currentReq = redirectReq
		state = nextState
	}
}

var realmRe = regexp.MustCompile(`(?i)\brealm\s*=\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,\s]+)`)

// getRealm 从 Www-Authenticate header 字符串中提取 realm 的值（不包含引号）
func getRealm(header string) (string, bool) {
	m := realmRe.FindStringSubmatch(header)
	if len(m) < 2 {
		return "", false
	}
	return strings.Trim(m[1], `"'`), true
}

// replaceRealm 用 newRealm 替换 header 中的 realm 值（返回新的 header 字符串）
func replaceRealm(header, newRealm string) string {
	return realmRe.ReplaceAllStringFunc(header, func(m string) string {
		return `realm="` + newRealm + `"`
	})
}

// forward handles proxy requests
func forward(c *gin.Context) {
	// 让实时监控在字节流经时就能记账（lite 构建下是空操作）。
	// 必须放在任何写响应之前，缓存命中路径同样需要覆盖。
	metricAttachWriter(c)

	// 检查缓存（仅对 GET 请求）
	if c.Request.Method == "GET" && CacheDir != "" {
		if readFromCache(c) {
			return
		}
	}

	// 预先检查registry是否存在（针对使用DomainSuffix的情况）
	if DomainSuffix != "" && strings.Contains(c.Request.Host, DomainSuffix) {
		_, err := findRegistryURL(c.Request.Host)
		if err != nil {
			slog.Error("registry not found for host", "host", c.Request.Host, "error", err)
			c.JSON(http.StatusNotFound, gin.H{
				"message": fmt.Sprintf("registry not found: %s, please visit /help for available registries", c.Request.Host),
			})
			return
		}
	}

	// handle proxy request
	proxy := httputil.ReverseProxy{
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			// 区分客户端断开和真正的代理错误
			if errors.Is(err, context.Canceled) {
				slog.Debug("client disconnected", "path", req.URL.Path)
				return
			}
			slog.Error("proxy error", "error", err)
			rw.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(rw, "Bad Gateway: %v", err)
		},
		Director: func(req *http.Request) {
			registryMap := GetRegistryMap()

			// 初始化请求的基本信息, 默认使用默认registry
			defaultURL, err := getURLCached(registryMap["default"])
			if err != nil {
				slog.Error("failed to parse default registry URL", "error", err)
				// 设置一个无效的 URL，让代理返回错误
				req.URL.Scheme = "invalid"
				req.URL.Host = "invalid"
				return
			}
			req.URL.Scheme = defaultURL.Scheme
			req.URL.Host = defaultURL.Host
			req.Host = defaultURL.Host

			// 记录上游主机（用于统计与实时任务展示）
			c.Set("upstreamHost", defaultURL.Host)
			metricNoteUpstream(c, defaultURL.Host)

			// 检查是否为IP地址
			host := c.Request.Host
			if hostWithPort, _, err := net.SplitHostPort(c.Request.Host); err == nil {
				host = hostWithPort
			}

			if net.ParseIP(host) != nil {
				slog.Warn("client request host is IP address, using default upstream", "client_ip", c.ClientIP(), "host", c.Request.Host, "upstream", registryMap["default"])
			} else {
				// 只有在启用 DomainSuffix 模式时，才做基于域名的 registry 路由查找。
				// 单上游模式（DomainSuffix == ""）直接使用默认 upstream，避免无意义的告警日志。
				if DomainSuffix != "" {
					u, err := findRegistryURL(c.Request.Host)
					if err != nil {
						slog.Warn("registry not found, using default", "host", c.Request.Host, "default", registryMap["default"])
					} else {
						req.URL.Scheme = u.Scheme
						req.URL.Host = u.Host
						req.Host = u.Host
						c.Set("upstreamHost", u.Host)
						metricNoteUpstream(c, u.Host)
					}
				}
			}

			// 处理 token 路径
			if strings.HasPrefix(req.URL.Path, "/token/") {
				upstream := req.URL.Path[len("/token/"):]
				u, err := url.Parse(upstream)
				if err != nil {
					// 尝试修复被Nginx合并斜杠的URL：把 https:/xxx 变成 https://xxx
					if strings.HasPrefix(upstream, "http:/") && !strings.HasPrefix(upstream, "http://") {
						upstream = "http://" + upstream[len("http:/"):]
						u, err = url.Parse(upstream)
					} else if strings.HasPrefix(upstream, "https:/") && !strings.HasPrefix(upstream, "https://") {
						upstream = "https://" + upstream[len("https:/"):]
						u, err = url.Parse(upstream)
					}
					if err != nil {
						slog.Error("failed to parse token URL", "error", err)
						req.URL.Scheme = "invalid"
						req.URL.Host = "invalid"
						return
					}
				}
				// 验证 URL scheme，只允许 http 和 https
				if u.Scheme != "http" && u.Scheme != "https" {
					slog.Error("invalid token URL scheme", "scheme", u.Scheme)
					req.URL.Scheme = "invalid"
					req.URL.Host = "invalid"
					return
				}
				// 验证 Host 不为空
				if u.Host == "" {
					slog.Error("token URL has empty host")
					req.URL.Scheme = "invalid"
					req.URL.Host = "invalid"
					return
				}
				// 改过的 url 例如: http://127.0.0.1:5000/token/https://auth.docker.io/token?client_id=containerization-registry-client&service=registry.docker.io&scope=repository:library/alpine:pull
				// 需要修改为: https://auth.docker.io/token?client_id=containerization-registry-client&service=registry.docker.io&scope=repository:library/alpine:pull
				req.URL.Scheme = u.Scheme
				req.URL.Host = u.Host
				req.Host = u.Host
				req.URL.Path = u.Path
				if u.RawQuery != "" {
					req.URL.RawQuery = u.RawQuery
				}
			}

			debugLog("proxy request",
				"method", c.Request.Method,
				"from", c.Request.URL.RequestURI(),
				"to", fmt.Sprintf("%s://%s%s", req.URL.Scheme, req.URL.Host, req.URL.RequestURI()))
		},
		ModifyResponse: func(resp *http.Response) error {
			rState := redirectStateFromRequest(resp.Request)

			// 匿名请求遇到 401 时记录日志；不输出完整重定向 URL 或查询参数，防止泄露签名参数
			if resp.StatusCode == http.StatusUnauthorized {
				if rState.redirected {
					host := ""
					if resp.Request != nil && resp.Request.URL != nil {
						host = resp.Request.URL.Host
					}
					slog.Warn("proxy received 401 Unauthorized",
						"host", host,
						"path", c.Request.URL.Path,
						"redirected", true)
				} else {
					var reqURL *url.URL
					if resp.Request != nil {
						reqURL = resp.Request.URL
					}
					slog.Warn("proxy received 401 Unauthorized", "url", sanitizeURLForLog(reqURL))
				}
			}

			// 处理 Www-Authenticate header，修改 realm 地址到本服务
			if wwwAuth := resp.Header.Get("Www-Authenticate"); wwwAuth != "" {
				realmURL, ok := getRealm(wwwAuth)
				if !ok {
					slog.Error("failed to extract realm from Www-Authenticate header", "arg1", wwwAuth)
					return nil
				}

				// 修改 realm 地址到本服务
				// 优先检查反向代理传递的 X-Forwarded-Proto 头部
				reqScheme := c.GetHeader("X-Forwarded-Proto")
				if reqScheme == "" {
					// 如果没有 X-Forwarded-Proto，检查是否为 TLS 连接
					if c.Request.TLS != nil {
						reqScheme = "https"
					} else {
						reqScheme = "http"
					}
				}
				reqHost := c.Request.Host
				// 如果反向代理设置了 X-Forwarded-Host，使用它
				if fwdHost := c.GetHeader("X-Forwarded-Host"); fwdHost != "" {
					reqHost = fwdHost
				}
				// 把原始 realm 地址拼接到 /token/ 后
				proxyRealURL := fmt.Sprintf("%s://%s/token/%s", reqScheme, reqHost, realmURL)

				newWWWAuth := replaceRealm(wwwAuth, proxyRealURL)
				resp.Header.Set("Www-Authenticate", newWWWAuth)

				debugLog("modified Www-Authenticate", "value", newWWWAuth)
			}

			// 写入缓存（同步读取响应体，异步写入文件）
			if CacheDir != "" && !rState.skipSharedCache {
				writeToCache(resp)
			}

			// 实时统计下行流量：包装在最外层，统计的是真正从上游读到的字节
			metricWrapUpstream(c, resp)

			return nil
		},
		Transport: &redirectTransport{transport: tr},
	}

	proxy.ServeHTTP(c.Writer, c.Request)
}
