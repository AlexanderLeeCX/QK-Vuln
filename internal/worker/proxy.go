package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qk-vuln/qk-vuln/internal/scope"
	workerv1 "github.com/qk-vuln/qk-vuln/pkg/proto/worker/v1"
)

type egressProxy struct {
	auth        scope.Authorization
	level       scope.ScanLevel
	intrusive   bool
	transport   *http.Transport
	mutex       sync.Mutex
	resolutions map[string][]netip.Addr
}

func newEgressGuard(spec *workerv1.SubtaskSpec) (*egressProxy, error) {
	var auth scope.Authorization
	if err := json.Unmarshal(spec.ScopeSnapshot, &auth); err != nil {
		return nil, err
	}
	return &egressProxy{auth: auth, level: scope.ScanLevel(spec.ScanLevel), intrusive: spec.Intrusive, resolutions: make(map[string][]netip.Addr)}, nil
}

func startEgressProxy(ctx context.Context, spec *workerv1.SubtaskSpec) (string, func(), error) {
	proxy, err := newEgressGuard(spec)
	if err != nil {
		return "", nil, err
	}
	proxy.transport = &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConns: 100, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second}
	proxy.transport.DialContext = proxy.dialContext
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{Handler: proxy, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	go server.Serve(listener)
	shutdown := func() {
		server.Shutdown(context.Background())
		listener.Close()
	}
	go func() {
		<-ctx.Done()
		shutdown()
	}()
	return "http://" + listener.Addr().String(), shutdown, nil
}

func (proxy *egressProxy) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodConnect {
		proxy.handleConnect(writer, request)
		return
	}
	if err := proxy.checkURL(request.Context(), request.URL); err != nil {
		http.Error(writer, "target denied by QK scope guard", http.StatusForbidden)
		return
	}
	outbound := request.Clone(request.Context())
	outbound.RequestURI = ""
	outbound.Header = request.Header.Clone()
	outbound.Header.Del("Proxy-Authorization")
	outbound.Header.Del("Proxy-Connection")
	outbound.Header.Del("Connection")
	response, err := proxy.transport.RoundTrip(outbound)
	if err != nil {
		http.Error(writer, "authorized upstream request failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for key, values := range response.Header {
		for _, value := range values {
			writer.Header().Add(key, value)
		}
	}
	writer.WriteHeader(response.StatusCode)
	io.Copy(writer, response.Body)
}

func (proxy *egressProxy) handleConnect(writer http.ResponseWriter, request *http.Request) {
	host, portText, err := net.SplitHostPort(request.Host)
	if err != nil {
		http.Error(writer, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		http.Error(writer, "invalid CONNECT port", http.StatusBadRequest)
		return
	}
	addresses, err := proxy.authorizedAddresses(request.Context(), host, port)
	if err != nil || len(addresses) == 0 {
		http.Error(writer, "target denied by QK scope guard", http.StatusForbidden)
		return
	}
	remote, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(request.Context(), "tcp", net.JoinHostPort(addresses[0].String(), portText))
	if err != nil {
		http.Error(writer, "authorized upstream connection failed", http.StatusBadGateway)
		return
	}
	hijacker, ok := writer.(http.Hijacker)
	if !ok {
		remote.Close()
		http.Error(writer, "CONNECT not supported", http.StatusInternalServerError)
		return
	}
	client, buffer, err := hijacker.Hijack()
	if err != nil {
		remote.Close()
		return
	}
	if _, err := buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		remote.Close()
		return
	}
	if err := buffer.Flush(); err != nil {
		client.Close()
		remote.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(remote, client); done <- struct{}{} }()
	go func() { io.Copy(client, remote); done <- struct{}{} }()
	<-done
	client.Close()
	remote.Close()
}

func (proxy *egressProxy) checkURL(ctx context.Context, value *url.URL) error {
	if value == nil || value.User != nil {
		return fmt.Errorf("invalid URL")
	}
	target, err := scope.ParseTarget(value.String())
	if err != nil {
		return err
	}
	if result := scope.Evaluate(proxy.auth, target, proxy.level, proxy.intrusive, time.Now()); result.Decision != scope.Allow {
		return fmt.Errorf("URL denied")
	}
	_, err = proxy.authorizedAddresses(ctx, target.Host, target.Port)
	return err
}

func (proxy *egressProxy) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, err
	}
	addresses, err := proxy.authorizedAddresses(ctx, host, port)
	if err != nil || len(addresses) == 0 {
		return nil, fmt.Errorf("upstream address denied")
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(addresses[0].String(), portText))
}

func (proxy *egressProxy) authorizedAddresses(ctx context.Context, host string, port int) ([]netip.Addr, error) {
	key := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
	proxy.mutex.Lock()
	cached := proxy.resolutions[key]
	proxy.mutex.Unlock()
	if cached != nil {
		return cached, nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		target, err := scope.ParseTarget(netip.AddrPortFrom(addr.Unmap(), uint16(port)).String())
		if err != nil {
			return nil, err
		}
		if result := scope.Evaluate(proxy.auth, target, proxy.level, proxy.intrusive, time.Now()); result.Decision != scope.Allow {
			return nil, fmt.Errorf("IP target denied")
		}
		proxy.cacheResolution(key, []netip.Addr{addr.Unmap()})
		return []netip.Addr{addr.Unmap()}, nil
	}
	target, err := scope.ParseTarget(net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	if result := scope.Evaluate(proxy.auth, target, proxy.level, proxy.intrusive, time.Now()); result.Decision != scope.Allow {
		return nil, fmt.Errorf("host target denied")
	}
	canonical, err := net.DefaultResolver.LookupCNAME(ctx, host)
	if err == nil {
		canonical = strings.TrimSuffix(strings.ToLower(canonical), ".")
		if canonical != strings.ToLower(strings.TrimSuffix(host, ".")) {
			alias, parseErr := scope.ParseTarget(canonical)
			if parseErr != nil {
				return nil, parseErr
			}
			if result := scope.Evaluate(proxy.auth, alias, proxy.level, proxy.intrusive, time.Now()); result.Decision != scope.Allow {
				return nil, fmt.Errorf("CNAME target denied")
			}
		}
	}
	resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	allowed := make([]netip.Addr, 0, len(resolved))
	for _, item := range resolved {
		addr := item.IP
		parsed, ok := netip.AddrFromSlice(addr)
		if !ok {
			continue
		}
		parsed = parsed.Unmap()
		ipTarget, _ := scope.ParseTarget(netip.AddrPortFrom(parsed, uint16(port)).String())
		result := scope.Evaluate(proxy.auth, ipTarget, proxy.level, proxy.intrusive, time.Now())
		if result.Decision == scope.Deny {
			continue
		}
		if result.Decision == scope.Allow {
			allowed = append([]netip.Addr{parsed}, allowed...)
		} else {
			allowed = append(allowed, parsed)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("no authorized resolved address")
	}
	proxy.cacheResolution(key, allowed)
	return allowed, nil
}

func (proxy *egressProxy) cacheResolution(key string, addresses []netip.Addr) {
	proxy.mutex.Lock()
	proxy.resolutions[key] = addresses
	proxy.mutex.Unlock()
}
