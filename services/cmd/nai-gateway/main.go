package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	gw "github.com/nai-virt/naiv/services/gateway"
	sched "github.com/nai-virt/naiv/services/scheduler"
)

func main() {
	var (
		listenAddr       = flag.String("listen", envOr("NAI_GATEWAY_LISTEN", ":8080"), "HTTP listen address")
		metricsListen    = flag.String("metrics-listen", os.Getenv("NAI_GATEWAY_METRICS_LISTEN"), "Optional dedicated Prometheus /metrics listen address (e.g. :9102; /metrics is always also served on --listen)")
		schedulerURL     = flag.String("scheduler-url", os.Getenv("NAI_SCHEDULER_URL"), "External nai-scheduler HTTP URL (empty uses embedded scheduler)")
		embedded         = flag.Bool("embedded-scheduler", false, "Run an embedded in-process nai-scheduler (auto-enabled when --scheduler-url is empty)")
		joinToken        = flag.String("join-token", os.Getenv("NAI_JOIN_TOKEN"), "Cluster join token")
		apiToken         = flag.String("api-token", envFirst("NAI_API_TOKEN", "NAI_API_KEY"), "Shared API key required on control-plane requests (X-API-Key or Bearer; empty disables in dev mode)")
		nodeAPIToken     = flag.String("node-api-token", os.Getenv("NAI_NODE_API_TOKEN"), "API key forwarded to nai-manager nodes (defaults to --api-token when set)")
		proxyDomains     = flag.String("proxy-domains", envOr("NAI_PROXY_DOMAINS", "vm.nai.local"), "Comma-separated Mode A wildcard proxy domains (<port>-<vm_id>.<domain>)")
		strategyName     = flag.String("strategy", envOr("NAI_SCHEDULER_STRATEGY", "cache-affinity"), "Embedded scheduler strategy: cache-affinity | least-loaded")
		relayPublicURLs  = flag.String("relay-public-urls", os.Getenv("NAI_RELAY_PUBLIC_URLS"), "Optional comma-separated public nai-relay URLs advertised to Mac nodes that fail direct reachability probe")
		skipFleetMetrics = flag.Bool("metrics-skip-fleet", envBool("NAI_GATEWAY_METRICS_SKIP_FLEET", false), "Omit fleet gauges from gateway /metrics (recommended for N-replica gateways scraping standalone nai-scheduler)")
	)
	flag.Parse()

	var schedClient gw.SchedulerClient
	if *embedded || strings.TrimSpace(*schedulerURL) == "" {
		reg := sched.NewNodeRegistry(sched.RegistryConfig{
			JoinToken: *joinToken,
		}, nil)
		var strat sched.Strategy = sched.NewCacheAffinityStrategy()
		if *strategyName == "least-loaded" {
			strat = sched.NewLeastLoadedStrategy()
		}
		svc := sched.NewService(reg, sched.NewEngine(reg, strat))
		schedClient = gw.NewDirectSchedulerClient(svc)
		log.Printf("nai-gateway using embedded scheduler (strategy=%s)", strat.Name())
	} else {
		schedClient = gw.NewHTTPSchedulerClient(*schedulerURL, *apiToken)
		log.Printf("nai-gateway connecting to external scheduler %s", *schedulerURL)
	}

	var domains []string
	for _, d := range strings.Split(*proxyDomains, ",") {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			domains = append(domains, trimmed)
		}
	}

	var relays []string
	for _, u := range strings.Split(*relayPublicURLs, ",") {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			relays = append(relays, trimmed)
		}
	}

	gatewayServer := gw.NewServer(schedClient, gw.ServerConfig{
		ProxyDomains:     domains,
		APIKey:           *apiToken,
		NodeAPIKey:       *nodeAPIToken,
		RelayPublicURLs:  relays,
		SkipFleetMetrics: *skipFleetMetrics,
	})
	defer gatewayServer.Close()

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           gatewayServer,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("nai-gateway listening on %s (proxy_domains=%v, api_auth=%v)", *listenAddr, domains, strings.TrimSpace(*apiToken) != "")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("nai-gateway failed: %v", err)
		}
	}()

	var metricsSrv *http.Server
	if *metricsListen != "" {
		metricsSrv = &http.Server{
			Addr:              *metricsListen,
			Handler:           gatewayServer.MetricsHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("nai-gateway metrics listening on %s", *metricsListen)
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("nai-gateway metrics server failed: %v", err)
			}
		}()
	}

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func envFirst(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func envBool(k string, fallback bool) bool {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return fallback
}
