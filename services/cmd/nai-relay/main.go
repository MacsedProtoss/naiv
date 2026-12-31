package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nai-virt/naiv/services/relay"
)

func main() {
	var (
		listenAddr            = flag.String("listen", envOr("NAI_RELAY_LISTEN", ":8099"), "HTTP/CONNECT listen address for nai-relay")
		metricsListen         = flag.String("metrics-listen", os.Getenv("NAI_RELAY_METRICS_LISTEN"), "Optional dedicated Prometheus /metrics listen address")
		advertiseInternalAddr = flag.String("advertise-internal-addr", os.Getenv("NAI_RELAY_ADVERTISE_INTERNAL_ADDR"), "Production-internal host:port advertised to Mac nodes so nai-gateway replicas dial this relay")
		apiToken              = flag.String("api-token", envFirst("NAI_API_TOKEN", "NAI_API_KEY"), "Shared API key required on CONNECT and (by default) Mac control/pickup (reuses --api-token)")
		nodeAPIToken          = flag.String("node-api-token", os.Getenv("NAI_NODE_API_TOKEN"), "Optional separate API key for Mac node control/pickup (defaults to --api-token)")
	)
	flag.Parse()

	relaySrv := relay.NewServer(relay.Config{
		APIKey:                *apiToken,
		NodeAPIKey:            *nodeAPIToken,
		AdvertiseInternalAddr: *advertiseInternalAddr,
	})
	defer relaySrv.Close()

	// Aligned with AgentENV's newHTTPServer: set ReadHeaderTimeout & IdleTimeout,
	// and NO ReadTimeout/WriteTimeout so hijacked control streams & tunnels are never cut off.
	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           relaySrv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("nai-relay listening on %s (internal_addr=%q, auth=%v)", *listenAddr, *advertiseInternalAddr, *apiToken != "")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("nai-relay failed: %v", err)
		}
	}()

	var metricsSrv *http.Server
	if *metricsListen != "" {
		metricsSrv = &http.Server{
			Addr:              *metricsListen,
			Handler:           relaySrv.MetricsHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("nai-relay metrics listening on %s", *metricsListen)
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("nai-relay metrics server failed: %v", err)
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
