package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	sched "github.com/nai-virt/naiv/services/scheduler"
)

func main() {
	var (
		listenAddr    = flag.String("listen", envOr("NAI_SCHEDULER_LISTEN", ":8090"), "HTTP listen address")
		metricsListen = flag.String("metrics-listen", os.Getenv("NAI_SCHEDULER_METRICS_LISTEN"), "Optional dedicated Prometheus /metrics listen address (e.g. :9101; /metrics is always also served on --listen)")
		joinToken     = flag.String("join-token", os.Getenv("NAI_JOIN_TOKEN"), "Cluster join token (empty disables join auth in dev mode)")
		apiToken      = flag.String("api-token", envFirst("NAI_API_TOKEN", "NAI_API_KEY"), "API key required on internal scheduler routes (empty disables in dev mode)")
		strategyName  = flag.String("strategy", envOr("NAI_SCHEDULER_STRATEGY", "cache-affinity"), "Scheduling strategy: cache-affinity | least-loaded")
		suspectSec    = flag.Int("suspect-sec", 15, "Heartbeat silence seconds before node becomes suspect")
		deadSec       = flag.Int("dead-sec", 45, "Heartbeat silence seconds before node becomes dead")
		redisAddr     = flag.String("redis-addr", os.Getenv("NAI_REDIS_ADDR"), "Optional Redis address for HA multi-replica state (host:port or redis://...; empty uses in-memory store)")
		redisPassword = flag.String("redis-password", os.Getenv("NAI_REDIS_PASSWORD"), "Optional Redis password override")
		redisDB       = flag.Int("redis-db", envInt("NAI_REDIS_DB", 0), "Optional Redis DB index")
		redisPrefix   = flag.String("redis-prefix", envOr("NAI_REDIS_PREFIX", "nai:cluster:"), "Redis key prefix")
	)
	flag.Parse()

	var store sched.ClusterStore
	if *redisAddr != "" {
		rs, err := sched.NewRedisStore(sched.RedisStoreConfig{
			Addr:      *redisAddr,
			Password:  *redisPassword,
			DB:        *redisDB,
			KeyPrefix: *redisPrefix,
		})
		if err != nil {
			log.Fatalf("init redis store failed: %v", err)
		}
		defer rs.Close()
		store = rs
		log.Printf("nai-scheduler using Redis HA store (%s, prefix=%s)", *redisAddr, *redisPrefix)
	} else {
		store = sched.NewMemoryClusterStore(nil)
		log.Printf("nai-scheduler using in-memory store (set --redis-addr for HA)")
	}

	reg := sched.NewNodeRegistryWithStore(sched.RegistryConfig{
		JoinToken:    *joinToken,
		SuspectAfter: time.Duration(*suspectSec) * time.Second,
		DeadAfter:    time.Duration(*deadSec) * time.Second,
	}, store)

	var strat sched.Strategy = sched.NewCacheAffinityStrategy()
	if *strategyName == "least-loaded" {
		strat = sched.NewLeastLoadedStrategy()
	}
	eng := sched.NewEngine(reg, strat)
	svc := sched.NewService(reg, eng)
	if *apiToken != "" {
		svc.SetAPIKey(*apiToken)
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           svc,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("nai-scheduler listening on %s (strategy=%s)", *listenAddr, strat.Name())
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("nai-scheduler failed: %v", err)
		}
	}()

	var metricsSrv *http.Server
	if *metricsListen != "" {
		metricsSrv = &http.Server{
			Addr:              *metricsListen,
			Handler:           svc.MetricsHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("nai-scheduler metrics listening on %s", *metricsListen)
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("nai-scheduler metrics server failed: %v", err)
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

func envInt(k string, fallback int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}
