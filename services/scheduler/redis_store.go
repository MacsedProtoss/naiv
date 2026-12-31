package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
	"github.com/redis/go-redis/v9"
)

const (
	defaultRedisOperationTimeout = 2 * time.Second
	defaultRedisKeyPrefix        = "nai:cluster:"
	defaultRedisNodeIndexTTL     = time.Hour
	defaultRedisPendingResTTL    = 60 * time.Second
	defaultRedisScheduleLockWait = 2 * time.Second
)

// RedisStoreConfig configures the optional Redis HA ClusterStore for nai-scheduler.
type RedisStoreConfig struct {
	Addr             string // host:port or redis[s]://[:pass@]host:port/db
	Password         string // optional override when not embedded in Addr URL
	DB               int    // optional override when Addr is host:port
	KeyPrefix        string // defaults to "nai:cluster:"
	OperationTimeout time.Duration
}

// RedisStore implements ClusterStore on Redis 6+/Valkey with atomic Lua scripts
// aligned with AgentENV's RedisBindingStore invariants.
type RedisStore struct {
	client           *redis.Client
	keyPrefix        string
	operationTimeout time.Duration
}

type redisPlacementEnvelope struct {
	model.VmPlacement
	UpdatedAtMs int64 `json:"updated_at_ms"`
}

// NewRedisStore connects to Redis, verifies connectivity via PING, and returns a RedisStore.
func NewRedisStore(cfg RedisStoreConfig) (*RedisStore, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, fmt.Errorf("redis address is required")
	}

	var opts *redis.Options
	if strings.Contains(addr, "://") {
		parsed, err := redis.ParseURL(addr)
		if err != nil {
			return nil, fmt.Errorf("parse redis address: %w", err)
		}
		opts = parsed
		if cfg.Password != "" && opts.Password == "" {
			opts.Password = cfg.Password
		}
	} else {
		opts = &redis.Options{
			Addr:     addr,
			Password: cfg.Password,
			DB:       cfg.DB,
		}
	}

	prefix := strings.TrimSpace(cfg.KeyPrefix)
	if prefix == "" {
		prefix = defaultRedisKeyPrefix
	}
	if !strings.HasSuffix(prefix, ":") {
		prefix += ":"
	}
	opTimeout := cfg.OperationTimeout
	if opTimeout <= 0 {
		opTimeout = defaultRedisOperationTimeout
	}

	store := &RedisStore{
		client:           redis.NewClient(opts),
		keyPrefix:        prefix,
		operationTimeout: opTimeout,
	}
	ctx, cancel := store.opCtx()
	defer cancel()
	if err := store.client.Ping(ctx).Err(); err != nil {
		_ = store.client.Close()
		return nil, fmt.Errorf("connect redis %s: %w", addr, err)
	}
	return store, nil
}

func (s *RedisStore) Close() error {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Close()
}

func (s *RedisStore) opCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), s.operationTimeout)
}

func (s *RedisStore) nodesHashKey() string             { return s.keyPrefix + "nodes" }
func (s *RedisStore) nodeMetaKey(nodeID string) string { return s.keyPrefix + "node_meta:" + nodeID }
func (s *RedisStore) placementsHashKey() string        { return s.keyPrefix + "placements" }
func (s *RedisStore) nodeVmsKey(nodeID string) string  { return s.keyPrefix + "node_vms:" + nodeID }
func (s *RedisStore) affinityKey(key string) string    { return s.keyPrefix + "affinity:" + key }
func (s *RedisStore) pendingNodesKey() string          { return s.keyPrefix + "pending_nodes" }
func (s *RedisStore) pendingResKey(nodeID string) string {
	return s.keyPrefix + "pending_res:" + nodeID
}
func (s *RedisStore) scheduleLockKey() string { return s.keyPrefix + "lock:schedule" }

func (s *RedisStore) wrapErr(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: redis %s: %v", ErrStoreUnavailable, op, err)
}

// ---------------------------------------------------------------------------
// Node Registry Operations
// ---------------------------------------------------------------------------

func (s *RedisStore) GetNode(nodeID string) (NodeRecord, bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return NodeRecord{}, false, nil
	}
	ctx, cancel := s.opCtx()
	defer cancel()

	pipe := s.client.Pipeline()
	infoCmd := pipe.HGet(ctx, s.nodesHashKey(), nodeID)
	metaCmd := pipe.HGetAll(ctx, s.nodeMetaKey(nodeID))
	_, err := pipe.Exec(ctx)
	if err != nil && !errors.Is(err, redis.Nil) {
		return NodeRecord{}, false, s.wrapErr("get node", err)
	}
	raw, infoErr := infoCmd.Bytes()
	if errors.Is(infoErr, redis.Nil) {
		return NodeRecord{}, false, nil
	}
	if infoErr != nil {
		return NodeRecord{}, false, s.wrapErr("get node info", infoErr)
	}

	var info model.NodeInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		// Mirror AgentENV: malformed JSON degrades to non-destructive miss.
		return NodeRecord{}, false, nil
	}
	meta, _ := metaCmd.Result()
	return assembleNodeRecord(info, meta), true, nil
}

func (s *RedisStore) PutNode(rec NodeRecord) error {
	raw, err := json.Marshal(rec.Info)
	if err != nil {
		return fmt.Errorf("marshal node info: %w", err)
	}
	drainingStr := "0"
	if rec.Draining {
		drainingStr = "1"
	}
	lastNs := rec.LastHBUnixNs
	if lastNs <= 0 && !rec.Info.LastHeartbeat.IsZero() {
		lastNs = rec.Info.LastHeartbeat.UnixNano()
	}

	ctx, cancel := s.opCtx()
	defer cancel()

	pipe := s.client.Pipeline()
	pipe.HSet(ctx, s.nodesHashKey(), rec.Info.NodeID, string(raw))
	pipe.HSet(ctx, s.nodeMetaKey(rec.Info.NodeID),
		"node_token", rec.NodeToken,
		"draining", drainingStr,
		"last_hb_ns", strconv.FormatInt(lastNs, 10),
	)
	if _, err := pipe.Exec(ctx); err != nil {
		return s.wrapErr("put node", err)
	}
	return nil
}

func (s *RedisStore) ApplyHeartbeat(
	nodeID string,
	expectedToken string,
	requireToken bool,
	updater func(prev NodeRecord) NodeRecord,
	incomingNs int64,
) (NodeRecord, bool, error) {
	// Fetch current record + verify token in constant time first.
	prev, ok, err := s.GetNode(nodeID)
	if err != nil {
		return NodeRecord{}, false, err
	}
	if !ok {
		return NodeRecord{}, false, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	if err := verifyNodeToken(prev.NodeToken, expectedToken, requireToken); err != nil {
		return NodeRecord{}, false, err
	}
	if incomingNs > 0 && prev.LastHBUnixNs > 0 && incomingNs < prev.LastHBUnixNs {
		return prev, false, nil
	}

	next := updater(prev)
	next.NodeToken = prev.NodeToken
	next.Draining = prev.Draining
	if incomingNs > 0 {
		next.LastHBUnixNs = incomingNs
	}

	raw, err := json.Marshal(next.Info)
	if err != nil {
		return NodeRecord{}, false, fmt.Errorf("marshal heartbeat node info: %w", err)
	}

	ctx, cancel := s.opCtx()
	defer cancel()

	res, err := luaHeartbeatNodeScript.Run(
		ctx,
		s.client,
		[]string{s.nodesHashKey(), s.nodeMetaKey(nodeID)},
		nodeID,
		prev.NodeToken,
		strconv.FormatInt(incomingNs, 10),
		string(raw),
	).StringSlice()
	if err != nil {
		return NodeRecord{}, false, s.wrapErr("apply heartbeat", err)
	}
	if len(res) == 0 {
		return NodeRecord{}, false, s.wrapErr("apply heartbeat", errors.New("empty lua reply"))
	}

	switch res[0] {
	case "NOT_FOUND":
		return NodeRecord{}, false, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	case "TOKEN_MISMATCH":
		return NodeRecord{}, false, ErrInvalidNodeToken
	case "STALE":
		latest, exists, gErr := s.GetNode(nodeID)
		if gErr != nil {
			return NodeRecord{}, false, gErr
		}
		if !exists {
			return NodeRecord{}, false, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
		}
		return latest, false, nil
	case "OK":
		if len(res) >= 2 && res[1] == "1" {
			next.Draining = true
			next.Info.State = model.NodeStateDraining
		} else {
			next.Draining = false
			next.Info.State = model.NodeStateReady
		}
		return next, true, nil
	default:
		return NodeRecord{}, false, s.wrapErr("apply heartbeat", fmt.Errorf("unexpected lua status %q", res[0]))
	}
}

func (s *RedisStore) SetNodeDraining(nodeID string, draining bool) (NodeRecord, error) {
	drainingStr := "0"
	if draining {
		drainingStr = "1"
	}
	ctx, cancel := s.opCtx()
	defer cancel()

	status, err := luaSetDrainingScript.Run(
		ctx,
		s.client,
		[]string{s.nodesHashKey(), s.nodeMetaKey(nodeID)},
		nodeID,
		drainingStr,
	).Text()
	if err != nil {
		return NodeRecord{}, s.wrapErr("set draining", err)
	}
	if status == "NOT_FOUND" {
		return NodeRecord{}, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	rec, ok, err := s.GetNode(nodeID)
	if err != nil {
		return NodeRecord{}, err
	}
	if !ok {
		return NodeRecord{}, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	return rec, nil
}

func (s *RedisStore) ListNodes() ([]NodeRecord, error) {
	ctx, cancel := s.opCtx()
	defer cancel()

	all, err := s.client.HGetAll(ctx, s.nodesHashKey()).Result()
	if err != nil {
		return nil, s.wrapErr("list nodes", err)
	}
	if len(all) == 0 {
		return []NodeRecord{}, nil
	}

	ids := make([]string, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	pipe := s.client.Pipeline()
	metaCmds := make(map[string]*redis.MapStringStringCmd, len(ids))
	for _, id := range ids {
		metaCmds[id] = pipe.HGetAll(ctx, s.nodeMetaKey(id))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, s.wrapErr("list node metadata", err)
	}

	out := make([]NodeRecord, 0, len(ids))
	for _, id := range ids {
		var info model.NodeInfo
		if err := json.Unmarshal([]byte(all[id]), &info); err != nil {
			continue
		}
		meta, _ := metaCmds[id].Result()
		out = append(out, assembleNodeRecord(info, meta))
	}
	return out, nil
}

func assembleNodeRecord(info model.NodeInfo, meta map[string]string) NodeRecord {
	lastNs, _ := strconv.ParseInt(meta["last_hb_ns"], 10, 64)
	if lastNs == 0 && !info.LastHeartbeat.IsZero() {
		lastNs = info.LastHeartbeat.UnixNano()
	}
	return NodeRecord{
		Info:         info,
		NodeToken:    meta["node_token"],
		Draining:     meta["draining"] == "1",
		LastHBUnixNs: lastNs,
	}
}

// ---------------------------------------------------------------------------
// Placement Operations (Atomic Lua Scripts Aligned with AgentENV)
// ---------------------------------------------------------------------------

func (s *RedisStore) Get(vmID string) (model.VmPlacement, bool) {
	p, ok, _ := s.GetPlacementErr(vmID)
	return p, ok
}

func (s *RedisStore) Put(p model.VmPlacement) {
	_ = s.PutPlacementErr(p)
}

func (s *RedisStore) Delete(vmID string) {
	_ = s.DeletePlacementErr(vmID)
}

func (s *RedisStore) List() []model.VmPlacement {
	list, _ := s.ListPlacementsErr()
	return list
}

func (s *RedisStore) ListByNode(nodeID string) []model.VmPlacement {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil
	}
	ctx, cancel := s.opCtx()
	defer cancel()

	vmIDs, err := s.client.SMembers(ctx, s.nodeVmsKey(nodeID)).Result()
	if err != nil || len(vmIDs) == 0 {
		return []model.VmPlacement{}
	}
	raws, err := s.client.HMGet(ctx, s.placementsHashKey(), vmIDs...).Result()
	if err != nil {
		return []model.VmPlacement{}
	}
	out := make([]model.VmPlacement, 0, len(raws))
	for _, r := range raws {
		str, ok := r.(string)
		if !ok || str == "" {
			continue
		}
		if p, valid := decodePlacementEnvelope([]byte(str)); valid && p.NodeID == nodeID {
			out = append(out, p)
		}
	}
	return out
}

func (s *RedisStore) ReconcileNodeVms(nodeID string, endpoint string, vms []model.VmSummary, graceWindow time.Duration, now time.Time) {
	_ = s.ReconcileNodeVmsErr(nodeID, endpoint, vms, graceWindow, now)
}

func (s *RedisStore) GetPlacementErr(vmID string) (model.VmPlacement, bool, error) {
	vmID = strings.TrimSpace(vmID)
	if vmID == "" {
		return model.VmPlacement{}, false, nil
	}
	ctx, cancel := s.opCtx()
	defer cancel()

	raw, err := s.client.HGet(ctx, s.placementsHashKey(), vmID).Bytes()
	if errors.Is(err, redis.Nil) {
		return model.VmPlacement{}, false, nil
	}
	if err != nil {
		return model.VmPlacement{}, false, s.wrapErr("get placement", err)
	}
	p, ok := decodePlacementEnvelope(raw)
	return p, ok, nil
}

func (s *RedisStore) PutPlacementErr(p model.VmPlacement) error {
	p.VmID = strings.TrimSpace(p.VmID)
	p.NodeID = strings.TrimSpace(p.NodeID)
	if p.VmID == "" || p.NodeID == "" {
		return nil
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = time.Now().UTC()
	}
	raw, err := encodePlacementEnvelope(p)
	if err != nil {
		return fmt.Errorf("marshal placement: %w", err)
	}

	ctx, cancel := s.opCtx()
	defer cancel()

	if err := luaPutPlacementScript.Run(
		ctx,
		s.client,
		[]string{s.placementsHashKey(), s.nodeVmsKey(p.NodeID)},
		p.VmID,
		p.NodeID,
		raw,
		s.keyPrefix,
		int64(defaultRedisNodeIndexTTL/time.Millisecond),
	).Err(); err != nil {
		return s.wrapErr("put placement", err)
	}
	return nil
}

func (s *RedisStore) DeletePlacementErr(vmID string) error {
	vmID = strings.TrimSpace(vmID)
	if vmID == "" {
		return nil
	}
	ctx, cancel := s.opCtx()
	defer cancel()

	if err := luaDeletePlacementScript.Run(
		ctx,
		s.client,
		[]string{s.placementsHashKey()},
		vmID,
		s.keyPrefix,
	).Err(); err != nil {
		return s.wrapErr("delete placement", err)
	}
	return nil
}

func (s *RedisStore) ListPlacementsErr() ([]model.VmPlacement, error) {
	ctx, cancel := s.opCtx()
	defer cancel()

	all, err := s.client.HGetAll(ctx, s.placementsHashKey()).Result()
	if err != nil {
		return nil, s.wrapErr("list placements", err)
	}
	out := make([]model.VmPlacement, 0, len(all))
	for _, raw := range all {
		if p, ok := decodePlacementEnvelope([]byte(raw)); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *RedisStore) ReconcileNodeVmsErr(
	nodeID string,
	endpoint string,
	vms []model.VmSummary,
	graceWindow time.Duration,
	now time.Time,
) error {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil
	}
	seen := make(map[string]struct{}, len(vms))
	args := make([]any, 0, 6+len(vms)*2)
	args = append(args,
		nodeID,
		s.keyPrefix,
		int64(defaultRedisNodeIndexTTL/time.Millisecond),
		now.UnixMilli(),
		int64(graceWindow/time.Millisecond),
		0, // placeholder for desired count
	)
	count := 0
	for _, vm := range vms {
		id := strings.TrimSpace(vm.ID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		raw, err := encodePlacementEnvelope(model.VmPlacement{
			VmID:         id,
			NodeID:       nodeID,
			Endpoint:     endpoint,
			State:        vm.State,
			Image:        vm.Image,
			Vcpus:        vm.Vcpus,
			MemoryMB:     vm.MemoryMB,
			GuiEnabled:   vm.GuiEnabled,
			WorkloadKind: vm.WorkloadKind,
			UpdatedAt:    now,
		})
		if err != nil {
			continue
		}
		args = append(args, id, raw)
		count++
	}
	args[5] = count

	ctx, cancel := s.opCtx()
	defer cancel()

	if err := luaReconcileNodeScript.Run(
		ctx,
		s.client,
		[]string{s.placementsHashKey(), s.nodeVmsKey(nodeID)},
		args...,
	).Err(); err != nil {
		return s.wrapErr("reconcile node vms", err)
	}
	return nil
}

func encodePlacementEnvelope(p model.VmPlacement) (string, error) {
	env := redisPlacementEnvelope{
		VmPlacement: p,
		UpdatedAtMs: p.UpdatedAt.UnixMilli(),
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodePlacementEnvelope(raw []byte) (model.VmPlacement, bool) {
	var env redisPlacementEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return model.VmPlacement{}, false
	}
	if strings.TrimSpace(env.VmID) == "" || strings.TrimSpace(env.NodeID) == "" {
		return model.VmPlacement{}, false
	}
	return env.VmPlacement, true
}

// ---------------------------------------------------------------------------
// Shared Build Affinity Operations (TTL-backed)
// ---------------------------------------------------------------------------

func (s *RedisStore) GetAffinity(key string, now time.Time) (model.BuildAffinity, bool, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return model.BuildAffinity{}, false, nil
	}
	ctx, cancel := s.opCtx()
	defer cancel()

	raw, err := s.client.Get(ctx, s.affinityKey(key)).Bytes()
	if errors.Is(err, redis.Nil) {
		return model.BuildAffinity{}, false, nil
	}
	if err != nil {
		return model.BuildAffinity{}, false, s.wrapErr("get affinity", err)
	}
	var entry model.BuildAffinity
	if err := json.Unmarshal(raw, &entry); err != nil {
		return model.BuildAffinity{}, false, nil
	}
	if !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
		return model.BuildAffinity{}, false, nil
	}
	return entry, true, nil
}

func (s *RedisStore) PutAffinity(key string, entry model.BuildAffinity, ttl time.Duration, now time.Time) error {
	key = strings.TrimSpace(key)
	if key == "" || strings.TrimSpace(entry.NodeID) == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	entry.Key = key
	entry.ExpiresAt = now.Add(ttl)

	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal affinity: %w", err)
	}
	ctx, cancel := s.opCtx()
	defer cancel()

	if err := s.client.Set(ctx, s.affinityKey(key), raw, ttl).Err(); err != nil {
		return s.wrapErr("put affinity", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Tentative Scheduling Reservations (Separated from Heartbeat Capacity)
// ---------------------------------------------------------------------------

func (s *RedisStore) AddPendingReservation(res model.PendingReservation, now time.Time) error {
	nodeID := strings.TrimSpace(res.NodeID)
	if nodeID == "" {
		return nil
	}
	if strings.TrimSpace(res.ID) == "" {
		res.ID = randomHex(8)
	}
	if res.ExpiresAt.IsZero() {
		res.ExpiresAt = now.Add(15 * time.Second)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return fmt.Errorf("marshal pending reservation: %w", err)
	}

	ctx, cancel := s.opCtx()
	defer cancel()

	key := s.pendingResKey(nodeID)
	pipe := s.client.Pipeline()
	pipe.HSet(ctx, key, res.ID, string(raw))
	pipe.PExpire(ctx, key, defaultRedisPendingResTTL)
	pipe.SAdd(ctx, s.pendingNodesKey(), nodeID)
	pipe.PExpire(ctx, s.pendingNodesKey(), defaultRedisNodeIndexTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return s.wrapErr("add pending reservation", err)
	}
	return nil
}

func (s *RedisStore) ListPendingReservations(now time.Time) (map[string][]model.PendingReservation, error) {
	ctx, cancel := s.opCtx()
	defer cancel()

	nodeIDs, err := s.client.SMembers(ctx, s.pendingNodesKey()).Result()
	if err != nil {
		return nil, s.wrapErr("list pending reservation nodes", err)
	}
	if len(nodeIDs) == 0 {
		return map[string][]model.PendingReservation{}, nil
	}

	pipe := s.client.Pipeline()
	cmds := make(map[string]*redis.MapStringStringCmd, len(nodeIDs))
	for _, id := range nodeIDs {
		cmds[id] = pipe.HGetAll(ctx, s.pendingResKey(id))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, s.wrapErr("list pending reservations", err)
	}

	out := make(map[string][]model.PendingReservation, len(nodeIDs))
	cleanup := s.client.Pipeline()
	hasCleanup := false
	for _, nodeID := range nodeIDs {
		entries, _ := cmds[nodeID].Result()
		if len(entries) == 0 {
			cleanup.SRem(ctx, s.pendingNodesKey(), nodeID)
			hasCleanup = true
			continue
		}
		var expired []string
		for resID, raw := range entries {
			var res model.PendingReservation
			if err := json.Unmarshal([]byte(raw), &res); err != nil || !res.ExpiresAt.After(now) {
				expired = append(expired, resID)
				continue
			}
			out[nodeID] = append(out[nodeID], res)
		}
		if len(expired) > 0 {
			cleanup.HDel(ctx, s.pendingResKey(nodeID), expired...)
			hasCleanup = true
		}
		if len(out[nodeID]) == 0 {
			cleanup.SRem(ctx, s.pendingNodesKey(), nodeID)
			hasCleanup = true
		}
	}
	if hasCleanup {
		_, _ = cleanup.Exec(ctx)
	}
	return out, nil
}

func (s *RedisStore) ClearPendingReservationsForVms(nodeID string, vmIDs []string) error {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || len(vmIDs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(vmIDs))
	for _, id := range vmIDs {
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}

	ctx, cancel := s.opCtx()
	defer cancel()

	entries, err := s.client.HGetAll(ctx, s.pendingResKey(nodeID)).Result()
	if err != nil || len(entries) == 0 {
		return nil
	}
	var toDel []string
	for resID, raw := range entries {
		var res model.PendingReservation
		if err := json.Unmarshal([]byte(raw), &res); err == nil && res.VmID != "" {
			if _, ok := seen[res.VmID]; ok {
				toDel = append(toDel, resID)
			}
		}
	}
	if len(toDel) > 0 {
		if err := s.client.HDel(ctx, s.pendingResKey(nodeID), toDel...).Err(); err != nil {
			return s.wrapErr("clear pending reservations", err)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Distributed Scheduling Critical Section Lock
// ---------------------------------------------------------------------------

func (s *RedisStore) WithScheduleLock(ctx context.Context, ttl time.Duration, fn func() error) error {
	if ttl <= 0 {
		ttl = 3 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	waitCtx, cancel := context.WithTimeout(ctx, defaultRedisScheduleLockWait)
	defer cancel()

	token := randomHex(16)
	lockKey := s.scheduleLockKey()
	acquired := false

	for !acquired {
		opCtx, opCancel := s.opCtx()
		ok, err := s.client.SetNX(opCtx, lockKey, token, ttl).Result()
		opCancel()
		if err != nil {
			return s.wrapErr("acquire schedule lock", err)
		}
		if ok {
			acquired = true
			break
		}
		jitter := time.Duration(10+rand.Intn(20)) * time.Millisecond
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("%w: %v", ErrScheduleLockTimeout, waitCtx.Err())
		case <-time.After(jitter):
		}
	}

	defer func() {
		relCtx, relCancel := s.opCtx()
		defer relCancel()
		_ = luaUnlockScheduleScript.Run(relCtx, s.client, []string{lockKey}, token).Err()
	}()

	return fn()
}

// ---------------------------------------------------------------------------
// Atomic Lua Scripts (Redis 5/6/7 + Valkey + miniredis compatible)
// ---------------------------------------------------------------------------

const luaParsePlacementMeta = `
local function parse_placement_meta(raw)
  if not raw then
    return nil, 0
  end
  local ok, decoded = pcall(cjson.decode, raw)
  if not ok or type(decoded) ~= "table" then
    return nil, 0
  end
  local nid = decoded["node_id"]
  if type(nid) ~= "string" or nid == "" then
    return nil, 0
  end
  local ts = tonumber(decoded["updated_at_ms"]) or 0
  return nid, ts
end
`

var luaHeartbeatNodeScript = redis.NewScript(`
-- KEYS[1]: nodes hash key
-- KEYS[2]: node_meta:{node_id} hash key
-- ARGV[1]: node_id
-- ARGV[2]: expected node_token (already constant-time checked in Go; CAS guard here)
-- ARGV[3]: incoming heartbeat timestamp (unix nanos, string)
-- ARGV[4]: serialized NodeInfo JSON
local exists = redis.call("HEXISTS", KEYS[1], ARGV[1])
if exists == 0 then
  return {"NOT_FOUND"}
end
local stored_token = redis.call("HGET", KEYS[2], "node_token") or ""
if stored_token ~= ARGV[2] then
  return {"TOKEN_MISMATCH"}
end
local incoming_ns = tonumber(ARGV[3]) or 0
local stored_ns = tonumber(redis.call("HGET", KEYS[2], "last_hb_ns")) or 0
local draining = redis.call("HGET", KEYS[2], "draining") or "0"
if incoming_ns > 0 and stored_ns > 0 and incoming_ns < stored_ns then
  return {"STALE", draining}
end
redis.call("HSET", KEYS[1], ARGV[1], ARGV[4])
if incoming_ns > 0 then
  redis.call("HSET", KEYS[2], "last_hb_ns", ARGV[3])
end
return {"OK", draining}
`)

var luaSetDrainingScript = redis.NewScript(`
-- KEYS[1]: nodes hash key
-- KEYS[2]: node_meta:{node_id} hash key
-- ARGV[1]: node_id
-- ARGV[2]: "1" or "0"
if redis.call("HEXISTS", KEYS[1], ARGV[1]) == 0 then
  return "NOT_FOUND"
end
redis.call("HSET", KEYS[2], "draining", ARGV[2])
return "OK"
`)

var luaPutPlacementScript = redis.NewScript(luaParsePlacementMeta + `
-- KEYS[1]: placements hash key
-- KEYS[2]: target node_vms:{node_id} set key
-- ARGV[1]: vm_id
-- ARGV[2]: target node_id
-- ARGV[3]: placement JSON envelope
-- ARGV[4]: key prefix (for removing stale reverse-index entries on old_node_id)
-- ARGV[5]: node_vms set TTL in ms
local raw = redis.call("HGET", KEYS[1], ARGV[1])
local old_node_id, _ = parse_placement_meta(raw)
if old_node_id and old_node_id ~= ARGV[2] then
  redis.call("SREM", ARGV[4] .. "node_vms:" .. old_node_id, ARGV[1])
end
redis.call("HSET", KEYS[1], ARGV[1], ARGV[3])
redis.call("SADD", KEYS[2], ARGV[1])
redis.call("PEXPIRE", KEYS[2], ARGV[5])
return 1
`)

var luaDeletePlacementScript = redis.NewScript(luaParsePlacementMeta + `
-- KEYS[1]: placements hash key
-- ARGV[1]: vm_id
-- ARGV[2]: key prefix
local raw = redis.call("HGET", KEYS[1], ARGV[1])
local old_node_id, _ = parse_placement_meta(raw)
redis.call("HDEL", KEYS[1], ARGV[1])
if old_node_id then
  redis.call("SREM", ARGV[2] .. "node_vms:" .. old_node_id, ARGV[1])
end
return 1
`)

var luaReconcileNodeScript = redis.NewScript(luaParsePlacementMeta + `
-- KEYS[1]: placements hash key
-- KEYS[2]: node_vms:{node_id} set key
-- ARGV[1]: node_id
-- ARGV[2]: key prefix
-- ARGV[3]: node_vms TTL in ms
-- ARGV[4]: now_ms
-- ARGV[5]: grace_ms
-- ARGV[6]: desired count N
-- ARGV[7..6+2*N]: alternating vm_id, placement_json
local placements_key = KEYS[1]
local node_vms_key = KEYS[2]
local node_id = ARGV[1]
local prefix = ARGV[2]
local index_ttl_ms = tonumber(ARGV[3]) or 3600000
local now_ms = tonumber(ARGV[4]) or 0
local grace_ms = tonumber(ARGV[5]) or 0
local desired_count = tonumber(ARGV[6]) or 0

local desired = {}
for i = 1, desired_count do
  local vm_id = ARGV[5 + 2*i]
  local raw_json = ARGV[6 + 2*i]
  desired[vm_id] = raw_json
end

local current = redis.call("SMEMBERS", node_vms_key)
for _, vm_id in ipairs(current) do
  if not desired[vm_id] then
    local raw = redis.call("HGET", placements_key, vm_id)
    local owner_id, updated_ms = parse_placement_meta(raw)
    if not owner_id then
      redis.call("SREM", node_vms_key, vm_id)
    elseif owner_id ~= node_id then
      -- Placement moved to another node: remove only stale reverse-index entry, NEVER delete foreign VM!
      redis.call("SREM", node_vms_key, vm_id)
    elseif (now_ms - updated_ms) >= grace_ms then
      redis.call("HDEL", placements_key, vm_id)
      redis.call("SREM", node_vms_key, vm_id)
    end
  end
end

for vm_id, raw_json in pairs(desired) do
  local raw = redis.call("HGET", placements_key, vm_id)
  local old_owner, _ = parse_placement_meta(raw)
  if old_owner and old_owner ~= node_id then
    redis.call("SREM", prefix .. "node_vms:" .. old_owner, vm_id)
  end
  redis.call("HSET", placements_key, vm_id, raw_json)
  redis.call("SADD", node_vms_key, vm_id)
end

if redis.call("SCARD", node_vms_key) > 0 then
  redis.call("PEXPIRE", node_vms_key, index_ttl_ms)
else
  redis.call("DEL", node_vms_key)
end
return 1
`)

var luaUnlockScheduleScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0
`)
