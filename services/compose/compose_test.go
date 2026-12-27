package compose

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestLoadMultiFileOverrideDotEnvXNaiAndTopology(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_TAG=v2\nGUI_DISPLAY=1920x1080\n"), 0644); err != nil {
		t.Fatal(err)
	}
	baseYAML := `
name: demo
services:
  base:
    build:
      context: .
      dockerfile: Dockerfile.base
    image: team/base:${APP_TAG}
    cpus: 4
    mem_limit: 4g
    volumes:
      - shared:/Volumes/shared
      - blkdata:/Volumes/blk
      - ./src:/workspace:ro
    ports:
      - "18080:8080"
    networks:
      - custom_net
  app:
    build:
      context: .
      dockerfile: Dockerfile.app
    image: team/app:${APP_TAG}
    depends_on:
      - base
    x-nai:
      profile: gui
      display: ${GUI_DISPLAY}
      hidpi: true
      mount_slots: 2
  optional_worker:
    image: team/worker:v1
    profiles: ["worker"]

volumes:
  shared: {}
  blkdata:
    x-nai:
      format: raw
      size: 20G

networks:
  custom_net: {}
`
	overrideYAML := `
services:
  base:
    cpus: 6
`
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(baseYAML), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "compose.override.yaml"), []byte(overrideYAML), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile.base"), []byte("FROM naios:26.5\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile.app"), []byte("FROM team/base:v2\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var warnBuf bytes.Buffer
	lp, err := LoadProject(context.Background(), LoadOptions{
		ConfigPaths: []string{
			filepath.Join(dir, "compose.yaml"),
			filepath.Join(dir, "compose.override.yaml"),
		},
		ProjectDir: dir,
		WarnWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("LoadProject failed: %v", err)
	}
	if !strings.Contains(warnBuf.String(), "networks are not yet supported") {
		t.Fatalf("expected networks warning, got: %q", warnBuf.String())
	}

	plan, err := BuildPlanFromLoaded(lp, dir, nil)
	if err != nil {
		t.Fatalf("BuildPlanFromLoaded failed: %v", err)
	}

	// `optional_worker` excluded because profile "worker" not enabled!
	if len(plan.Services) != 2 {
		t.Fatalf("expected 2 active services, got %d: %v", len(plan.Services), plan.Services)
	}
	// Multi-file override applied: base.cpus overridden from 4 -> 6!
	if plan.Services["base"].Cpus == nil || *plan.Services["base"].Cpus != 6 {
		t.Fatalf("expected base.Cpus=6 from override, got %v", plan.Services["base"].Cpus)
	}
	if plan.Services["base"].Image != "team/base:v2" {
		t.Fatalf("expected .env interpolated image team/base:v2, got %q", plan.Services["base"].Image)
	}
	// x-nai extension decoded with .env interpolation!
	app := plan.Services["app"]
	cfg := app.createRequest(dir)["config"].(map[string]any)
	if cfg["cpus"] != nil || cfg["memory_mib"] != nil || app.Build.Cpus != nil || app.Build.MemoryMiB != nil {
		t.Fatal("omitted service resources must stay absent in build and run requests")
	}
	if app.Profile != "macos-gui" || !app.HiDPI || app.DisplayW == nil || *app.DisplayW != 1920 || *app.DisplayH != 1080 || app.MountSlots != 2 {
		t.Fatalf("unexpected app x-nai fields: %+v", app)
	}
	// Topological order: base BEFORE app (for both StartOrder and BuildOrder!)
	if len(plan.StartOrder) != 2 || plan.StartOrder[0] != "base" || plan.StartOrder[1] != "app" {
		t.Fatalf("unexpected StartOrder: %v", plan.StartOrder)
	}
	if len(plan.StopOrder) != 2 || plan.StopOrder[0] != "app" || plan.StopOrder[1] != "base" {
		t.Fatalf("unexpected StopOrder: %v", plan.StopOrder)
	}
	if len(plan.BuildOrder) != 2 || plan.BuildOrder[0] != "base" || plan.BuildOrder[1] != "app" {
		t.Fatalf("unexpected BuildOrder: %v", plan.BuildOrder)
	}
	// Volume plans
	if len(plan.Volumes) != 2 {
		t.Fatalf("expected 2 volumes, got %d", len(plan.Volumes))
	}
	if plan.Volumes[0].ActualName != "demo_blkdata" || plan.Volumes[0].Format != "raw" || plan.Volumes[0].SizeBytes == nil || *plan.Volumes[0].SizeBytes != 20*1024*1024*1024 {
		t.Fatalf("unexpected blkdata volume: %+v", plan.Volumes[0])
	}
}

func TestEngineUpIdempotencyDriftRecreateAndDownVolumes(t *testing.T) {
	var mu sync.Mutex
	vms := make(map[string]VmRecordWire)
	vols := make(map[string]VolumeRecordWire)
	images := map[string]bool{"base:26.5": true}
	var createCalls, startCalls, deleteCalls int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/v1/volumes" && r.Method == http.MethodGet:
			list := make([]VolumeRecordWire, 0, len(vols))
			for _, v := range vols {
				list = append(list, v)
			}
			_ = json.NewEncoder(w).Encode(list)

		case r.URL.Path == "/v1/volumes" && r.Method == http.MethodPost:
			var req struct {
				Name   string            `json:"name"`
				Format string            `json:"format"`
				Labels map[string]string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Format == "" {
				req.Format = "dir"
			}
			vols[req.Name] = VolumeRecordWire{Name: req.Name, Format: req.Format, Labels: req.Labels}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(vols[req.Name])

		case strings.HasPrefix(r.URL.Path, "/v1/volumes/") && r.Method == http.MethodDelete:
			name := strings.TrimPrefix(r.URL.Path, "/v1/volumes/")
			delete(vols, name)
			_, _ = w.Write([]byte(`{"deleted":true}`))

		case strings.HasPrefix(r.URL.Path, "/v1/images/") && r.Method == http.MethodGet:
			name := strings.TrimPrefix(r.URL.Path, "/v1/images/")
			if images[name] {
				_, _ = w.Write([]byte(`{"name":"` + name + `"}`))
			} else {
				w.WriteHeader(http.StatusNotFound)
			}

		case r.URL.Path == "/v1/vms" && r.Method == http.MethodGet:
			list := make([]VmRecordWire, 0, len(vms))
			for _, v := range vms {
				list = append(list, v)
			}
			_ = json.NewEncoder(w).Encode(list)

		case r.URL.Path == "/v1/vms" && r.Method == http.MethodPost:
			createCalls++
			var body struct {
				Config struct {
					VmID      string            `json:"vm_id"`
					Cpus      uint32            `json:"cpus"`
					MemoryMiB uint64            `json:"memory_mib"`
					ImageID   string            `json:"image_id"`
					Labels    map[string]string `json:"labels"`
				} `json:"config"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			img := body.Config.ImageID
			rec := VmRecordWire{
				VmID:      body.Config.VmID,
				Name:      body.Config.VmID,
				State:     "created",
				Cpus:      body.Config.Cpus,
				MemoryMiB: body.Config.MemoryMiB,
				ImageID:   &img,
				Labels:    body.Config.Labels,
			}
			vms[rec.VmID] = rec
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rec)

		case strings.HasSuffix(r.URL.Path, "/start") && r.Method == http.MethodPost:
			startCalls++
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/vms/"), "/start")
			rec := vms[id]
			rec.State = "running"
			vms[id] = rec
			_ = json.NewEncoder(w).Encode(rec)

		case strings.HasSuffix(r.URL.Path, "/stop") && r.Method == http.MethodPost:
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/vms/"), "/stop")
			rec := vms[id]
			rec.State = "stopped"
			vms[id] = rec
			_ = json.NewEncoder(w).Encode(rec)

		case strings.HasPrefix(r.URL.Path, "/v1/vms/") && r.Method == http.MethodDelete:
			deleteCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/vms/")
			delete(vms, id)
			_, _ = w.Write([]byte(`{"deleted":true}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "compose.yaml")
	writeCompose := func(cpus int) *Plan {
		content := `
name: stack
services:
  db:
    image: base:26.5
    cpus: 2
    volumes:
      - data:/Volumes/data
  api:
    image: base:26.5
    cpus: ` + string(rune('0'+cpus)) + `
    depends_on:
      - db
volumes:
  data: {}
`
		if err := os.WriteFile(yamlPath, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		lp, err := LoadProject(context.Background(), LoadOptions{ConfigPaths: []string{yamlPath}, ProjectDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		plan, err := BuildPlanFromLoaded(lp, dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}

	client, err := NewClient(ClientConfig{DataDir: dir, Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	eng := NewEngine(client, &stdout, &stderr)

	// 1. First `up -d`: creates volume + 2 VMs (db then api).
	plan1 := writeCompose(4)
	if err := eng.Up(context.Background(), plan1, UpOptions{Detach: true}); err != nil {
		t.Fatalf("first up failed: %v", err)
	}
	if createCalls != 2 || startCalls != 2 || len(vols) != 1 {
		t.Fatalf("unexpected counts after first up: create=%d start=%d vols=%d", createCalls, startCalls, len(vols))
	}

	// 2. Second `up -d` with identical config: 0 creates, 0 starts (100% idempotent)!
	if err := eng.Up(context.Background(), plan1, UpOptions{Detach: true}); err != nil {
		t.Fatalf("second up failed: %v", err)
	}
	if createCalls != 2 || startCalls != 2 {
		t.Fatalf("second up should be no-op, got create=%d start=%d", createCalls, startCalls)
	}

	// 3. Edit ONLY `api.cpus` (4 -> 6): `db` stays untouched, ONLY `api` is recreated!
	plan2 := writeCompose(6)
	if err := eng.Up(context.Background(), plan2, UpOptions{Detach: true}); err != nil {
		t.Fatalf("drift up failed: %v", err)
	}
	if deleteCalls != 1 || createCalls != 3 || startCalls != 3 {
		t.Fatalf("expected only api recreated, got delete=%d create=%d start=%d", deleteCalls, createCalls, startCalls)
	}

	// 4. `ps -q` lists both project VMs.
	stdout.Reset()
	if err := eng.Ps(context.Background(), plan2, true, true, false); err != nil {
		t.Fatalf("ps failed: %v", err)
	}
	lines := strings.Fields(stdout.String())
	if len(lines) != 2 {
		t.Fatalf("expected 2 VMs from ps -q, got: %q", stdout.String())
	}

	// 5. `down -v` removes both VMs AND the project volume!
	if err := eng.Down(context.Background(), plan2, DownOptions{RemoveVolumes: true}); err != nil {
		t.Fatalf("down -v failed: %v", err)
	}
	if len(vms) != 0 || len(vols) != 0 {
		t.Fatalf("expected 0 vms and 0 vols after down -v, got vms=%d vols=%d", len(vms), len(vols))
	}
}

func TestReviewFixesForkDecodeBuildRecreateCommandExecRemoteFirmwareAndIgnoreUpload(t *testing.T) {
	var mu sync.Mutex
	vms := make(map[string]VmRecordWire)
	images := map[string]bool{"app:v1": true}
	var forkPayloadSeen map[string]any
	var uploadedFiles []string
	var buildCalls, createCalls, deleteCalls int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/v1/volumes" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[]`))
		case strings.HasPrefix(r.URL.Path, "/v1/images/") && r.Method == http.MethodGet:
			name := strings.TrimPrefix(r.URL.Path, "/v1/images/")
			if images[name] {
				_, _ = w.Write([]byte(`{"name":"` + name + `"}`))
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case r.URL.Path == "/v1/build/contexts" && r.Method == http.MethodPost:
			tr := tar.NewReader(r.Body)
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				uploadedFiles = append(uploadedFiles, hdr.Name)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"context_id":"ctx-ok","size_bytes":1,"sha256":"sha256:00"}`))
		case r.URL.Path == "/v1/build" && r.Method == http.MethodPost:
			buildCalls++
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: done\ndata: {\"type\":\"done\",\"summary\":{\"build_id\":\"b1\",\"image_names\":[\"app:v1\"]}}\n\n"))
		case r.URL.Path == "/v1/vms" && r.Method == http.MethodGet:
			list := make([]VmRecordWire, 0, len(vms))
			for _, v := range vms {
				list = append(list, v)
			}
			_ = json.NewEncoder(w).Encode(list)
		case r.URL.Path == "/v1/vms" && r.Method == http.MethodPost:
			createCalls++
			var body struct {
				Config struct {
					VmID    string            `json:"vm_id"`
					Machine map[string]any    `json:"machine"`
					Labels  map[string]string `json:"labels"`
				} `json:"config"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			// Verify remote-safe firmware omission: firmware_path must NOT be hardcoded to client path!
			if _, guessed := body.Config.Machine["kind"]; guessed {
				t.Errorf("wrong machine %v", body.Config.Machine)
			}
			if _, hasFW := body.Config.Machine["firmware_path"]; hasFW {
				http.Error(w, "firmware_path should be omitted by default", http.StatusBadRequest)
				return
			}
			rec := VmRecordWire{VmID: body.Config.VmID, Name: body.Config.VmID, State: "created", Labels: body.Config.Labels}
			vms[rec.VmID] = rec
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rec)
		case strings.HasSuffix(r.URL.Path, "/start") && r.Method == http.MethodPost:
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/vms/"), "/start")
			rec := vms[id]
			rec.State = "running"
			vms[id] = rec
			_ = json.NewEncoder(w).Encode(rec)
		case strings.HasPrefix(r.URL.Path, "/v1/vms/") && r.Method == http.MethodDelete:
			deleteCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/vms/")
			delete(vms, id)
			_, _ = w.Write([]byte(`{"deleted":true}`))
		case r.URL.Path == "/v1/snapshots/warm-gui/fork" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&forkPayloadSeen)
			lbls := make(map[string]string)
			if rawL, ok := forkPayloadSeen["labels"].(map[string]any); ok {
				for k, v := range rawL {
					if s, ok := v.(string); ok {
						lbls[k] = s
					}
				}
			}
			rec := VmRecordWire{VmID: "rev-gui", Name: "rev-gui", State: "running", Labels: lbls}
			vms[rec.VmID] = rec
			w.WriteHeader(http.StatusCreated)
			// Exact wrapped response shape returned by nai-manager `fork_from_snapshot`!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshot_id": "warm-gui",
				"vms":         []VmRecordWire{rec},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".dockerignore"), []byte("ignored.log\nsecret-dir/\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("ok"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "ignored.log"), []byte("no"), 0644)
	_ = os.MkdirAll(filepath.Join(dir, "secret-dir"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "secret-dir", "key"), []byte("no"), 0644)
	// Create a real Unix socket inside contextDir to prove UploadBuildContext skips sockets cleanly!
	sockPath := filepath.Join(dir, "live.sock")
	if ln, err := net.Listen("unix", sockPath); err == nil {
		defer ln.Close()
	}

	_ = os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM base:26.5\n"), 0644)
	composeYAML := `
name: rev
services:
  app:
    build: .
    image: app:v1
    working_dir: /srv/app
    user: "501"
    environment:
      APP_MODE: test
    command: ["/bin/sh", "-c", "echo boot"]
  gui:
    x-nai:
      snapshot: warm-gui
      profile: gui
      display: 1600x900
      hidpi: true
      camera: test-pattern
`
	yamlPath := filepath.Join(dir, "compose.yaml")
	_ = os.WriteFile(yamlPath, []byte(composeYAML), 0644)

	lp, err := LoadProject(context.Background(), LoadOptions{ConfigPaths: []string{yamlPath}, ProjectDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlanFromLoaded(lp, dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Verify environment/workdir/user/command captured in ServicePlan
	appPlan := plan.Services["app"]
	if appPlan.WorkingDir != "/srv/app" || appPlan.User != "501" || appPlan.Environment["APP_MODE"] != "test" || len(appPlan.Command) != 3 {
		t.Fatalf("missing runtime exec fields on ServicePlan: %+v", appPlan)
	}

	client, err := NewClient(ClientConfig{DataDir: dir, Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	var execSeen []ServicePlan
	var outBuf, errBuf bytes.Buffer
	eng := NewEngine(client, &outBuf, &errBuf)
	eng.ExecCommandHook = func(_ context.Context, sp ServicePlan) error {
		execSeen = append(execSeen, sp)
		return nil
	}

	// 1. First `up -d` (no rebuild): creates app (remote firmware omitted!), forks gui, runs command hook!
	if err := eng.Up(context.Background(), plan, UpOptions{Detach: true}); err != nil {
		t.Fatalf("first up failed: %v", err)
	}
	if len(execSeen) != 1 || execSeen[0].Name != "app" {
		t.Fatalf("expected ExecCommandHook invoked once for app, got %+v", execSeen)
	}
	if !reflect.DeepEqual(forkPayloadSeen["display_size"], []any{float64(1600), float64(900)}) ||
		forkPayloadSeen["display"] != true || forkPayloadSeen["hidpi"] != true || forkPayloadSeen["camera"] != "test-pattern" ||
		forkPayloadSeen["cpus"] != nil || forkPayloadSeen["memory_mib"] != nil {
		t.Fatalf("fork payload missing display/camera fields: %+v", forkPayloadSeen)
	}

	// Verify ForkSnapshot decoded the wrapped `vms[0]` properly directly as well:
	rec, err := client.ForkSnapshot(context.Background(), "warm-gui", map[string]any{"vm_id": "rev-gui"})
	if err != nil || rec.VmID != "rev-gui" {
		t.Fatalf("ForkSnapshot decode failed: rec=%+v err=%v", rec, err)
	}

	// 2. `up -d --build`: MUST upload filtered context (excluding ignored.log, secret-dir, live.sock!)
	//    AND recreate running `app` VM even though `config-hash` is unchanged!
	if err := eng.Up(context.Background(), plan, UpOptions{Detach: true, Build: true}); err != nil {
		t.Fatalf("up --build failed: %v", err)
	}
	if buildCalls != 1 || deleteCalls != 1 || createCalls != 2 {
		t.Fatalf("expected --build to trigger rebuild + VM recreate: build=%d delete=%d create=%d", buildCalls, deleteCalls, createCalls)
	}
	hasKeep := false
	for _, f := range uploadedFiles {
		if f == "keep.txt" {
			hasKeep = true
		}
		if f == "ignored.log" || strings.HasPrefix(f, "secret-dir") || f == "live.sock" {
			t.Fatalf("excluded/special file leaked into uploaded context tar: %q (all=%v)", f, uploadedFiles)
		}
	}
	if !hasKeep {
		t.Fatalf("keep.txt missing from uploaded context tar: %v", uploadedFiles)
	}
}

func TestResolveDefaultDockerfilePrecedence(t *testing.T) {
	dir := t.TempDir()
	if got := resolveDefaultDockerfile(dir); got != "Dockerfile" {
		t.Fatalf("empty dir fallback = %q, want Dockerfile", got)
	}
	_ = os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM a\n"), 0644)
	if got := resolveDefaultDockerfile(dir); got != "Dockerfile" {
		t.Fatalf("got %q, want Dockerfile", got)
	}
	_ = os.WriteFile(filepath.Join(dir, "Containerfile"), []byte("FROM b\n"), 0644)
	if got := resolveDefaultDockerfile(dir); got != "Containerfile" {
		t.Fatalf("got %q, want Containerfile", got)
	}
	_ = os.WriteFile(filepath.Join(dir, "nai.Dockerfile"), []byte("FROM c\n"), 0644)
	if got := resolveDefaultDockerfile(dir); got != "nai.Dockerfile" {
		t.Fatalf("got %q, want nai.Dockerfile", got)
	}
	_ = os.WriteFile(filepath.Join(dir, "Dockerfile.nai"), []byte("FROM d\n"), 0644)
	if got := resolveDefaultDockerfile(dir); got != "Dockerfile.nai" {
		t.Fatalf("got %q, want Dockerfile.nai", got)
	}
}
