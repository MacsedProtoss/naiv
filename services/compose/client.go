package compose

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/moby/patternmatcher"
	"github.com/moby/patternmatcher/ignorefile"
)

// ClientConfig configures how `nai-compose` talks to `nai-manager` (local UDS) or `nai-gateway` (HTTP).
type ClientConfig struct {
	DataDir  string
	Socket   string
	Endpoint string
	Token    string
}

// Client is a lightweight Go HTTP/1.1 + SSE client for the `nai` OpenAPI v1 control plane.
type Client struct {
	cfg      ClientConfig
	baseURL  string
	isRemote bool
	http     *http.Client
}

// NewClient constructs a Client from `ClientConfig` (honoring NAI_DATA_DIR / NAI_SOCKET / NAI_ENDPOINT / NAI_API_TOKEN).
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.DataDir == "" {
		if envDir := strings.TrimSpace(os.Getenv("NAI_DATA_DIR")); envDir != "" {
			cfg.DataDir = envDir
		} else {
			home, _ := os.UserHomeDir()
			cfg.DataDir = filepath.Join(home, ".nai")
		}
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = strings.TrimSpace(os.Getenv("NAI_ENDPOINT"))
	}
	if cfg.Token == "" {
		cfg.Token = strings.TrimSpace(os.Getenv("NAI_API_TOKEN"))
		if cfg.Token == "" {
			cfg.Token = strings.TrimSpace(os.Getenv("NAI_API_KEY"))
		}
	}
	if cfg.Socket == "" {
		if envSock := strings.TrimSpace(os.Getenv("NAI_SOCKET")); envSock != "" {
			cfg.Socket = envSock
		} else {
			cfg.Socket = filepath.Join(cfg.DataDir, "nai.sock")
		}
	}

	if cfg.Endpoint != "" {
		base := strings.TrimRight(cfg.Endpoint, "/")
		if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			base = "http://" + base
		}
		return &Client{
			cfg:      cfg,
			baseURL:  base,
			isRemote: true,
			http: &http.Client{
				Transport: &http.Transport{
					DialContext: (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				},
			},
		}, nil
	}

	sockPath := cfg.Socket
	return &Client{
		cfg:      cfg,
		baseURL:  "http://localhost",
		isRemote: false,
		http: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sockPath)
				},
			},
		},
	}, nil
}

func (c *Client) DataDir() string { return c.cfg.DataDir }
func (c *Client) IsRemote() bool  { return c.isRemote }

type APIError struct {
	Status  int
	Code    string `json:"code"`
	Message string `json:"message"`
	ErrorS  string `json:"error"`
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = e.ErrorS
	}
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, msg)
}

func isNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		ae := &APIError{Status: resp.StatusCode}
		_ = json.Unmarshal(respBytes, ae)
		if ae.Message == "" && ae.ErrorS == "" {
			ae.Message = strings.TrimSpace(string(respBytes))
		}
		return ae
	}
	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response for %s %s: %w", method, path, err)
		}
	}
	return nil
}

// VmRecordWire matches `nai_protocol::VmRecord`.
type VmRecordWire struct {
	VmID           string            `json:"vm_id"`
	Name           string            `json:"name"`
	Profile        string            `json:"profile"`
	State          string            `json:"state"`
	Pid            *uint32           `json:"pid"`
	Cpus           uint32            `json:"cpus"`
	MemoryMiB      uint64            `json:"memory_mib"`
	ImageID        *string           `json:"image_id"`
	ParentSnapshot *string           `json:"parent_snapshot"`
	Ports          []PortMappingWire `json:"ports"`
	Labels         map[string]string `json:"labels"`
}

// VolumeRecordWire matches `nai-manager`'s `VolumeRecord`.
type VolumeRecordWire struct {
	Name      string            `json:"name"`
	Path      string            `json:"path"`
	Format    string            `json:"format"`
	Mode      string            `json:"mode"`
	SizeBytes uint64            `json:"size_bytes"`
	Labels    map[string]string `json:"labels"`
	Anonymous bool              `json:"anonymous"`
}

func (c *Client) ListVms(ctx context.Context) ([]VmRecordWire, error) {
	var raw json.RawMessage
	if err := c.doJSON(ctx, http.MethodGet, "/v1/vms", nil, &raw); err != nil {
		return nil, err
	}
	var arr []VmRecordWire
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, nil
	}
	var wrap struct {
		Vms []VmRecordWire `json:"vms"`
	}
	if err := json.Unmarshal(raw, &wrap); err == nil && wrap.Vms != nil {
		return wrap.Vms, nil
	}
	return nil, fmt.Errorf("unexpected /v1/vms payload")
}

func (c *Client) CreateVm(ctx context.Context, cfg map[string]any) (VmRecordWire, error) {
	var rec VmRecordWire
	err := c.doJSON(ctx, http.MethodPost, "/v1/vms", map[string]any{"config": cfg}, &rec)
	return rec, err
}

func (c *Client) StartVm(ctx context.Context, vmID string) (VmRecordWire, error) {
	var rec VmRecordWire
	err := c.doJSON(ctx, http.MethodPost, "/v1/vms/"+url.PathEscape(vmID)+"/start", map[string]any{}, &rec)
	return rec, err
}

func (c *Client) StopVm(ctx context.Context, vmID string, timeoutSecs int, force bool) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/vms/"+url.PathEscape(vmID)+"/stop", map[string]any{
		"timeout_secs": timeoutSecs,
		"force":        force,
	}, nil)
}

func (c *Client) DeleteVm(ctx context.Context, vmID string, force bool, removeVolumes bool) error {
	path := fmt.Sprintf("/v1/vms/%s?force=%t&volumes=%t", url.PathEscape(vmID), force, removeVolumes)
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil)
}

func (c *Client) ForkSnapshot(ctx context.Context, snapshotID string, payload map[string]any) (VmRecordWire, error) {
	var raw json.RawMessage
	if err := c.doJSON(ctx, http.MethodPost, "/v1/snapshots/"+url.PathEscape(snapshotID)+"/fork", payload, &raw); err != nil {
		return VmRecordWire{}, err
	}
	var wrapped struct {
		Vms []VmRecordWire `json:"vms"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && len(wrapped.Vms) > 0 {
		return wrapped.Vms[0], nil
	}
	var single VmRecordWire
	if err := json.Unmarshal(raw, &single); err != nil {
		return VmRecordWire{}, fmt.Errorf("decode fork snapshot response: %w", err)
	}
	return single, nil
}

func (c *Client) ListVolumes(ctx context.Context) ([]VolumeRecordWire, error) {
	var vols []VolumeRecordWire
	err := c.doJSON(ctx, http.MethodGet, "/v1/volumes", nil, &vols)
	return vols, err
}

func (c *Client) CreateVolume(ctx context.Context, v VolumePlan) error {
	payload := map[string]any{
		"name":   v.ActualName,
		"labels": v.Labels,
	}
	if v.Format != "" {
		payload["format"] = v.Format
	}
	if v.SizeBytes != nil {
		payload["size_bytes"] = *v.SizeBytes
	}
	if v.Mode != "" {
		payload["mode"] = v.Mode
	}
	if v.Path != "" {
		payload["path"] = v.Path
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/volumes", payload, nil)
}

func (c *Client) DeleteVolume(ctx context.Context, name string, force bool) error {
	path := fmt.Sprintf("/v1/volumes/%s?force=%t", url.PathEscape(name), force)
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil)
}

func (c *Client) HasImage(ctx context.Context, ref string) (bool, error) {
	err := c.doJSON(ctx, http.MethodGet, "/v1/images/"+url.PathEscape(ref), nil, nil)
	if err == nil {
		return true, nil
	}
	if isNotFound(err) {
		return false, nil
	}
	return false, err
}

func (c *Client) PullImage(ctx context.Context, ref string, lazy bool, out io.Writer) error {
	var accepted struct {
		TaskID string `json:"task_id"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/images/pull", map[string]any{
		"reference": ref,
		"lazy":      lazy,
	}, &accepted); err != nil {
		return err
	}
	if accepted.TaskID == "" {
		return nil
	}
	return c.waitTaskSSE(ctx, accepted.TaskID, out)
}

func (c *Client) waitTaskSSE(ctx context.Context, taskID string, out io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/tasks/"+url.PathEscape(taskID)+"/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("wait task %s HTTP %d: %s", taskID, resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}
		var task struct {
			State   string `json:"state"`
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		if json.Unmarshal([]byte(data), &task) != nil {
			continue
		}
		if task.Message != "" && out != nil {
			_, _ = fmt.Fprintf(out, "  [pull] %s\n", task.Message)
		}
		switch strings.ToLower(task.State) {
		case "completed":
			return nil
		case "failed", "cancelled":
			if task.Error != "" {
				return fmt.Errorf("image pull %s: %s", task.State, task.Error)
			}
			return fmt.Errorf("image pull %s", task.State)
		}
	}
	return scanner.Err()
}

func loadDockerIgnoreMatcher(contextDir, dockerfilePath string) *patternmatcher.PatternMatcher {
	candidates := make([]string, 0, 4)
	if dockerfilePath != "" {
		dfAbs := dockerfilePath
		if !filepath.IsAbs(dfAbs) {
			dfAbs = filepath.Join(contextDir, dfAbs)
		}
		candidates = append(candidates, dfAbs+".dockerignore")
	}
	candidates = append(
		candidates,
		filepath.Join(contextDir, ".naiignore"),
		filepath.Join(contextDir, ".containerignore"),
		filepath.Join(contextDir, ".dockerignore"),
	)
	for _, p := range candidates {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		patterns, readErr := ignorefile.ReadAll(f)
		_ = f.Close()
		if readErr != nil || len(patterns) == 0 {
			continue
		}
		if pm, err := patternmatcher.New(patterns); err == nil {
			return pm
		}
	}
	return nil
}

// UploadBuildContext packs `contextDir` (honoring `.dockerignore` / `<dockerfile>.dockerignore`
// via Docker's official `moby/patternmatcher` and skipping sockets/FIFOs/devices) into a tar
// stream and uploads it to `POST /v1/build/contexts`.
func (c *Client) UploadBuildContext(ctx context.Context, contextDir, dockerfilePath string) (string, error) {
	matcher := loadDockerIgnoreMatcher(contextDir, dockerfilePath)
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		walkErr := filepath.Walk(contextDir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(contextDir, path)
			if err != nil || rel == "." {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			// Skip special non-portable files (sockets, FIFOs, block/char devices).
			if info.Mode()&(os.ModeSocket|os.ModeNamedPipe|os.ModeDevice|os.ModeCharDevice) != 0 {
				return nil
			}
			if matcher != nil {
				ignored, matchErr := matcher.MatchesOrParentMatches(relSlash)
				if matchErr == nil && ignored {
					if info.IsDir() && !matcher.Exclusions() {
						return filepath.SkipDir
					}
					return nil
				}
			}
			var linkTarget string
			if info.Mode()&os.ModeSymlink != 0 {
				linkTarget, err = os.Readlink(path)
				if err != nil {
					return err
				}
			}
			hdr, err := tar.FileInfoHeader(info, linkTarget)
			if err != nil {
				return err
			}
			hdr.Name = relSlash
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				f, err := os.Open(path)
				if err != nil {
					return err
				}
				_, copyErr := io.Copy(tw, f)
				_ = f.Close()
				return copyErr
			}
			return nil
		})
		closeErr := tw.Close()
		if walkErr != nil {
			_ = pw.CloseWithError(walkErr)
			return
		}
		_ = pw.CloseWithError(closeErr)
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/build/contexts", pr)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-tar")
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("upload build context HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		ContextID string `json:"context_id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	return out.ContextID, nil
}

// BuildService runs `POST /v1/build` for one service and streams SSE progress to `out`.
func (c *Client) BuildService(ctx context.Context, bp BuildPlan, overrideNoCache, overridePull, squash bool, out io.Writer) error {
	payload := map[string]any{
		"tags":       []string{bp.Tag},
		"build_args": bp.BuildArgs,
		"no_cache":   bp.NoCache || overrideNoCache,
		"pull":       bp.Pull || overridePull,
		"squash":     squash,
	}
	if bp.Target != "" {
		payload["target"] = bp.Target
	}
	if len(bp.Secrets) > 0 {
		payload["secrets"] = bp.Secrets
	}
	if bp.Cpus != nil {
		payload["cpus"] = *bp.Cpus
	}
	if bp.MemoryMiB != nil {
		payload["memory_mib"] = *bp.MemoryMiB
	}
	effectiveDockerfile := bp.Dockerfile
	if bp.DockerfileInline == "" && effectiveDockerfile == "" && bp.ContextDir != "" {
		effectiveDockerfile = resolveDefaultDockerfile(bp.ContextDir)
	}
	if bp.DockerfileInline != "" {
		payload["dockerfile_inline"] = bp.DockerfileInline
	} else if effectiveDockerfile != "" {
		payload["dockerfile"] = effectiveDockerfile
	}

	if bp.ContextDir != "" {
		if c.isRemote {
			ctxID, err := c.UploadBuildContext(ctx, bp.ContextDir, effectiveDockerfile)
			if err != nil {
				return err
			}
			payload["context_id"] = ctxID
		} else {
			payload["context_path"] = bp.ContextDir
		}
	}

	rawReq, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/build", bytes.NewReader(rawReq))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("POST /v1/build HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	buildID := resp.Header.Get("X-Nai-Build-Id")
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	done := false
	for scanner.Scan() {
		if ctx.Err() != nil && buildID != "" {
			cancelCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = c.doJSON(cancelCtx, http.MethodDelete, "/v1/builds/"+url.PathEscape(buildID), nil, nil)
			cancel()
			return ctx.Err()
		}
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}
		var ev struct {
			Type        string `json:"type"`
			StepIndex   int    `json:"step_index"`
			TotalSteps  int    `json:"total_steps"`
			Instruction string `json:"instruction"`
			Data        string `json:"data"`
			Message     string `json:"message"`
		}
		if json.Unmarshal([]byte(data), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "step_start":
			if out != nil {
				_, _ = fmt.Fprintf(out, "[%s %d/%d] %s\n", bp.ServiceName, ev.StepIndex+1, ev.TotalSteps, ev.Instruction)
			}
		case "step_cached":
			if out != nil {
				_, _ = fmt.Fprintf(out, "[%s]   --> CACHED\n", bp.ServiceName)
			}
		case "step_log":
			if out != nil {
				_, _ = io.WriteString(out, ev.Data)
			}
		case "done":
			done = true
			if out != nil {
				_, _ = fmt.Fprintf(out, "[%s] Built %s\n", bp.ServiceName, bp.Tag)
			}
			return nil
		case "error":
			return fmt.Errorf("build service %q failed: %s", bp.ServiceName, ev.Message)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if !done {
		return fmt.Errorf("build stream for %q closed before completion", bp.ServiceName)
	}
	return nil
}

// StreamLogs reads `GET /v1/vms/{id}/logs` and writes prefixed lines to `out`.
func (c *Client) StreamLogs(ctx context.Context, vmID, prefix string, follow bool, tail int, out io.Writer) error {
	q := fmt.Sprintf("?follow=%t", follow)
	if tail > 0 {
		q += fmt.Sprintf("&tail=%d", tail)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/vms/"+url.PathEscape(vmID)+"/logs"+q, nil)
	if err != nil {
		return err
	}
	if follow {
		req.Header.Set("Accept", "text/event-stream")
	}
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("logs %s HTTP %d: %s", vmID, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if follow {
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			line = strings.TrimPrefix(line, "data:")
			line = strings.TrimPrefix(line, " ")
		}
		_, _ = fmt.Fprintf(out, "%s | %s\n", prefix, line)
	}
	if ctx.Err() != nil {
		return nil
	}
	return scanner.Err()
}
