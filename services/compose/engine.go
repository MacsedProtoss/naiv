package compose

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"

	"gopkg.in/yaml.v3"
)

// Engine executes Compose lifecycle operations (`config`, `build`, `up`, `down`, `ps`, `start`,
// `stop`, `restart`, `logs`) against a `nai-manager` or `nai-gateway` via `Client`.
type Engine struct {
	Client *Client
	Stdout io.Writer
	Stderr io.Writer
	// Optional hook invoked when a service declares `command` or `entrypoint` after VM start.
	// Defaults to dispatching `$NAI_BIN exec -d` with `-w`, `-u`, and `-e K=V`.
	ExecCommandHook func(ctx context.Context, sp ServicePlan) error
}

func NewEngine(client *Client, stdout, stderr io.Writer) *Engine {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	return &Engine{Client: client, Stdout: stdout, Stderr: stderr}
}

// Config renders the merged, variable-interpolated `compose-go/v2` project as YAML or JSON.
func (e *Engine) Config(lp *LoadedProject, format string) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "yaml", "yml":
		data, err := yaml.Marshal(lp.Project)
		if err != nil {
			return err
		}
		_, err = e.Stdout.Write(data)
		return err
	case "json":
		enc := json.NewEncoder(e.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(lp.Project)
	default:
		return fmt.Errorf("unsupported --format %q (expected yaml or json)", format)
	}
}

type BuildOptions struct {
	NoCache bool
	Pull    bool
	Squash  bool
}

// Build builds all services with a `build:` section in dependency order.
func (e *Engine) Build(ctx context.Context, plan *Plan, opts BuildOptions) error {
	if len(plan.BuildOrder) == 0 {
		_, _ = fmt.Fprintln(e.Stderr, "No services declare `build:` in this compose project.")
		return nil
	}
	for _, svcName := range plan.BuildOrder {
		sp := plan.Services[svcName]
		if sp.Build == nil {
			continue
		}
		_, _ = fmt.Fprintf(e.Stderr, "==> Building service %s (%s)\n", svcName, sp.Build.Tag)
		if err := e.Client.BuildService(ctx, *sp.Build, opts.NoCache, opts.Pull, opts.Squash, e.Stderr); err != nil {
			return err
		}
	}
	return nil
}

type UpOptions struct {
	Detach        bool
	Build         bool
	NoBuild       bool
	ForceRecreate bool
	PullPolicy    string // "missing" (default) | "always" | "never"
}

// Up idempotently creates volumes, builds/pulls images, reconciles VMs using `config-hash` drift
// detection, starts services in `depends_on` topological order, and optionally streams logs when
// running in foreground.
func (e *Engine) Up(ctx context.Context, plan *Plan, opts UpOptions) error {
	pullPolicy := strings.ToLower(strings.TrimSpace(opts.PullPolicy))
	if pullPolicy == "" {
		pullPolicy = "missing"
	}

	// 1. Ensure top-level declared non-external volumes exist.
	existingVols, err := e.Client.ListVolumes(ctx)
	if err != nil {
		return fmt.Errorf("list volumes: %w", err)
	}
	volExists := make(map[string]bool, len(existingVols))
	for _, v := range existingVols {
		volExists[v.Name] = true
	}
	for _, vp := range plan.Volumes {
		if vp.External {
			if !volExists[vp.ActualName] {
				return fmt.Errorf("external volume %q not found; create it first with `nai volume create %s`", vp.ActualName, vp.ActualName)
			}
			continue
		}
		if volExists[vp.ActualName] {
			continue
		}
		_, _ = fmt.Fprintf(e.Stderr, "[+] Creating volume %s\n", vp.ActualName)
		if err := e.Client.CreateVolume(ctx, vp); err != nil {
			return fmt.Errorf("create volume %q: %w", vp.ActualName, err)
		}
		volExists[vp.ActualName] = true
	}

	// 2. Build images for services with `build:` when `--build` is set or image is missing.
	rebuilt := make(map[string]bool)
	if !opts.NoBuild {
		for _, svcName := range plan.BuildOrder {
			sp := plan.Services[svcName]
			if sp.Build == nil {
				continue
			}
			needBuild := opts.Build
			if !needBuild {
				hasImg, err := e.Client.HasImage(ctx, sp.Build.Tag)
				if err != nil {
					return err
				}
				needBuild = !hasImg
			}
			if needBuild {
				_, _ = fmt.Fprintf(e.Stderr, "[+] Building service %s (%s)\n", svcName, sp.Build.Tag)
				if err := e.Client.BuildService(ctx, *sp.Build, false, pullPolicy == "always", false, e.Stderr); err != nil {
					return err
				}
				rebuilt[svcName] = true
			}
		}
	}

	// 3. Index existing VMs by VM ID and project/service labels.
	existingVms, err := e.Client.ListVms(ctx)
	if err != nil {
		return fmt.Errorf("list vms: %w", err)
	}
	vmByID := make(map[string]VmRecordWire, len(existingVms))
	for _, vm := range existingVms {
		vmByID[vm.VmID] = vm
	}

	// 4. Reconcile and start services in topological `depends_on` order!
	for _, svcName := range plan.StartOrder {
		sp := plan.Services[svcName]
		existing, exists := vmByID[sp.VmID]

		if exists {
			sameHash := existing.Labels[LabelComposeConfigHash] == sp.ConfigHash
			if !opts.ForceRecreate && sameHash && !rebuilt[svcName] {
				if existing.State == "running" {
					_, _ = fmt.Fprintf(e.Stderr, "[=] Service %s (%s) is up-to-date\n", svcName, sp.VmID)
					continue
				}
				_, _ = fmt.Fprintf(e.Stderr, "[+] Starting service %s (%s)\n", svcName, sp.VmID)
				if _, err := e.Client.StartVm(ctx, sp.VmID); err != nil {
					return fmt.Errorf("start service %q: %w", svcName, err)
				}
				if err := e.launchServiceCommand(ctx, sp); err != nil {
					return fmt.Errorf("launch command for service %q: %w", svcName, err)
				}
				continue
			}
			_, _ = fmt.Fprintf(e.Stderr, "[~] Recreating service %s (%s)\n", svcName, sp.VmID)
			if err := e.Client.DeleteVm(ctx, sp.VmID, true, false); err != nil {
				return fmt.Errorf("recreate service %q: %w", svcName, err)
			}
		}

		// Snapshot COW fork fast path (`x-nai.snapshot`).
		if sp.Snapshot != "" {
			_, _ = fmt.Fprintf(e.Stderr, "[+] Forking service %s (%s) from snapshot %s\n", svcName, sp.VmID, sp.Snapshot)
			forkPayload := map[string]any{
				"vm_id":         sp.VmID,
				"name":          sp.VmID,
				"cpus":          sp.Cpus,
				"memory_mib":    sp.MemoryMiB,
				"display_hidpi": sp.HiDPI,
				"mounts":        sp.Mounts,
				"ports":         sp.Ports,
				"labels":        sp.Labels,
			}
			if sp.DisplayW != nil {
				forkPayload["display_width"] = *sp.DisplayW
			}
			if sp.DisplayH != nil {
				forkPayload["display_height"] = *sp.DisplayH
			}
			if sp.Camera != "" {
				forkPayload["camera"] = sp.Camera
			}
			if sp.CameraLabel != "" {
				forkPayload["camera_label"] = sp.CameraLabel
			}
			if _, err := e.Client.ForkSnapshot(ctx, sp.Snapshot, forkPayload); err != nil {
				return fmt.Errorf("fork service %q from snapshot %q: %w", svcName, sp.Snapshot, err)
			}
			if err := e.launchServiceCommand(ctx, sp); err != nil {
				return fmt.Errorf("launch command for service %q: %w", svcName, err)
			}
			continue
		}

		// Ensure base image is present locally (auto-pull remote OCI refs if policy allows).
		hasImg, err := e.Client.HasImage(ctx, sp.Image)
		if err != nil {
			return fmt.Errorf("check image %q for service %q: %w", sp.Image, svcName, err)
		}
		if (!hasImg && pullPolicy != "never") || pullPolicy == "always" {
			if looksLikeOCIRef(sp.Image) {
				_, _ = fmt.Fprintf(e.Stderr, "[+] Pulling image %s (lazy=%t)\n", sp.Image, sp.PullLazy)
				if err := e.Client.PullImage(ctx, sp.Image, sp.PullLazy, e.Stderr); err != nil {
					return fmt.Errorf("pull image %q for service %q: %w", sp.Image, svcName, err)
				}
			} else if !hasImg {
				return fmt.Errorf("image %q for service %q not found locally", sp.Image, svcName)
			}
		}

		_, _ = fmt.Fprintf(e.Stderr, "[+] Creating service %s (%s)\n", svcName, sp.VmID)
		cfg := sp.BuildVmConfigPayload(e.Client.DataDir())
		if _, err := e.Client.CreateVm(ctx, cfg); err != nil {
			return fmt.Errorf("create service %q: %w", svcName, err)
		}
		_, _ = fmt.Fprintf(e.Stderr, "[+] Starting service %s (%s)\n", svcName, sp.VmID)
		if _, err := e.Client.StartVm(ctx, sp.VmID); err != nil {
			return fmt.Errorf("start service %q: %w", svcName, err)
		}
		if err := e.launchServiceCommand(ctx, sp); err != nil {
			return fmt.Errorf("launch command for service %q: %w", svcName, err)
		}
	}

	if opts.Detach {
		return nil
	}

	// Foreground mode: attach prefixed log streams until ctx cancelled (Ctrl-C), then gracefully stop.
	_, _ = fmt.Fprintln(e.Stderr, "Attaching to logs (press Ctrl-C to stop services)...")
	_ = e.Logs(ctx, plan, true, 50)
	stopCtx := context.Background()
	_, _ = fmt.Fprintln(e.Stderr, "\nGracefully stopping compose services...")
	return e.Stop(stopCtx, plan, 15)
}

type DownOptions struct {
	RemoveVolumes bool
	RemoveOrphans bool
	TimeoutSecs   int
}

// Down stops and removes all VMs belonging to the project in reverse `depends_on` order, and
// optionally removes anonymous + project-declared non-external volumes (`-v`).
func (e *Engine) Down(ctx context.Context, plan *Plan, opts DownOptions) error {
	timeout := opts.TimeoutSecs
	if timeout <= 0 {
		timeout = 15
	}
	existingVms, err := e.Client.ListVms(ctx)
	if err != nil {
		return fmt.Errorf("list vms: %w", err)
	}
	vmByID := make(map[string]VmRecordWire, len(existingVms))
	for _, vm := range existingVms {
		vmByID[vm.VmID] = vm
	}

	handled := make(map[string]bool)
	for _, svcName := range plan.StopOrder {
		sp := plan.Services[svcName]
		vm, ok := vmByID[sp.VmID]
		if !ok {
			continue
		}
		handled[vm.VmID] = true
		if vm.State == "running" || vm.State == "paused" {
			_, _ = fmt.Fprintf(e.Stderr, "[-] Stopping service %s (%s)\n", svcName, vm.VmID)
			_ = e.Client.StopVm(ctx, vm.VmID, timeout, false)
		}
		_, _ = fmt.Fprintf(e.Stderr, "[-] Removing service %s (%s)\n", svcName, vm.VmID)
		if err := e.Client.DeleteVm(ctx, vm.VmID, true, opts.RemoveVolumes); err != nil {
			return fmt.Errorf("remove service %q: %w", svcName, err)
		}
	}

	if opts.RemoveOrphans {
		for _, vm := range existingVms {
			if handled[vm.VmID] {
				continue
			}
			if vm.Labels[LabelComposeProject] == plan.ProjectName {
				_, _ = fmt.Fprintf(e.Stderr, "[-] Removing orphan VM %s\n", vm.VmID)
				_ = e.Client.DeleteVm(ctx, vm.VmID, true, opts.RemoveVolumes)
			}
		}
	}

	if opts.RemoveVolumes {
		for _, vp := range plan.Volumes {
			if vp.External {
				continue
			}
			_, _ = fmt.Fprintf(e.Stderr, "[-] Removing volume %s\n", vp.ActualName)
			if err := e.Client.DeleteVolume(ctx, vp.ActualName, false); err != nil && !isNotFound(err) {
				_, _ = fmt.Fprintf(e.Stderr, "warning: remove volume %s: %v\n", vp.ActualName, err)
			}
		}
	}

	return nil
}

// Ps prints the status of VMs belonging to this Compose project.
func (e *Engine) Ps(ctx context.Context, plan *Plan, all bool, quiet bool, jsonOut bool) error {
	vms, err := e.Client.ListVms(ctx)
	if err != nil {
		return err
	}
	wantIDs := make(map[string]string, len(plan.Services))
	for svcName, sp := range plan.Services {
		wantIDs[sp.VmID] = svcName
	}

	var matched []VmRecordWire
	for _, vm := range vms {
		_, byName := wantIDs[vm.VmID]
		byLabel := vm.Labels[LabelComposeProject] == plan.ProjectName
		if !byName && !byLabel {
			continue
		}
		if !all && vm.State != "running" && vm.State != "paused" {
			continue
		}
		matched = append(matched, vm)
	}

	if quiet {
		for _, vm := range matched {
			_, _ = fmt.Fprintln(e.Stdout, vm.VmID)
		}
		return nil
	}
	if jsonOut {
		enc := json.NewEncoder(e.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(matched)
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tSERVICE\tIMAGE\tSTATE\tCPUS\tMEMORY\tPORTS")
	for _, vm := range matched {
		svc := vm.Labels[LabelComposeService]
		if svc == "" {
			svc = wantIDs[vm.VmID]
		}
		img := "-"
		if vm.ImageID != nil && *vm.ImageID != "" {
			img = *vm.ImageID
		}
		var pList []string
		for _, p := range vm.Ports {
			pList = append(pList, fmt.Sprintf("%s:%d->%d", p.HostIP, p.HostPort, p.GuestPort))
		}
		portsStr := strings.Join(pList, ", ")
		if portsStr == "" {
			portsStr = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%dMiB\t%s\n",
			vm.VmID, svc, img, vm.State, vm.Cpus, vm.MemoryMiB, portsStr)
	}
	return tw.Flush()
}

func (e *Engine) Start(ctx context.Context, plan *Plan) error {
	for _, svcName := range plan.StartOrder {
		sp := plan.Services[svcName]
		_, _ = fmt.Fprintf(e.Stderr, "[+] Starting %s (%s)\n", svcName, sp.VmID)
		if _, err := e.Client.StartVm(ctx, sp.VmID); err != nil {
			return fmt.Errorf("start %q: %w", svcName, err)
		}
	}
	return nil
}

func (e *Engine) Stop(ctx context.Context, plan *Plan, timeoutSecs int) error {
	if timeoutSecs <= 0 {
		timeoutSecs = 15
	}
	for _, svcName := range plan.StopOrder {
		sp := plan.Services[svcName]
		_, _ = fmt.Fprintf(e.Stderr, "[-] Stopping %s (%s)\n", svcName, sp.VmID)
		if err := e.Client.StopVm(ctx, sp.VmID, timeoutSecs, false); err != nil && !isNotFound(err) {
			return fmt.Errorf("stop %q: %w", svcName, err)
		}
	}
	return nil
}

func (e *Engine) Restart(ctx context.Context, plan *Plan, timeoutSecs int) error {
	if err := e.Stop(ctx, plan, timeoutSecs); err != nil {
		return err
	}
	return e.Start(ctx, plan)
}

func (e *Engine) Logs(ctx context.Context, plan *Plan, follow bool, tail int) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	for _, svcName := range plan.StartOrder {
		sp := plan.Services[svcName]
		wg.Add(1)
		go func(name, vmID string) {
			defer wg.Done()
			var bufWriter io.Writer = &syncWriter{mu: &mu, w: e.Stdout}
			if err := e.Client.StreamLogs(ctx, vmID, name, follow, tail, bufWriter); err != nil && !isNotFound(err) {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}(svcName, sp.VmID)
	}
	wg.Wait()
	return firstErr
}

type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func looksLikeOCIRef(s string) bool {
	return strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "https://") ||
		strings.HasPrefix(s, "oci://") ||
		strings.HasPrefix(s, "oci+http://") ||
		strings.Contains(s, "/")
}

func (e *Engine) launchServiceCommand(ctx context.Context, sp ServicePlan) error {
	argv := make([]string, 0, len(sp.Entrypoint)+len(sp.Command))
	argv = append(argv, sp.Entrypoint...)
	argv = append(argv, sp.Command...)
	if len(argv) == 0 {
		return nil
	}
	if e.ExecCommandHook != nil {
		return e.ExecCommandHook(ctx, sp)
	}
	naiBin := strings.TrimSpace(os.Getenv("NAI_BIN"))
	if naiBin == "" {
		if p, err := exec.LookPath("nai"); err == nil {
			naiBin = p
		}
	}
	if naiBin == "" {
		_, _ = fmt.Fprintf(e.Stderr, "warning: service %s declares command %v, but `nai` binary was not found on PATH to run `nai exec -d`\n", sp.Name, argv)
		return nil
	}
	args := []string{"--data-dir", e.Client.DataDir()}
	if e.Client.cfg.Endpoint != "" {
		args = append(args, "--endpoint", e.Client.cfg.Endpoint)
	} else if e.Client.cfg.Socket != "" {
		args = append(args, "--socket", e.Client.cfg.Socket)
	}
	if e.Client.cfg.Token != "" {
		args = append(args, "--token", e.Client.cfg.Token)
	}
	args = append(args, "exec", "-d")
	if sp.WorkingDir != "" {
		args = append(args, "-w", sp.WorkingDir)
	}
	if sp.User != "" {
		args = append(args, "-u", sp.User)
	}
	envKeys := make([]string, 0, len(sp.Environment))
	for k := range sp.Environment {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	for _, k := range envKeys {
		args = append(args, "-e", fmt.Sprintf("%s=%s", k, sp.Environment[k]))
	}
	args = append(args, sp.VmID, "--")
	args = append(args, argv...)

	_, _ = fmt.Fprintf(e.Stderr, "[+] Launching command in %s (%s): %s\n", sp.Name, sp.VmID, strings.Join(argv, " "))
	cmd := exec.CommandContext(ctx, naiBin, args...)
	cmd.Stdout = e.Stdout
	cmd.Stderr = e.Stderr
	return cmd.Run()
}
