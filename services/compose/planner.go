package compose

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/compose-spec/compose-go/v2/types"
)

const (
	LabelComposeProject    = "com.docker.compose.project"
	LabelComposeService    = "com.docker.compose.service"
	LabelComposeConfigHash = "com.docker.compose.config-hash"
)

// VolumePlan describes one top-level Compose volume mapped to `POST /v1/volumes`.
type VolumePlan struct {
	Key        string            `json:"key"`
	ActualName string            `json:"actual_name"`
	External   bool              `json:"external"`
	Format     string            `json:"format,omitempty"`
	SizeBytes  *uint64           `json:"size_bytes,omitempty"`
	Mode       string            `json:"mode,omitempty"`
	Path       string            `json:"path,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// BuildPlan describes one service `build:` mapped to `POST /v1/build`.
type BuildPlan struct {
	ServiceName      string            `json:"service_name"`
	Tag              string            `json:"tag"`
	ContextDir       string            `json:"context_dir"`
	Dockerfile       string            `json:"dockerfile,omitempty"`
	DockerfileInline string            `json:"dockerfile_inline,omitempty"`
	BuildArgs        map[string]string `json:"build_args,omitempty"`
	Target           string            `json:"target,omitempty"`
	NoCache          bool              `json:"no_cache,omitempty"`
	Pull             bool              `json:"pull,omitempty"`
	Secrets          map[string]string `json:"secrets,omitempty"`
	Cpus             *uint32           `json:"cpus,omitempty"`
	MemoryMiB        *uint64           `json:"memory_mib,omitempty"`
}

// ServicePlan is the normalized, deterministic execution plan for one Compose service.
type ServicePlan struct {
	ExplicitCPUs   bool              `json:"explicit_cpus,omitempty"`
	ExplicitMemory bool              `json:"explicit_memory,omitempty"`
	Name           string            `json:"name"`
	VmID           string            `json:"vm_id"`
	Image          string            `json:"image"`
	Snapshot       string            `json:"snapshot,omitempty"`
	PullLazy       bool              `json:"pull_lazy"`
	Build          *BuildPlan        `json:"build,omitempty"`
	DependsOn      []string          `json:"depends_on,omitempty"`
	Cpus           uint32            `json:"cpus"`
	MemoryMiB      uint64            `json:"memory_mib"`
	Profile        string            `json:"profile"` // "macos-headless" | "macos-gui"
	DisplayW       *uint32           `json:"display_width,omitempty"`
	DisplayH       *uint32           `json:"display_height,omitempty"`
	HiDPI          bool              `json:"display_hidpi,omitempty"`
	DiskBackend    string            `json:"disk_backend"` // "overlay-bd" | "raw-apfs"
	Firmware       string            `json:"firmware,omitempty"`
	Kernel         string            `json:"kernel,omitempty"`
	BootArgs       string            `json:"boot_args,omitempty"`
	Camera         string            `json:"camera,omitempty"`
	CameraLabel    string            `json:"camera_label,omitempty"`
	MountSlots     uint8             `json:"mount_slots,omitempty"`
	Mounts         []map[string]any  `json:"mounts,omitempty"`
	Ports          []PortMappingWire `json:"ports,omitempty"`
	Environment    map[string]string `json:"environment,omitempty"`
	WorkingDir     string            `json:"working_dir,omitempty"`
	User           string            `json:"user,omitempty"`
	Entrypoint     []string          `json:"entrypoint,omitempty"`
	Command        []string          `json:"command,omitempty"`
	Labels         map[string]string `json:"labels"`
	ConfigHash     string            `json:"config_hash"`
}

// PortMappingWire matches `nai_protocol::PortMapping`.
type PortMappingWire struct {
	HostIP    string `json:"host_ip"`
	HostPort  uint16 `json:"host_port"`
	GuestPort uint16 `json:"guest_port"`
	GuestHost string `json:"guest_host"`
	ViaAgent  bool   `json:"via_agent"`
}

// Plan is the full resolved execution plan for a Compose project.
type Plan struct {
	ProjectName string
	WorkingDir  string
	Volumes     []VolumePlan
	Services    map[string]ServicePlan
	StartOrder  []string // Topological order honoring `depends_on`
	StopOrder   []string // Reverse of StartOrder
	BuildOrder  []string // Services with Build != nil in dependency order
}

// BuildPlanFromLoaded translates a `compose-go/v2` LoadedProject into a validated nai Plan.
func BuildPlanFromLoaded(lp *LoadedProject, dataDir string, selectedServices []string) (*Plan, error) {
	proj := lp.Project
	projectName := normalizeComposeName(proj.Name)
	if projectName == "" {
		projectName = "nai"
	}

	// Filter active services (plus transitive dependencies when user passes explicit service names).
	activeSet, err := resolveSelectedServices(proj, selectedServices)
	if err != nil {
		return nil, err
	}

	// 1. Build top-level volume name mapping (`logical key -> actual managed volume name`).
	volNameMap := make(map[string]string, len(proj.Volumes))
	var volumes []VolumePlan
	volKeys := make([]string, 0, len(proj.Volumes))
	for k := range proj.Volumes {
		volKeys = append(volKeys, k)
	}
	sort.Strings(volKeys)

	for _, key := range volKeys {
		vc := proj.Volumes[key]
		ext := lp.VolumeExts[key]
		actualName := vc.Name
		if actualName == "" {
			if vc.External {
				actualName = key
			} else {
				actualName = fmt.Sprintf("%s_%s", projectName, key)
			}
		}
		volNameMap[key] = actualName

		var sizeBytes *uint64
		if ext.Size != "" {
			sz, err := ParseByteSize(ext.Size)
			if err != nil {
				return nil, fmt.Errorf("volume %q x-nai.size: %w", key, err)
			}
			sizeBytes = &sz
		}
		labels := make(map[string]string, len(vc.Labels)+2)
		for lk, lv := range vc.Labels {
			labels[lk] = lv
		}
		if !vc.External {
			labels[LabelComposeProject] = projectName
			labels["com.docker.compose.volume"] = key
		}
		volumes = append(volumes, VolumePlan{
			Key:        key,
			ActualName: actualName,
			External:   bool(vc.External),
			Format:     ext.Format,
			SizeBytes:  sizeBytes,
			Mode:       ext.Mode,
			Path:       ext.Path,
			Labels:     labels,
		})
	}

	// 2. Plan every active service.
	services := make(map[string]ServicePlan, len(activeSet))
	for svcName := range activeSet {
		svc := proj.Services[svcName]
		ext := lp.ServiceExts[svcName]
		sp, err := planOneService(proj, projectName, svcName, svc, ext, volNameMap)
		if err != nil {
			return nil, fmt.Errorf("plan service %q: %w", svcName, err)
		}
		services[svcName] = sp
	}

	// 3. Compute topological StartOrder (respecting `depends_on`) & reverse StopOrder.
	startOrder, err := topoSortServices(services)
	if err != nil {
		return nil, err
	}
	stopOrder := make([]string, len(startOrder))
	for i := range startOrder {
		stopOrder[len(startOrder)-1-i] = startOrder[i]
	}

	// 4. Compute BuildOrder (all services with Build != nil, ordered so image producers build first).
	buildOrder := computeBuildOrder(services, startOrder)

	_ = dataDir
	return &Plan{
		ProjectName: projectName,
		WorkingDir:  proj.WorkingDir,
		Volumes:     volumes,
		Services:    services,
		StartOrder:  startOrder,
		StopOrder:   stopOrder,
		BuildOrder:  buildOrder,
	}, nil
}

func resolveSelectedServices(proj *types.Project, selected []string) (map[string]bool, error) {
	if len(selected) == 0 {
		all := make(map[string]bool, len(proj.Services))
		for name := range proj.Services {
			all[name] = true
		}
		return all, nil
	}
	active := make(map[string]bool)
	var visit func(name string) error
	visit = func(name string) error {
		if active[name] {
			return nil
		}
		svc, ok := proj.Services[name]
		if !ok {
			return fmt.Errorf("unknown service %q in compose project", name)
		}
		active[name] = true
		for dep := range svc.DependsOn {
			if err := visit(dep); err != nil {
				return err
			}
		}
		return nil
	}
	for _, s := range selected {
		if err := visit(s); err != nil {
			return nil, err
		}
	}
	return active, nil
}

func planOneService(
	proj *types.Project,
	projectName string,
	svcName string,
	svc types.ServiceConfig,
	ext ServiceNaiExt,
	volNameMap map[string]string,
) (ServicePlan, error) {
	vmID := strings.TrimSpace(svc.ContainerName)
	if vmID == "" {
		vmID = fmt.Sprintf("%s-%s", projectName, normalizeComposeName(svcName))
	}

	imageName := strings.TrimSpace(svc.Image)
	if imageName == "" && svc.Build != nil {
		imageName = fmt.Sprintf("%s-%s:latest", projectName, normalizeComposeName(svcName))
	}
	if imageName == "" && ext.Snapshot == "" {
		return ServicePlan{}, fmt.Errorf("service must specify `image`, `build`, or `x-nai.snapshot`")
	}

	// CPUs: honor `cpus` or `deploy.resources.limits.cpus`, default 4.
	cpus := uint32(4)
	if svc.CPUS > 0 {
		c := uint32(svc.CPUS)
		if c < 1 {
			c = 1
		}
		cpus = c
	} else if svc.Deploy != nil && svc.Deploy.Resources.Limits != nil && svc.Deploy.Resources.Limits.NanoCPUs > 0 {
		c := uint32(svc.Deploy.Resources.Limits.NanoCPUs)
		if c < 1 {
			c = 1
		}
		cpus = c
	}

	// Memory: honor `mem_limit` or `deploy.resources.limits.memory`, default 4096 MiB.
	memMiB := uint64(4096)
	if svc.MemLimit > 0 {
		memMiB = uint64(svc.MemLimit) / (1024 * 1024)
		if memMiB < 256 {
			memMiB = 256
		}
	} else if svc.Deploy != nil && svc.Deploy.Resources.Limits != nil && svc.Deploy.Resources.Limits.MemoryBytes > 0 {
		memMiB = uint64(svc.Deploy.Resources.Limits.MemoryBytes) / (1024 * 1024)
		if memMiB < 256 {
			memMiB = 256
		}
	}

	profile := ""
	switch strings.ToLower(strings.TrimSpace(ext.Profile)) {
	case "":
	case "headless", "macos-headless":
		profile = "macos-headless"
	case "gui", "macos-gui":
		profile = "macos-gui"
	default:
		return ServicePlan{}, fmt.Errorf("invalid x-nai.profile %q (expected headless or gui)", ext.Profile)
	}

	var dispW, dispH *uint32
	if ext.Display != "" {
		w, h, err := parseDisplay(ext.Display)
		if err != nil {
			return ServicePlan{}, err
		}
		dispW, dispH = &w, &h
	}

	diskBackend := "overlay-bd"
	switch strings.ToLower(strings.TrimSpace(ext.DiskBackend)) {
	case "", "overlaybd", "overlay-bd", "obd":
		diskBackend = "overlay-bd"
	case "raw", "raw-apfs":
		diskBackend = "raw-apfs"
	default:
		return ServicePlan{}, fmt.Errorf("invalid x-nai.disk_backend %q", ext.DiskBackend)
	}

	// Ports -> nai PortMapping wire format
	ports := make([]PortMappingWire, 0, len(svc.Ports))
	for _, p := range svc.Ports {
		if p.Target == 0 {
			continue
		}
		hostIP := p.HostIP
		if hostIP == "" {
			hostIP = "127.0.0.1"
		}
		var hostPort uint16
		if p.Published != "" {
			parsed, err := strconv.ParseUint(p.Published, 10, 16)
			if err != nil {
				return ServicePlan{}, fmt.Errorf("invalid published port %q: %w", p.Published, err)
			}
			hostPort = uint16(parsed)
		}
		ports = append(ports, PortMappingWire{
			HostIP:    hostIP,
			HostPort:  hostPort,
			GuestPort: uint16(p.Target),
			GuestHost: "127.0.0.1",
			ViaAgent:  true,
		})
	}

	// Volumes -> nai MountSpec wire format (`bind` or named/anonymous `disk` volume resolved by nai-manager!)
	mounts := make([]map[string]any, 0, len(svc.Volumes))
	for idx, v := range svc.Volumes {
		if !strings.HasPrefix(v.Target, "/") {
			return ServicePlan{}, fmt.Errorf("volume target %q must be an absolute guest path", v.Target)
		}
		switch v.Type {
		case types.VolumeTypeBind:
			tag := sanitizeASCIIID(filepath.Base(v.Target), 36, fmt.Sprintf("%s:%s:%d", svcName, v.Target, idx))
			mounts = append(mounts, map[string]any{
				"type":       "bind",
				"tag":        tag,
				"host_path":  v.Source,
				"guest_path": v.Target,
				"read_only":  v.ReadOnly,
				"xattr":      "on",
				"copy_up":    false,
			})
		case types.VolumeTypeVolume, "":
			volName := v.Source
			if mapped, ok := volNameMap[volName]; ok {
				volName = mapped
			}
			mode := "direct"
			if v.ReadOnly {
				mode = "read-only"
			}
			idSeed := volName
			if idSeed == "" {
				idSeed = filepath.Base(v.Target)
			}
			id := sanitizeASCIIID(idSeed, 20, fmt.Sprintf("%s:%s:%d", svcName, v.Target, idx))
			mounts = append(mounts, map[string]any{
				"type":        "disk",
				"id":          id,
				"volume_name": volName, // "" = anonymous; non-empty = named (Plan A resolved by nai-manager!)
				"source_path": "",
				"guest_path":  v.Target,
				"mode":        mode,
				"copy_up":     !v.ReadOnly,
			})
		default:
			return ServicePlan{}, fmt.Errorf("unsupported volume mount type %q on target %q", v.Type, v.Target)
		}
	}

	// Build section -> BuildPlan
	var buildPlan *BuildPlan
	if svc.Build != nil {
		b := svc.Build
		argsMap := make(map[string]string, len(b.Args))
		for k, ptr := range b.Args {
			if ptr != nil {
				argsMap[k] = *ptr
			}
		}
		secretsMap := make(map[string]string)
		for _, secRef := range b.Secrets {
			secDef, ok := proj.Secrets[secRef.Source]
			if !ok {
				return ServicePlan{}, fmt.Errorf("build secret %q not declared in top-level secrets", secRef.Source)
			}
			var secBytes []byte
			if secDef.File != "" {
				data, err := os.ReadFile(secDef.File)
				if err != nil {
					return ServicePlan{}, fmt.Errorf("read secret %q file %q: %w", secRef.Source, secDef.File, err)
				}
				secBytes = data
			} else if secDef.Environment != "" {
				secBytes = []byte(os.Getenv(secDef.Environment))
			}
			id := secRef.Target
			if id == "" {
				id = secRef.Source
			}
			secretsMap[id] = base64.StdEncoding.EncodeToString(secBytes)
		}
		cCopy := cpus
		mCopy := memMiB
		buildPlan = &BuildPlan{
			ServiceName:      svcName,
			Tag:              imageName,
			ContextDir:       b.Context,
			Dockerfile:       b.Dockerfile,
			DockerfileInline: b.DockerfileInline,
			BuildArgs:        argsMap,
			Target:           b.Target,
			NoCache:          b.NoCache,
			Pull:             b.Pull,
			Secrets:          secretsMap,
			Cpus:             &cCopy,
			MemoryMiB:        &mCopy,
		}
	}

	deps := make([]string, 0, len(svc.DependsOn))
	for dep := range svc.DependsOn {
		deps = append(deps, dep)
	}
	sort.Strings(deps)

	pullLazy := true
	if ext.PullLazy != nil {
		pullLazy = *ext.PullLazy
	}

	envMap := make(map[string]string, len(svc.Environment))
	for k, ptr := range svc.Environment {
		if ptr != nil {
			envMap[k] = *ptr
		} else if val, ok := os.LookupEnv(k); ok {
			envMap[k] = val
		}
	}

	labels := make(map[string]string, len(svc.Labels)+3)
	for k, v := range svc.Labels {
		labels[k] = v
	}
	labels[LabelComposeProject] = projectName
	labels[LabelComposeService] = svcName

	sp := ServicePlan{
		ExplicitCPUs:   svc.CPUS > 0 || (svc.Deploy != nil && svc.Deploy.Resources.Limits != nil && svc.Deploy.Resources.Limits.NanoCPUs > 0),
		ExplicitMemory: svc.MemLimit > 0 || (svc.Deploy != nil && svc.Deploy.Resources.Limits != nil && svc.Deploy.Resources.Limits.MemoryBytes > 0),
		Name:           svcName,
		VmID:           vmID,
		Image:          imageName,
		Snapshot:       ext.Snapshot,
		PullLazy:       pullLazy,
		Build:          buildPlan,
		DependsOn:      deps,
		Cpus:           cpus,
		MemoryMiB:      memMiB,
		Profile:        profile,
		DisplayW:       dispW,
		DisplayH:       dispH,
		HiDPI:          ext.HiDPI,
		DiskBackend:    diskBackend,
		Firmware:       ext.Firmware,
		Kernel:         ext.Kernel,
		BootArgs:       ext.BootArgs,
		Camera:         ext.Camera,
		CameraLabel:    ext.CameraLabel,
		MountSlots:     ext.MountSlots,
		Mounts:         mounts,
		Ports:          ports,
		Environment:    envMap,
		WorkingDir:     svc.WorkingDir,
		User:           svc.User,
		Entrypoint:     []string(svc.Entrypoint),
		Command:        []string(svc.Command),
		Labels:         labels,
	}
	sp.ConfigHash = computeServiceConfigHash(sp)
	sp.Labels[LabelComposeConfigHash] = sp.ConfigHash
	return sp, nil
}

func computeServiceConfigHash(sp ServicePlan) string {
	// Exclude ConfigHash itself & Labels[config-hash] for determinism.
	clone := sp
	clone.ConfigHash = ""
	clone.Labels = make(map[string]string, len(sp.Labels))
	for k, v := range sp.Labels {
		if k != LabelComposeConfigHash {
			clone.Labels[k] = v
		}
	}
	raw, _ := json.Marshal(clone)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

func topoSortServices(services map[string]ServicePlan) ([]string, error) {
	names := make([]string, 0, len(services))
	for k := range services {
		names = append(names, k)
	}
	sort.Strings(names)

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(services))
	order := make([]string, 0, len(services))

	var dfs func(n string) error
	dfs = func(n string) error {
		switch state[n] {
		case visiting:
			return fmt.Errorf("cyclic depends_on detected involving service %q", n)
		case visited:
			return nil
		}
		state[n] = visiting
		for _, dep := range services[n].DependsOn {
			if _, exists := services[dep]; exists {
				if err := dfs(dep); err != nil {
					return err
				}
			}
		}
		state[n] = visited
		order = append(order, n)
		return nil
	}
	for _, n := range names {
		if err := dfs(n); err != nil {
			return nil, err
		}
	}
	return order, nil
}

var defaultDockerfileNames = []string{
	"Dockerfile.nai",
	"nai.Dockerfile",
	"Containerfile",
	"Dockerfile",
}

// resolveDefaultDockerfile returns the first matching build file inside `contextDir`
// following nai's precedence: `Dockerfile.nai` -> `nai.Dockerfile` -> `Containerfile` -> `Dockerfile`.
func resolveDefaultDockerfile(contextDir string) string {
	for _, name := range defaultDockerfileNames {
		p := filepath.Join(contextDir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return name
		}
	}
	return "Dockerfile"
}

func computeBuildOrder(services map[string]ServicePlan, startOrder []string) []string {
	// Start from `startOrder` (already respects `depends_on`) and also ensure that if service B's
	// Dockerfile references service A's built image in `FROM`, A builds before B!
	imageProducers := make(map[string]string)
	for name, sp := range services {
		if sp.Build != nil && sp.Build.Tag != "" {
			imageProducers[sp.Build.Tag] = name
		}
	}
	extraDeps := make(map[string][]string)
	for name, sp := range services {
		if sp.Build == nil {
			continue
		}
		dfText := sp.Build.DockerfileInline
		if dfText == "" && sp.Build.ContextDir != "" {
			dfRel := sp.Build.Dockerfile
			if dfRel == "" {
				dfRel = resolveDefaultDockerfile(sp.Build.ContextDir)
			}
			dfPath := dfRel
			if !filepath.IsAbs(dfPath) {
				dfPath = filepath.Join(sp.Build.ContextDir, dfRel)
			}
			if raw, err := os.ReadFile(dfPath); err == nil {
				dfText = string(raw)
			}
		}
		for _, line := range strings.Split(dfText, "\n") {
			trimmed := strings.TrimSpace(line)
			if len(trimmed) >= 5 && strings.EqualFold(trimmed[:5], "FROM ") {
				fields := strings.Fields(trimmed[5:])
				for _, f := range fields {
					if strings.HasPrefix(f, "--") {
						continue
					}
					if prod, ok := imageProducers[f]; ok && prod != name {
						extraDeps[name] = append(extraDeps[name], prod)
					}
					break
				}
			}
		}
	}

	visited := make(map[string]bool)
	var out []string
	var visit func(n string)
	visit = func(n string) {
		if visited[n] {
			return
		}
		visited[n] = true
		for _, dep := range extraDeps[n] {
			visit(dep)
		}
		if services[n].Build != nil {
			out = append(out, n)
		}
	}
	for _, n := range startOrder {
		visit(n)
	}
	return out
}

// Apply the same user overrides to image launches and explicit snapshot forks.
func (sp ServicePlan) applyHardware(req map[string]any) {
	if sp.Profile != "" {
		req["display"] = sp.Profile == "macos-gui"
	}
	if sp.DisplayW != nil && sp.DisplayH != nil {
		req["display_size"] = []uint32{*sp.DisplayW, *sp.DisplayH}
	}
	if sp.HiDPI {
		req["hidpi"] = true
	}
}

func (sp ServicePlan) createRequest(dataDir string) map[string]any {
	runDir := filepath.Join(dataDir, "run", sp.VmID)
	machine := map[string]any{}
	if sp.Kernel != "" {
		machine["kernel_path"] = sp.Kernel
	}
	if sp.Firmware != "" {
		machine["firmware_path"] = sp.Firmware
	}
	if sp.BootArgs != "" {
		machine["boot_args"] = sp.BootArgs
	}

	cfg := map[string]any{
		"vm_id":               sp.VmID,
		"name":                sp.VmID,
		"machine":             machine,
		"cpus":                sp.Cpus,
		"memory_mib":          sp.MemoryMiB,
		"disk_backend":        sp.DiskBackend,
		"root_disk":           filepath.Join(runDir, "root.raw"),
		"overlaybd_upper_dir": filepath.Join(runDir, "root-upper"),
		"image_id":            sp.Image,
		"network_mode":        map[string]any{"kind": "dynamic-proxy"},
		"serial_log":          filepath.Join(runDir, "serial.log"),
		"control_sock":        filepath.Join(runDir, fmt.Sprintf("vm-%s.ctrl.sock", sp.VmID)),
		"dial_sock":           filepath.Join(runDir, fmt.Sprintf("vm-%s.dial.sock", sp.VmID)),
		"mounts":              sp.Mounts,
		"reserved_fs_slots":   sp.MountSlots,
		"ports":               sp.Ports,
		"labels":              sp.Labels,
	}
	if sp.Camera != "" {
		cfg["camera"] = sp.Camera
	}
	if sp.CameraLabel != "" {
		cfg["camera_label"] = sp.CameraLabel
	}
	req := map[string]any{"config": cfg, "explicit_cpus": sp.ExplicitCPUs, "explicit_memory": sp.ExplicitMemory}
	sp.applyHardware(req)
	return req
}

func normalizeComposeName(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-_")
}

func parseDisplay(spec string) (uint32, uint32, error) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(spec)), "x")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid x-nai.display %q (expected WxH, e.g. 1920x1080)", spec)
	}
	w, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil || w == 0 {
		return 0, 0, fmt.Errorf("invalid display width in %q", spec)
	}
	h, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || h == 0 {
		return 0, 0, fmt.Errorf("invalid display height in %q", spec)
	}
	return uint32(w), uint32(h), nil
}

// ParseByteSize parses human-readable disk sizes (`20G`, `512M`, `1TB`, or raw bytes).
func ParseByteSize(raw string) (uint64, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	mult := uint64(1)
	for _, unit := range []struct {
		suffix string
		factor uint64
	}{
		{"TIB", 1024 * 1024 * 1024 * 1024},
		{"TB", 1024 * 1024 * 1024 * 1024},
		{"T", 1024 * 1024 * 1024 * 1024},
		{"GIB", 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"G", 1024 * 1024 * 1024},
		{"MIB", 1024 * 1024},
		{"MB", 1024 * 1024},
		{"M", 1024 * 1024},
		{"KIB", 1024},
		{"KB", 1024},
		{"K", 1024},
		{"B", 1},
	} {
		if strings.HasSuffix(s, unit.suffix) {
			s = strings.TrimSpace(strings.TrimSuffix(s, unit.suffix))
			mult = unit.factor
			break
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %w", raw, err)
	}
	return n * mult, nil
}

func sanitizeASCIIID(raw string, maxLen int, seed string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
			lastDash = (r == '-')
		} else if !lastDash && b.Len() > 0 {
			b.WriteRune('-')
			lastDash = true
		}
	}
	out := strings.TrimRight(b.String(), "-")
	if out == "" {
		sum := sha256.Sum256([]byte(seed))
		out = "mnt-" + hex.EncodeToString(sum[:4])
	}
	if len(out) > maxLen {
		sum := sha256.Sum256([]byte(seed))
		suffix := "-" + hex.EncodeToString(sum[:3])
		prefixLen := maxLen - len(suffix)
		if prefixLen < 1 {
			prefixLen = 1
		}
		prefix := strings.TrimRight(out[:prefixLen], "-")
		if prefix == "" {
			prefix = "m"
		}
		out = prefix + suffix
	}
	return out
}
