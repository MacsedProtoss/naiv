package compose

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/compose-spec/compose-go/v2/cli"
	"github.com/compose-spec/compose-go/v2/types"
)

// LoadOptions mirrors standard `docker compose` global project options.
type LoadOptions struct {
	ConfigPaths []string
	ProjectDir  string
	ProjectName string
	EnvFiles    []string
	Profiles    []string
	WarnWriter  io.Writer
}

// ServiceNaiExt holds macOS VM-specific options declared under `services.<svc>.x-nai`.
type ServiceNaiExt struct {
	Profile     string `json:"profile,omitempty"`      // "headless" (default) | "gui"
	Display     string `json:"display,omitempty"`      // e.g. "1920x1080"
	HiDPI       bool   `json:"hidpi,omitempty"`
	Camera      string `json:"camera,omitempty"`
	CameraLabel string `json:"camera_label,omitempty"`
	Snapshot    string `json:"snapshot,omitempty"`     // COW fork from snapshot instead of cold boot
	MountSlots  uint8  `json:"mount_slots,omitempty"`
	BootArgs    string `json:"boot_args,omitempty"`
	DiskBackend string `json:"disk_backend,omitempty"` // "overlaybd" (default) | "raw"
	Firmware    string `json:"firmware,omitempty"`
	Kernel      string `json:"kernel,omitempty"`
	PullLazy    *bool  `json:"pull_lazy,omitempty"`
}

// VolumeNaiExt holds nai volume options declared under `volumes.<vol>.x-nai`.
type VolumeNaiExt struct {
	Format string `json:"format,omitempty"` // "dir" (default) | "raw" | "obd"
	Size   string `json:"size,omitempty"`   // e.g. "20G" (infers "raw" if format omitted)
	Mode   string `json:"mode,omitempty"`   // "shared"|"ro" for dir; "exclusive"|"ro" for raw|obd
	Path   string `json:"path,omitempty"`
}

// LoadedProject wraps the official `compose-go/v2` Project together with decoded `x-nai` extensions.
type LoadedProject struct {
	Project     *types.Project
	ServiceExts map[string]ServiceNaiExt
	VolumeExts  map[string]VolumeNaiExt
	Warnings    []string
}

// LoadProject loads, merges, interpolates (.env + OS env), and validates a Compose project using
// Docker's official `github.com/compose-spec/compose-go/v2` loader (zero hand-written YAML parsing).
func LoadProject(ctx context.Context, opts LoadOptions) (*LoadedProject, error) {
	var cliOpts []cli.ProjectOptionsFn
	if opts.ProjectDir != "" {
		absDir, err := filepath.Abs(opts.ProjectDir)
		if err != nil {
			return nil, fmt.Errorf("resolve project directory %q: %w", opts.ProjectDir, err)
		}
		cliOpts = append(cliOpts, cli.WithWorkingDirectory(absDir))
	}
	if opts.ProjectName != "" {
		cliOpts = append(cliOpts, cli.WithName(opts.ProjectName))
	}
	cliOpts = append(cliOpts,
		cli.WithOsEnv,
		cli.WithDefaultConfigPath,
		cli.WithEnvFiles(opts.EnvFiles...),
		cli.WithDotEnv,
		cli.WithInterpolation(true),
		cli.WithResolvedPaths(true),
		// Allow snapshot-only services (`x-nai.snapshot`) without dummy `image:`/`build:`;
		// BuildPlanFromLoaded enforces `image || build || x-nai.snapshot`.
		cli.WithConsistency(false),
	)
	if len(opts.Profiles) > 0 {
		cliOpts = append(cliOpts, cli.WithProfiles(opts.Profiles))
	}

	projOpts, err := cli.NewProjectOptions(opts.ConfigPaths, cliOpts...)
	if err != nil {
		return nil, fmt.Errorf("configure compose project: %w", err)
	}
	project, err := projOpts.LoadProject(ctx)
	if err != nil {
		return nil, fmt.Errorf("load compose project: %w", err)
	}

	lp := &LoadedProject{
		Project:     project,
		ServiceExts: make(map[string]ServiceNaiExt, len(project.Services)),
		VolumeExts:  make(map[string]VolumeNaiExt, len(project.Volumes)),
	}

	// Warn (without failing) when custom networks are declared, since `nai network` is not yet implemented.
	hasCustomNet := false
	for name := range project.Networks {
		if name != "default" {
			hasCustomNet = true
			break
		}
	}
	if !hasCustomNet {
		for _, svc := range project.Services {
			for netName := range svc.Networks {
				if netName != "default" {
					hasCustomNet = true
					break
				}
			}
		}
	}
	if hasCustomNet {
		lp.Warnings = append(lp.Warnings, "networks are not yet supported by nai and will be ignored")
	}

	for name, svc := range project.Services {
		ext, err := decodeExtension[ServiceNaiExt](svc.Extensions, "x-nai")
		if err != nil {
			return nil, fmt.Errorf("service %q x-nai: %w", name, err)
		}
		lp.ServiceExts[name] = ext
	}

	for name, vol := range project.Volumes {
		ext, err := decodeExtension[VolumeNaiExt](vol.Extensions, "x-nai")
		if err != nil {
			return nil, fmt.Errorf("volume %q x-nai: %w", name, err)
		}
		lp.VolumeExts[name] = ext
	}

	warnOut := opts.WarnWriter
	if warnOut == nil {
		warnOut = os.Stderr
	}
	for _, w := range lp.Warnings {
		_, _ = fmt.Fprintf(warnOut, "warning: %s\n", w)
	}

	return lp, nil
}

func decodeExtension[T any](exts types.Extensions, key string) (T, error) {
	var out T
	raw, ok := exts[key]
	if !ok || raw == nil {
		return out, nil
	}
	// Extensions from compose-go may contain map[any]any from YAML; normalize to JSON-safe types.
	normalized := normalizeJSONValue(raw)
	data, err := json.Marshal(normalized)
	if err != nil {
		return out, fmt.Errorf("marshal %s: %w", key, err)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, fmt.Errorf("decode %s: %w", key, err)
	}
	return out, nil
}

func normalizeJSONValue(v any) any {
	switch x := v.(type) {
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, val := range x {
			m[fmt.Sprint(k)] = normalizeJSONValue(val)
		}
		return m
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, val := range x {
			m[k] = normalizeJSONValue(val)
		}
		return m
	case []any:
		arr := make([]any, len(x))
		for i, val := range x {
			arr[i] = normalizeJSONValue(val)
		}
		return arr
	default:
		return v
	}
}
