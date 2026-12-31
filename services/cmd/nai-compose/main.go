package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/nai-virt/naiv/services/compose"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `nai-compose runs Docker Compose services in Darwin microVMs on Apple Silicon.

Usage:
  naiv compose [GLOBAL OPTIONS] <COMMAND> [ARGS...]

Global Options:
  -f, --file <PATH>            Compose configuration file (repeatable)
  -p, --project-name <NAME>    Specify an alternate project name
  --project-directory <DIR>    Specify an alternate working directory
  --env-file <PATH>            Specify an alternate environment file (repeatable)
  --profile <NAME>             Specify a profile to enable (repeatable)
  --data-dir <DIR>             Override naiv data directory (env: NAI_DATA_DIR)
  --socket <PATH>              Override nai.sock path (env: NAI_SOCKET)
  --endpoint <URL>             Remote nai-gateway HTTP endpoint (env: NAI_ENDPOINT)
  --token <TOKEN>              API bearer token for remote endpoint (env: NAI_API_TOKEN)

Commands:
  config    Render the merged and variable-interpolated compose configuration
  build     Build or rebuild service images via naiv build
  up        Create and start services (volumes, builds, VMs in depends_on order)
  down      Stop and remove project VMs (pass -v to also remove volumes)
  ps        List VMs belonging to this compose project
  start     Start existing stopped project VMs
  stop      Stop running project VMs
  restart   Restart project VMs
  logs      Fetch or follow serial console logs from project VMs
`)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, rawArgs []string) error {
	var files, envFiles, profiles multiStringFlag
	var projectName, projectDir, dataDir, socket, endpoint, token string

	global := flag.NewFlagSet("nai-compose", flag.ContinueOnError)
	global.SetOutput(os.Stderr)
	global.Usage = printUsage
	global.Var(&files, "f", "Compose file")
	global.Var(&files, "file", "Compose file")
	global.StringVar(&projectName, "p", "", "Project name")
	global.StringVar(&projectName, "project-name", "", "Project name")
	global.StringVar(&projectDir, "project-directory", "", "Project directory")
	global.Var(&envFiles, "env-file", "Environment file")
	global.Var(&profiles, "profile", "Profile")
	global.StringVar(&dataDir, "data-dir", "", "Data dir")
	global.StringVar(&socket, "socket", "", "Socket path")
	global.StringVar(&endpoint, "endpoint", "", "Remote endpoint")
	global.StringVar(&token, "token", "", "API token")

	if err := global.Parse(rawArgs); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	rest := global.Args()
	if len(rest) == 0 {
		printUsage()
		return fmt.Errorf("missing subcommand")
	}

	subcmd := rest[0]
	subArgs := rest[1:]
	if subcmd == "help" || subcmd == "-h" || subcmd == "--help" {
		printUsage()
		return nil
	}

	client, err := compose.NewClient(compose.ClientConfig{
		DataDir:  dataDir,
		Socket:   socket,
		Endpoint: endpoint,
		Token:    token,
	})
	if err != nil {
		return err
	}
	eng := compose.NewEngine(client, os.Stdout, os.Stderr)

	load := func(selected []string) (*compose.LoadedProject, *compose.Plan, error) {
		lp, err := compose.LoadProject(ctx, compose.LoadOptions{
			ConfigPaths: files,
			ProjectDir:  projectDir,
			ProjectName: projectName,
			EnvFiles:    envFiles,
			Profiles:    profiles,
			WarnWriter:  os.Stderr,
		})
		if err != nil {
			return nil, nil, err
		}
		plan, err := compose.BuildPlanFromLoaded(lp, client.DataDir(), selected)
		if err != nil {
			return nil, nil, err
		}
		return lp, plan, nil
	}

	switch subcmd {
	case "config":
		fs := flag.NewFlagSet("config", flag.ContinueOnError)
		defaultFmt := "yaml"
		if strings.EqualFold(os.Getenv("NAI_OUTPUT"), "json") {
			defaultFmt = "json"
		}
		format := fs.String("format", defaultFmt, "Output format: yaml or json")
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		lp, _, err := load(fs.Args())
		if err != nil {
			return err
		}
		return eng.Config(lp, *format)

	case "build":
		fs := flag.NewFlagSet("build", flag.ContinueOnError)
		noCache := fs.Bool("no-cache", false, "Do not use build cache")
		pull := fs.Bool("pull", false, "Always pull newer base images")
		squash := fs.Bool("squash", false, "Squash built delta layers")
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		_, plan, err := load(fs.Args())
		if err != nil {
			return err
		}
		return eng.Build(ctx, plan, compose.BuildOptions{
			NoCache: *noCache,
			Pull:    *pull,
			Squash:  *squash,
		})

	case "up":
		fs := flag.NewFlagSet("up", flag.ContinueOnError)
		detach := fs.Bool("d", false, "Detached mode: run VMs in the background")
		detachLong := fs.Bool("detach", false, "Detached mode: run VMs in the background")
		build := fs.Bool("build", false, "Build images before starting services")
		noBuild := fs.Bool("no-build", false, "Don't build an image even if missing")
		forceRecreate := fs.Bool("force-recreate", false, "Recreate VMs even if config hasn't changed")
		pull := fs.String("pull", "missing", "Pull policy: missing|always|never")
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		_, plan, err := load(fs.Args())
		if err != nil {
			return err
		}
		return eng.Up(ctx, plan, compose.UpOptions{
			Detach:        *detach || *detachLong,
			Build:         *build,
			NoBuild:       *noBuild,
			ForceRecreate: *forceRecreate,
			PullPolicy:    *pull,
		})

	case "down":
		fs := flag.NewFlagSet("down", flag.ContinueOnError)
		rmVol := fs.Bool("v", false, "Remove named project volumes and anonymous volumes")
		rmVolLong := fs.Bool("volumes", false, "Remove named project volumes and anonymous volumes")
		rmOrphans := fs.Bool("remove-orphans", false, "Remove VMs for services not defined in the Compose file")
		timeout := fs.Int("t", 15, "Shutdown timeout in seconds")
		timeoutLong := fs.Int("timeout", 15, "Shutdown timeout in seconds")
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		t := *timeout
		if *timeoutLong != 15 {
			t = *timeoutLong
		}
		_, plan, err := load(nil)
		if err != nil {
			return err
		}
		return eng.Down(ctx, plan, compose.DownOptions{
			RemoveVolumes: *rmVol || *rmVolLong,
			RemoveOrphans: *rmOrphans,
			TimeoutSecs:   t,
		})

	case "ps":
		fs := flag.NewFlagSet("ps", flag.ContinueOnError)
		all := fs.Bool("a", false, "Show all stopped VMs")
		allLong := fs.Bool("all", false, "Show all stopped VMs")
		quiet := fs.Bool("q", os.Getenv("NAI_QUIET") == "1", "Only display VM IDs")
		quietLong := fs.Bool("quiet", os.Getenv("NAI_QUIET") == "1", "Only display VM IDs")
		defaultFmt := "table"
		if strings.EqualFold(os.Getenv("NAI_OUTPUT"), "json") {
			defaultFmt = "json"
		}
		format := fs.String("format", defaultFmt, "Output format: table or json")
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		_, plan, err := load(fs.Args())
		if err != nil {
			return err
		}
		return eng.Ps(ctx, plan, *all || *allLong, *quiet || *quietLong, strings.EqualFold(*format, "json"))

	case "start":
		fs := flag.NewFlagSet("start", flag.ContinueOnError)
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		_, plan, err := load(fs.Args())
		if err != nil {
			return err
		}
		return eng.Start(ctx, plan)

	case "stop":
		fs := flag.NewFlagSet("stop", flag.ContinueOnError)
		timeout := fs.Int("t", 15, "Shutdown timeout in seconds")
		timeoutLong := fs.Int("timeout", 15, "Shutdown timeout in seconds")
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		t := *timeout
		if *timeoutLong != 15 {
			t = *timeoutLong
		}
		_, plan, err := load(fs.Args())
		if err != nil {
			return err
		}
		return eng.Stop(ctx, plan, t)

	case "restart":
		fs := flag.NewFlagSet("restart", flag.ContinueOnError)
		timeout := fs.Int("t", 15, "Shutdown timeout in seconds")
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		_, plan, err := load(fs.Args())
		if err != nil {
			return err
		}
		return eng.Restart(ctx, plan, *timeout)

	case "logs":
		fs := flag.NewFlagSet("logs", flag.ContinueOnError)
		follow := fs.Bool("f", false, "Follow log output")
		followLong := fs.Bool("follow", false, "Follow log output")
		tail := fs.Int("tail", 100, "Number of lines to show from the end of logs")
		if err := parseFlexibleFlags(fs, subArgs); err != nil {
			return err
		}
		_, plan, err := load(fs.Args())
		if err != nil {
			return err
		}
		return eng.Logs(ctx, plan, *follow || *followLong, *tail)

	default:
		printUsage()
		return fmt.Errorf("unknown compose subcommand %q", subcmd)
	}
}

type boolFlag interface {
	IsBoolFlag() bool
}

// parseFlexibleFlags reorders flags appearing after positional arguments (e.g., `up web -d`)
// before invoking `fs.Parse`, matching Docker Compose CLI ergonomics while honoring `--`.
func parseFlexibleFlags(fs *flag.FlagSet, args []string) error {
	var flags, positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if f := fs.Lookup(name); f != nil {
					if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
						continue
					}
					if i+1 < len(args) {
						i++
						flags = append(flags, args[i])
					}
				}
			}
		} else {
			positionals = append(positionals, arg)
		}
	}
	reordered := append(flags, positionals...)
	return fs.Parse(reordered)
}
