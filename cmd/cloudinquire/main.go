package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/buildinfo"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/mcpserver"
	"github.com/SamuelSupe/cloudinquire/internal/probe"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	_ "github.com/SamuelSupe/cloudinquire/internal/providers"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cloudinquire <command> [options]; run cloudinquire help")
	}
	switch args[0] {
	case "help", "--help", "-h":
		return printCLIHelp(os.Stdout, args[1:])
	case "profiles", "schema", "explain", "query", "native-read":
		return runReadCLI(context.Background(), args[0], args[1:], os.Stdin, os.Stdout, os.Stderr, openCloudOperations)
	case "version", "--version", "-version":
		return showVersion(args[1:])
	case "init":
		return initConfig(args[1:], os.Stdin, os.Stdout)
	case "configure":
		return configure(args[1:], os.Stdin, os.Stdout)
	case "doctor":
		return doctor(args[1:], os.Stdout)
	case "client-config":
		return clientConfig(args[1:], os.Stdout)
	case "serve":
		return serve(args[1:])
	case "validate-config":
		return validateConfig(args[1:])
	case "probe-profile":
		return probeProfile(args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func showVersion(args []string) error {
	flags := flag.NewFlagSet("version", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "print build information as JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: cloudinquire version [--json]")
	}
	info := buildinfo.Current()
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(info)
	}
	fmt.Printf("cloudinquire %s (%s/%s, %s, commit %s, built %s)\n", info.Version, info.OS, info.Arch, info.GoVersion, info.Commit, info.BuildTime)
	return nil
}

func probeProfile(args []string) error {
	flags := flag.NewFlagSet("probe-profile", flag.ContinueOnError)
	configPath := flags.String("config", "", "configuration file path")
	profileName := flags.String("profile", "", "one configured profile name")
	all := flags.Bool("all", false, "probe all enabled profiles")
	timeout := flags.Duration("timeout", 30*time.Second, "total probe timeout")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("probe-profile does not accept positional arguments")
	}
	if err := validateConfigFlag(flags, *configPath); err != nil {
		return err
	}
	if (strings.TrimSpace(*profileName) == "") == !*all {
		return errors.New("provide exactly one of --profile or --all")
	}
	if *timeout <= 0 || *timeout > 2*time.Minute {
		return errors.New("--timeout must be greater than zero and no more than 2m")
	}
	cfg, err := load(*configPath)
	if err != nil {
		return err
	}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		return err
	}
	profiles := registry.Profiles()
	if !*all {
		profiles = []string{strings.TrimSpace(*profileName)}
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	queryEngine := engine.New(registry, cfg.Limits)
	queryEngine.SetAuditSink(engine.NewSlogAuditSink(logger))
	runner := probe.NewRunner(registry, queryEngine)
	runner.SetConcurrency(cfg.Limits.Concurrency)
	runner.SetMaxPageSize(cfg.Limits.MaxPageSize)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	report, err := runner.Run(ctx, profiles)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return err
	}
	if report.Status != probe.StatusReady {
		return fmt.Errorf("profile probe completed with status %s", report.Status)
	}
	return nil
}

func serve(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	transport := flags.String("transport", "stdio", "stdio or http")
	configPath := flags.String("config", "", "configuration file path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("serve does not accept positional arguments")
	}
	if err := validateConfigFlag(flags, *configPath); err != nil {
		return err
	}
	cfg, err := load(*configPath)
	if err != nil {
		return err
	}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	server := mcpserver.New(cfg, registry, logger)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch *transport {
	case "stdio":
		return server.RunStdio(ctx)
	case "http":
		return server.RunHTTP(ctx)
	default:
		return fmt.Errorf("transport must be stdio or http")
	}
}

func validateConfig(args []string) error {
	flags := flag.NewFlagSet("validate-config", flag.ContinueOnError)
	configPath := flags.String("config", "", "configuration file path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("validate-config does not accept positional arguments")
	}
	if err := validateConfigFlag(flags, *configPath); err != nil {
		return err
	}
	cfg, err := load(*configPath)
	if err != nil {
		return err
	}
	if _, err := provider.FromConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("configuration valid: %d enabled profile(s)\n", len(cfg.ProfileNames()))
	return nil
}

func validateConfigFlag(flags *flag.FlagSet, value string) error {
	set := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			set = true
		}
	})
	if set && strings.TrimSpace(value) == "" {
		return errors.New("--config path is empty")
	}
	return nil
}

func load(path string) (config.Config, error) {
	if path != "" {
		return config.LoadRequired(path)
	}
	defaultPath, err := config.DefaultPath()
	if err != nil {
		return config.Config{}, err
	}
	return config.Load(defaultPath)
}
