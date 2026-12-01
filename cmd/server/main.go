// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	mgdns "masterdnsvpn-go"
	"masterdnsvpn-go/internal/config"
	"masterdnsvpn-go/internal/logger"
	"masterdnsvpn-go/internal/runtimepath"
	"masterdnsvpn-go/internal/version"
)

func waitForExitInput() {
	_, _ = fmt.Fprint(os.Stderr, "Press Enter to exit...")
	reader := bufio.NewReader(os.Stdin)
	_, _ = reader.ReadString('\n')
}

func main() {
	configPath := flag.String("config", "server_config.toml", "Path to server configuration file")
	flag.StringVar(configPath, "c", "server_config.toml", "Alias for -config")
	jsonPath := flag.String("json", "", "Path to server JSON configuration file")
	jsonPathShort := flag.String("j", "", "Alias for -json")
	jsonBase64 := flag.String("json_base64", "", "Load server JSON configuration from base64")
	jsonBase64Alias := flag.String("json-base64", "", "Alias for -json_base64")
	logPath := flag.String("log", "", "Path to log file (optional)")
	flag.StringVar(logPath, "l", "", "Alias for -log")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	flag.BoolVar(versionFlag, "v", false, "Alias for -version")
	genServerKeyFlag := flag.Bool("gen-server-key", false, "Print a new SERVER_PRIVATE_KEY and the SERVER_PUBLIC_KEY for the devices, then exit")
	nowaitFlag := flag.Bool("nowait", false, "Do not wait for input on exit (useful for scripting)")
	configFlags, err := config.NewServerConfigFlagBinder(flag.CommandLine)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Server flag setup failed: %v\n", err)
		os.Exit(2)
	}
	flag.Parse()

	if *versionFlag {
		fmt.Printf("MasterDnsVPN Server Version: %s\n", version.GetVersion())
		return
	}

	if *genServerKeyFlag {
		private, public, err := mgdns.GenerateServerKey()
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "Key generation failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("SERVER_PRIVATE_KEY = %q   # server_config.toml, keep it secret\nSERVER_PUBLIC_KEY  = %q   # client_config.toml, next to the device credential\n", private, public)
		return
	}

	effectiveJSONPath := *jsonPath
	if effectiveJSONPath == "" {
		effectiveJSONPath = *jsonPathShort
	}
	effectiveJSONBase64 := *jsonBase64
	if effectiveJSONBase64 == "" {
		effectiveJSONBase64 = *jsonBase64Alias
	}
	if effectiveJSONPath != "" && effectiveJSONBase64 != "" {
		_, _ = fmt.Fprintln(os.Stderr, "Server startup failed: only one of -json and -json_base64 can be used")
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}

	resolvedConfigPath := runtimepath.Resolve(*configPath)
	overrides := configFlags.Overrides()

	var cfg config.ServerConfig
	switch {
	case effectiveJSONBase64 != "":
		cfg, err = config.LoadServerConfigFromJSONBase64WithOverrides(effectiveJSONBase64, overrides)
		resolvedConfigPath = cfg.ConfigPath
	case effectiveJSONPath != "":
		resolvedConfigPath = runtimepath.Resolve(effectiveJSONPath)
		cfg, err = config.LoadServerConfigWithOverrides(resolvedConfigPath, overrides)
	default:
		cfg, err = config.LoadServerConfigWithOverrides(resolvedConfigPath, overrides)
	}
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Server startup failed: %v\n", err)
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}

	var log *logger.Logger
	if *logPath != "" {
		log = logger.NewWithFile("MasterDnsVPN Server", cfg.LogLevel, *logPath)
	} else {
		log = logger.New("MasterDnsVPN Server", cfg.LogLevel)
	}

	log.Infof("============================================================")
	log.Infof("<cyan>GitHub:</cyan> <yellow>https://github.com/masterking32/MasterDnsVPN</yellow>")
	log.Infof("<cyan>Telegram:</cyan> <yellow>@MasterDnsVPN</yellow>")
	log.Infof("<cyan>Build Version:</cyan> <yellow>%s</yellow>", version.GetVersion())
	log.Infof("============================================================")

	log.Infof("\U0001F680 <magenta>MasterDnsVPN Server starting ...</magenta>")

	credential, err := mgdns.ParseCredential(cfg.DeviceCredential)
	if err != nil {
		log.Errorf("\u274C <red>Device Credential Setup Failed</red> <magenta>|</magenta> <cyan>%v</cyan>", err)
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}
	index, err := mgdns.NewCredentialIndex(credential)
	if err != nil {
		log.Errorf("Device credential index setup failed: %v", err)
		os.Exit(1)
	}
	srv := mgdns.NewServerFromConfig(cfg, log)
	if err := srv.SetServerKey(cfg.ServerPrivateKey); err != nil {
		log.Errorf("❌ <red>Server Key Setup Failed</red> <magenta>|</magenta> <cyan>SERVER_PRIVATE_KEY must be 64 hex or 43 base64url characters (run with -gen-server-key to make one)</cyan>")
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}
	srv.SetCredentialIndex(index)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Infof("\U0001F680 <green>Server Configuration Loaded</green>")
	if len(cfg.Domain) > 0 {
		log.Infof(
			"\U0001F310 <green>Allowed Domains: <cyan>%s</cyan>, Min Label:<cyan>%d</cyan></green>",
			strings.Join(cfg.Domain, ", "),
			cfg.MinVPNLabelLength,
		)
	} else {
		log.Errorf("\u26A0\uFE0F <yellow>No Allowed Domains Configured!</yellow>")
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}

	log.Infof("Device credential: %s (ChaCha20-Poly1305)", credential.ID())
	log.Debugf("\u25B6\uFE0F <green>Starting UDP Server...</green>")

	if err := srv.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Errorf("\U0001F4A5 <red>Server Stopped Unexpectedly, <cyan>%v</cyan></red>", err)
		os.Exit(1)
	}

	log.Infof("\U0001F6D1 <yellow>Server Stopped</yellow>")
}
