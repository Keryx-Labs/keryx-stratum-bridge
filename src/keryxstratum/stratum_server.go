package keryxstratum

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/mattn/go-isatty"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/keryx-labs/keryx-stratum-bridge/src/gostratum"
	"github.com/mattn/go-colorable"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const version = "v1.1.0"
const minBlockWaitTime = 500 * time.Millisecond

type BridgeConfig struct {
	Network          string `yaml:"network"`
	PayoutAddress    string `yaml:"payout_address"`
	WorkerAuthFile   string `yaml:"worker_auth_file"`
	VerifierBinary   string `yaml:"verifier_binary"`
	VerifierSHA256   string `yaml:"verifier_sha256"`
	ServiceStateFile string `yaml:"service_state_file"`
	TLSCertFile      string `yaml:"tls_cert_file"`
	TLSKeyFile       string `yaml:"tls_key_file"`
	MaxConnections   int    `yaml:"max_connections"`
	// MaxConnectionsPerIP caps the connections of one remote address (0: default).
	MaxConnectionsPerIP int `yaml:"max_connections_per_ip"`
	// TraceListen and TraceURL make the bridge keep each answer's trace record, so another rig can
	// open its audit: the address it listens on, and the base URL the rigs reach it at.
	TraceListen     string        `yaml:"trace_listen"`
	TraceURL        string        `yaml:"trace_url"`
	StratumPort     string        `yaml:"stratum_port"`
	RPCServer       string        `yaml:"keryxd_address"`
	PromPort        string        `yaml:"prom_port"`
	PrintStats      bool          `yaml:"print_stats"`
	UseLogFile      bool          `yaml:"log_to_file"`
	HealthCheckPort string        `yaml:"health_check_port"`
	BlockWaitTime   time.Duration `yaml:"block_wait_time"`
	MinShareDiff    uint          `yaml:"min_share_diff"`
	ExtranonceSize  uint          `yaml:"extranonce_size"`
	// Deprecated: private H15/H16 responses are published inline.
	IPFSAPIUrl string `yaml:"ipfs_api_url"`
	// Deprecated: this entrypoint never auto-starts an IPFS daemon.
	IPFSBinary string `yaml:"ipfs_binary"`
	// EscrowCert is the 128-hex H6 delegation cert announced as /esig:<cert>. It binds the
	// bridge's escrow key to ONE payout address (produced by `keryx-cli delegate-escrow`),
	// so every worker must mine with that exact address. Single-address setups only.
	EscrowCert string `yaml:"escrow_cert"`
	// Dedicated escrow key read only by the local verifier helper. No default
	// key discovery or automatic wallet/escrow claiming occurs in this entrypoint.
	EscrowKeyFile string `yaml:"escrow_key_file"`
	// MinHoldingKRX is the balance-reward gate: a worker whose payout address holds fewer than
	// this many KRX is not dispatched jobs (no holdings = no mining in this pool). This forces
	// pool workers to hold KRX too — not just the pool operator — closing the "flee to a pool to
	// dodge holding" loophole. 0 (default) disables the gate. Self-binding on the payout address,
	// so it can't be gamed by pointing at someone else's balance.
	MinHoldingKRX float64 `yaml:"min_holding_krx"`
	// Block tasks are unscheduled on the pinned networks; only zero is accepted.
	BlockTaskActivationDAA uint64 `yaml:"block_task_activation_daa"`
	// EscrowBackfillDAA makes the bridge look for its escrow outputs in chain blocks down to this DAA.
	EscrowBackfillDAA uint64 `yaml:"escrow_backfill_daa"`
	// DisableEscrowLookup keeps the bridge from asking the public API which blocks hold its escrow outputs.
	DisableEscrowLookup bool `yaml:"disable_escrow_lookup"`
	// DisableTUI prints plain logs instead of the terminal dashboard.
	DisableTUI bool `yaml:"disable_tui"`
	// MineWhenNotSynced serves work from a node that reports itself unsynced (test networks).
	MineWhenNotSynced bool `yaml:"mine_when_not_synced"`
	// SkipModelIPFSCheck accepts declared models without the IPFS weight check (test networks).
	SkipModelIPFSCheck bool `yaml:"skip_model_ipfs_check"`
}

func configureZap(cfg BridgeConfig, ring *logRing) (*zap.SugaredLogger, func()) {
	pe := zap.NewProductionEncoderConfig()
	pe.EncodeTime = zapcore.RFC3339TimeEncoder
	fileEncoder := zapcore.NewJSONEncoder(pe)
	ce := zap.NewDevelopmentEncoderConfig()
	ce.EncodeTime = zapcore.TimeEncoderOfLayout("15:04:05")
	ce.EncodeLevel = zapcore.CapitalColorLevelEncoder
	ce.EncodeCaller = nil
	ce.CallerKey = ""
	var console zapcore.Core = zapcore.NewCore(zapcore.NewConsoleEncoder(ce), zapcore.AddSync(colorable.NewColorableStdout()), zap.InfoLevel)
	if ring != nil {
		console = &ringCore{LevelEnabler: zap.InfoLevel, ring: ring}
	}

	if !cfg.UseLogFile {
		return zap.New(console).Sugar(), func() {}
	}

	logFile, err := os.OpenFile("bridge.log", os.O_CREATE|os.O_APPEND|os.O_RDWR, 0600)
	if err != nil {
		panic(err)
	}
	core := zapcore.NewTee(
		zapcore.NewCore(fileEncoder, zapcore.AddSync(logFile), zap.InfoLevel),
		console,
	)
	return zap.New(core).Sugar(), func() { logFile.Close() }
}

func ListenAndServe(cfg BridgeConfig) error {
	if cfg.Network == "" {
		cfg.Network = "mainnet"
	}
	if cfg.ServiceStateFile == "" {
		cfg.ServiceStateFile = "service-state.json"
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	auth, err := loadWorkerAuth(cfg.WorkerAuthFile)
	if err != nil {
		return err
	}
	verifier, err := newProtocolVerifier(cfg)
	if err != nil {
		return err
	}
	defer verifier.Close()
	var ring *logRing
	if !cfg.DisableTUI && isatty.IsTerminal(os.Stdout.Fd()) {
		ring = newLogRing(1000)
		log.SetOutput(ring)
		log.SetFlags(0)
	}
	logger, logCleanup := configureZap(cfg, ring)
	defer logCleanup()
	var tlsConfig *tls.Config
	if cfg.TLSCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("cannot load Stratum TLS certificate/key: %w", err)
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	}
	blockWaitTime := cfg.BlockWaitTime
	if blockWaitTime < minBlockWaitTime {
		blockWaitTime = minBlockWaitTime
	}
	ksApi, err := NewKeryxAPI(cfg.RPCServer, blockWaitTime, logger)
	if err != nil {
		return err
	}
	defer ksApi.wire.Close()
	defer ksApi.keryxd.Close()
	network, err := ksApi.wire.GetCurrentNetwork()
	if err != nil {
		return err
	}
	if network != cfg.Network {
		return fmt.Errorf("configured network differs from node network")
	}
	ksApi.escrowPubKey = verifier.identity.Pubkey
	ksApi.escrowCert = cfg.EscrowCert
	ksApi.payoutAddress = cfg.PayoutAddress
	ksApi.mineWhenNotSynced = cfg.MineWhenNotSynced
	// H15/H16 private inference is inline. Neither Kubo nor legacy claim spending
	// is started by this bridge. Existing escrow ownership remains with its key.
	shareHandler := newShareHandler(ksApi.keryxd, ksApi.wire, cfg.IPFSAPIUrl, nil)
	shareHandler.verifier = verifier
	shareHandler.registerModels(verifier.identity)
	minDiff := cfg.MinShareDiff
	if minDiff < 1 {
		minDiff = 1
	}
	extranonceSize := cfg.ExtranonceSize
	if extranonceSize > 3 {
		extranonceSize = 3
	}
	minHolding := uint64(cfg.MinHoldingKRX * 1e8)
	shareHandler.minHoldingSompi = minHolding
	clientHandler := newClientListener(logger, shareHandler, float64(minDiff), int8(extranonceSize), nil, minHolding)
	service, err := newServiceRelay(ksApi, verifier, cfg.ServiceStateFile)
	if err != nil {
		return err
	}
	service.clients = clientHandler
	service.backfillDAA = cfg.EscrowBackfillDAA
	if !cfg.DisableEscrowLookup {
		service.lookup = newEscrowLookup(cfg.Network, verifier.identity.Pubkey)
	}
	if cfg.TraceListen != "" {
		if service.traces, err = newTraceStore(cfg.ServiceStateFile+".traces", cfg.TraceURL); err != nil {
			return fmt.Errorf("cannot open the trace store: %w", err)
		}
	}
	shareHandler.service = service
	monitor := newStrikeMonitor(cfg.RPCServer, verifier.identity.Pubkey, verifier.identity.Identity, func() (bool, error) {
		info, err := ksApi.keryxd.GetInfo()
		return err == nil && (info.IsSynced || cfg.MineWhenNotSynced), err
	})
	monitor.keys = strikeKeys{keys: verifier.identity.StrikeKeys, from: verifier.identity.FirstContactDAA}
	monitor.logger = logger
	shareHandler.strikes = monitor
	holder := newHolderMonitor(cfg.Network, cfg.PayoutAddress, logger)
	handlers := gostratum.DefaultHandlers()
	handlers[string(gostratum.StratumMethodAuthorize)] = secureAuthorize(cfg, auth)
	handlers[string(gostratum.StratumMethodSubmit)] = shareHandler.HandleSubmit
	handlers["mining.declare_capabilities"] = shareHandler.HandleDeclareCapabilities
	handlers["mining.ai_response"] = service.HandleAnswer
	handlers["mining.ai_opening_result"] = service.HandleOpening
	for _, method := range []string{"mining.hello", "mining.telemetry"} {
		handlers[method] = func(ctx *gostratum.StratumContext, event gostratum.JsonRpcEvent) error {
			if !ctx.IsAuthorized() {
				return relayError(ctx, event, 24, "authorization required")
			}
			return ctx.Reply(gostratum.NewResponse(event, true, nil))
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	monitor.Start(ctx)
	service.Start(ctx)
	holder.Start(ctx)
	if service.traces != nil {
		listener, err := net.Listen("tcp", cfg.TraceListen)
		if err != nil {
			return fmt.Errorf("trace listener: %w", err)
		}
		if tlsConfig != nil && strings.HasPrefix(cfg.TraceURL, "https://") {
			listener = tls.NewListener(listener, tlsConfig)
		}
		server := &http.Server{Handler: http.HandlerFunc(service.traceHandler), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
		defer server.Close()
		go func() {
			if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
				logger.Errorw("trace listener failed", "error", err)
			}
		}()
	}
	if cfg.PromPort != "" {
		StartPromServer(logger, cfg.PromPort)
	}
	if cfg.HealthCheckPort != "" {
		mux := http.NewServeMux()
		mux.Handle("/bridge/strikes", monitor)
		mux.Handle("/bridge/service", service)
		mux.HandleFunc("/bridge/pubkey", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"pubkey":%q,"service_identity":%q}`, verifier.identity.Pubkey, verifier.identity.Identity)
		})
		mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
			if !service.ready() || !verifier.healthy() || !monitor.snapshot().Available {
				http.Error(w, "service observation unavailable", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		})
		server := &http.Server{Addr: cfg.HealthCheckPort, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
		defer server.Close()
		go func() {
			if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Errorw("health listener failed", "error", err)
			}
		}()
	}
	if err := ksApi.Start(ctx, func() { clientHandler.NewBlockAvailable(ksApi) }); err != nil {
		return err
	}
	if ring != nil {
		dash := newDashboard(cfg, ring)
		dash.sh, dash.service, dash.strikes, dash.holder = shareHandler, service, monitor, holder
		var syncMu sync.Mutex
		synced, checked := true, time.Time{}
		dash.synced = func() bool {
			syncMu.Lock()
			defer syncMu.Unlock()
			if time.Since(checked) > 5*time.Second {
				info, err := ksApi.keryxd.GetInfo()
				synced, checked = err == nil && info.IsSynced, time.Now()
			}
			return synced
		}
		var netMu sync.Mutex
		var netGHs float64
		var netChecked time.Time
		dash.netHash = func() float64 {
			netMu.Lock()
			defer netMu.Unlock()
			if time.Since(netChecked) > 5*time.Second {
				netChecked = time.Now()
				if info, err := ksApi.keryxd.GetBlockDAGInfo(); err == nil {
					// Same formula as the explorer: difficulty × 2 hashes × 10 blocks per second.
					netGHs = info.Difficulty * 2 * 10 / 1e9
				}
			}
			return netGHs
		}
		dash.Start()
		defer dash.Stop()
	} else if cfg.PrintStats {
		go shareHandler.startStatsThread()
	}
	return gostratum.NewListener(gostratum.StratumListenerConfig{Port: cfg.StratumPort, HandlerMap: handlers, StateGenerator: MiningStateGenerator, ClientListener: clientHandler, Logger: logger.Desugar(), TLSConfig: tlsConfig, MaxConnections: cfg.MaxConnections, MaxConnectionsPerIP: cfg.MaxConnectionsPerIP}).Listen(ctx)
}
