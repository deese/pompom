package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type config struct {
	listenAddr    string
	knockPath     string
	secret        string
	targetPort    string
	ipsetName     string
	toleranceMs   int64
	ruleExpiryMin int
	tlsCert       string
	tlsKey        string
	tlsAuto       bool
}

type knockPayload struct {
	IP        string `json:"ip"`
	Timestamp int64  `json:"timestamp"`
	Nonce     string `json:"nonce"`
}

type nonceCache struct {
	mu    sync.Mutex
	items map[string]time.Time
}

func newNonceCache() *nonceCache {
	nc := &nonceCache{items: make(map[string]time.Time)}
	go nc.cleanupLoop()
	return nc
}

// add returns true if the nonce was new (not seen before), false if it's a replay.
func (nc *nonceCache) add(nonce string, ttl time.Duration) bool {
	nc.mu.Lock()
	defer nc.mu.Unlock()
	if _, exists := nc.items[nonce]; exists {
		return false
	}
	nc.items[nonce] = time.Now().Add(ttl)
	return true
}

func (nc *nonceCache) cleanupLoop() {
	ticker := time.NewTicker(30 * time.Second)
	for range ticker.C {
		nc.mu.Lock()
		now := time.Now()
		for k, exp := range nc.items {
			if now.After(exp) {
				delete(nc.items, k)
			}
		}
		nc.mu.Unlock()
	}
}

const (
	rlWindow  = 10 * time.Second
	rlMaxReqs = 5
)

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rlBucket
}

type rlBucket struct {
	count   int
	resetAt time.Time
}

func newRateLimiter() *rateLimiter {
	rl := &rateLimiter{buckets: make(map[string]*rlBucket)}
	go rl.cleanupLoop()
	return rl
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	b, ok := rl.buckets[ip]
	if !ok || now.After(b.resetAt) {
		rl.buckets[ip] = &rlBucket{count: 1, resetAt: now.Add(rlWindow)}
		return true
	}
	if b.count >= rlMaxReqs {
		return false
	}
	b.count++
	return true
}

func (rl *rateLimiter) cleanupLoop() {
	ticker := time.NewTicker(30 * time.Second)
	for range ticker.C {
		rl.mu.Lock()
		now := time.Now()
		for ip, b := range rl.buckets {
			if now.After(b.resetAt) {
				delete(rl.buckets, ip)
			}
		}
		rl.mu.Unlock()
	}
}

type server struct {
	cfg     config
	nonces  *nonceCache
	limiter *rateLimiter
	aesKey  []byte
}

func newServer(cfg config) *server {
	hash := sha256.Sum256([]byte(cfg.secret))
	return &server{
		cfg:     cfg,
		nonces:  newNonceCache(),
		limiter: newRateLimiter(),
		aesKey:  hash[:],
	}
}

func (s *server) decryptPayload(b64 string) (*knockPayload, error) {
	combined, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	// Minimum: 12 (IV) + 1 (data) + 16 (GCM tag)
	if len(combined) < 29 {
		return nil, fmt.Errorf("payload too short")
	}

	iv := combined[:12]
	ciphertextWithTag := combined[12:]

	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, iv, ciphertextWithTag, nil)
	if err != nil {
		return nil, fmt.Errorf("gcm open: %w", err)
	}

	var payload knockPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("json unmarshal: %w", err)
	}
	return &payload, nil
}

func (s *server) handleKnock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		clientIP = r.RemoteAddr
	}

	// exec.Command doesn't invoke a shell so injection is not possible,
	// but we reject garbage early before it reaches any system command.
	if net.ParseIP(clientIP) == nil {
		log.Printf("[REJECT] unparseable client IP: %q", clientIP)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if !s.limiter.allow(clientIP) {
		log.Printf("[REJECT] %s: rate limit exceeded", clientIP)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)

	var body struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Payload == "" {
		log.Printf("[REJECT] %s: invalid request body", clientIP)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	payload, err := s.decryptPayload(body.Payload)
	if err != nil {
		log.Printf("[REJECT] %s: decryption failed: %v", clientIP, err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// Timestamp validation
	nowMs := time.Now().UnixMilli()
	delta := nowMs - payload.Timestamp
	if delta < 0 {
		delta = -delta
	}
	if delta > s.cfg.toleranceMs {
		log.Printf("[REJECT] %s: timestamp out of window (delta=%dms)", clientIP, delta)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// Nonce validation — TTL = 2x tolerance to cover the full replay window
	ttl := time.Duration(s.cfg.toleranceMs*2) * time.Millisecond
	if len(payload.Nonce) == 0 || len(payload.Nonce) > 64 {
		log.Printf("[REJECT] %s: invalid nonce length", clientIP)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !s.nonces.add(payload.Nonce, ttl) {
		log.Printf("[REJECT] %s: duplicate nonce (replay attack)", clientIP)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// Prefer connection IP over payload IP to prevent IP spoofing
	if payload.IP != clientIP {
		log.Printf("[WARN] payload IP (%q) differs from connection IP (%s), using connection IP", payload.IP, clientIP)
	}

	if s.cfg.ruleExpiryMin > 0 {
		log.Printf("[ACCEPT] knock from %s — adding to ipset %q for %d minutes", clientIP, s.cfg.ipsetName, s.cfg.ruleExpiryMin)
	} else {
		log.Printf("[ACCEPT] knock from %s — adding to ipset %q permanently", clientIP, s.cfg.ipsetName)
	}

	if err := s.addToIPSet(clientIP); err != nil {
		log.Printf("[ERROR] ipset add: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// setupIPSet creates the ipset and installs the iptables rule on startup (idempotent).
func (s *server) setupIPSet() error {
	createArgs := []string{"create", "-exist", s.cfg.ipsetName, "hash:ip"}
	var ttlStr string
	if s.cfg.ruleExpiryMin > 0 {
		timeoutSec := strconv.Itoa(s.cfg.ruleExpiryMin * 60)
		createArgs = append(createArgs, "timeout", timeoutSec)
		ttlStr = timeoutSec + "s"
	} else {
		ttlStr = "none"
	}

	// create the set (no-op if it already exists with -exist)
	if out, err := exec.Command("ipset", createArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("ipset create: %w: %s", err, out)
	}

	// add iptables rule only if not already present
	check := exec.Command(
		"iptables", "-C", "INPUT",
		"-p", "tcp", "--dport", s.cfg.targetPort,
		"-m", "set", "--match-set", s.cfg.ipsetName, "src",
		"-j", "ACCEPT",
	)
	if check.Run() != nil {
		if out, err := exec.Command(
			"iptables", "-I", "INPUT",
			"-p", "tcp", "--dport", s.cfg.targetPort,
			"-m", "set", "--match-set", s.cfg.ipsetName, "src",
			"-j", "ACCEPT",
		).CombinedOutput(); err != nil {
			return fmt.Errorf("iptables insert: %w: %s", err, out)
		}
	}

	log.Printf("[INIT] ipset %q ready, iptables rule active for port %s (TTL %s)",
		s.cfg.ipsetName, s.cfg.targetPort, ttlStr)
	return nil
}

// addToIPSet adds the IP with the configured TTL; -exist resets the timer if already present.
func (s *server) addToIPSet(ip string) error {
	addArgs := []string{"add", "-exist", s.cfg.ipsetName, ip}
	if s.cfg.ruleExpiryMin > 0 {
		timeoutSec := strconv.Itoa(s.cfg.ruleExpiryMin * 60)
		addArgs = append(addArgs, "timeout", timeoutSec)
	}
	cmd := exec.Command("ipset", addArgs...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func generateSelfSignedCert() (certPEM []byte, keyPEM []byte, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("generate key: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Pompom Self-Signed"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	return certPEM, keyPEM, nil
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	toleranceMs, _ := strconv.ParseInt(envOrDefault("TOLERANCE_MS", "60000"), 10, 64)
	ruleExpiryMin, _ := strconv.Atoi(envOrDefault("RULE_EXPIRY_MINUTES", "10"))
	tlsAutoStr := envOrDefault("TLS_AUTO", "true")

	cfg := config{
		listenAddr:    envOrDefault("LISTEN_ADDR", ":8080"),
		knockPath:     envOrDefault("KNOCK_PATH", "/knock"),
		secret:        os.Getenv("SECRET_PASSPHRASE"),
		targetPort:    envOrDefault("TARGET_PORT", "22"),
		ipsetName:     envOrDefault("IPSET_NAME", "pompom_allowed"),
		toleranceMs:   toleranceMs,
		ruleExpiryMin: ruleExpiryMin,
		tlsCert:       envOrDefault("TLS_CERT", ""),
		tlsKey:        envOrDefault("TLS_KEY", ""),
		tlsAuto:       tlsAutoStr == "true" || tlsAutoStr == "1" || tlsAutoStr == "yes",
	}

	if cfg.secret == "" {
		log.Fatal("SECRET_PASSPHRASE environment variable is required")
	}

	srv := newServer(cfg)

	if err := srv.setupIPSet(); err != nil {
		log.Fatalf("setup ipset: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(cfg.knockPath, srv.handleKnock)

	httpSrv := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		expiryStr := fmt.Sprintf("%dmin", cfg.ruleExpiryMin)
		if cfg.ruleExpiryMin == 0 {
			expiryStr = "permanent"
		}

		if cfg.tlsCert != "" && cfg.tlsKey != "" {
			log.Printf("pompom listening on https://%s%s (target port: %s, expiry: %s)",
				cfg.listenAddr, cfg.knockPath, cfg.targetPort, expiryStr)
			if err := httpSrv.ListenAndServeTLS(cfg.tlsCert, cfg.tlsKey); err != nil && err != http.ErrServerClosed {
				log.Fatalf("listen: %v", err)
			}
			return
		}

		if cfg.tlsAuto {
			certPEM, keyPEM, err := generateSelfSignedCert()
			if err != nil {
				log.Fatalf("generate self-signed cert: %v", err)
			}

			cert, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				log.Fatalf("load self-signed cert: %v", err)
			}

			listener, err := net.Listen("tcp", cfg.listenAddr)
			if err != nil {
				log.Fatalf("listen: %v", err)
			}

			tlsConfig := &tls.Config{
				Certificates: []tls.Certificate{cert},
			}
			tlsListener := tls.NewListener(listener, tlsConfig)

			log.Printf("pompom listening on https://%s%s (target port: %s, expiry: %s, TLS: self-signed)",
				cfg.listenAddr, cfg.knockPath, cfg.targetPort, expiryStr)
			if err := httpSrv.Serve(tlsListener); err != nil && err != http.ErrServerClosed {
				log.Fatalf("serve: %v", err)
			}
			return
		}

		log.Printf("pompom listening on http://%s%s (target port: %s, expiry: %s)",
			cfg.listenAddr, cfg.knockPath, cfg.targetPort, expiryStr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpSrv.Shutdown(ctx)
}
