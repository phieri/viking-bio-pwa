/* Copyright (C) 2026 Philip Eriksson. All rights reserved. */

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/phieri/viking-bio-pwa/configurator/internal/config"
	ingestcodec "github.com/phieri/viking-bio-pwa/configurator/internal/ingest"
	"github.com/phieri/viking-bio-pwa/configurator/internal/storage"
)

const (
	ingestQueueSize                = 64
	maxConcurrentIngestConnections = 64
	ingestFailureWindow            = time.Minute
	ingestBlocklistDuration        = 5 * time.Minute
	ingestFailureThreshold         = 5
	ingestReadTimeout              = 2 * time.Minute
)

func telemetryDataToMachineDataBody(d ingestcodec.TelemetryData) machineDataBody {
	flame := d.Flame
	fan := d.Fan
	temp := d.Temp
	errCode := d.Err
	valid := d.Valid
	return machineDataBody{
		Flame: &flame,
		Fan:   &fan,
		Temp:  &temp,
		Err:   &errCode,
		Valid: &valid,
	}
}

type telemetryEnvelope struct {
	Payload    ingestcodec.Payload
	RemoteAddr string
	ReceivedAt time.Time
}

type telemetryPipeline struct {
	handler *Handlers
	queue   chan telemetryEnvelope
}

func newTelemetryPipeline(handler *Handlers) *telemetryPipeline {
	p := &telemetryPipeline{
		handler: handler,
		queue:   make(chan telemetryEnvelope, ingestQueueSize),
	}
	go p.run()
	return p
}

func (p *telemetryPipeline) run() {
	if p == nil || p.queue == nil {
		return
	}
	for env := range p.queue {
		if p.handler == nil {
			continue
		}
		if env.Payload.Diag != nil {
			d := env.Payload.Diag
			rssi := "n/a"
			if d.RSSI != nil {
				rssi = fmt.Sprintf("%d dBm", *d.RSSI)
			}
			log.Printf("ingest: diagnostics device=%s rssi=%s lfs_ok=%t flame_on_ms=%d window_ms=%d",
				env.Payload.Device, rssi, d.LFSOK, d.FlameOnMS, d.WindowMS)
			continue
		}
		p.handler.processMachineData(telemetryDataToMachineDataBody(env.Payload.Data), "ingest", env.ReceivedAt)
	}
}

func (p *telemetryPipeline) enqueue(env telemetryEnvelope) bool {
	if p == nil || p.queue == nil {
		return false
	}
	select {
	case p.queue <- env:
		return true
	default:
		return false
	}
}

type failureState struct {
	count        int
	lastFailure  time.Time
	blockedUntil time.Time
}

type failureTracker struct {
	mu      sync.Mutex
	entries map[string]failureState
}

func newFailureTracker() *failureTracker {
	return &failureTracker{entries: make(map[string]failureState)}
}

func (t *failureTracker) blocked(remote string, now time.Time) bool {
	host := remoteHost(remote)
	t.mu.Lock()
	defer t.mu.Unlock()
	state, ok := t.entries[host]
	if !ok {
		return false
	}
	if state.blockedUntil.IsZero() {
		return false
	}
	if now.After(state.blockedUntil) {
		delete(t.entries, host)
		return false
	}
	return true
}

func (t *failureTracker) recordFailure(remote string, now time.Time) bool {
	host := remoteHost(remote)
	t.mu.Lock()
	defer t.mu.Unlock()
	state := t.entries[host]
	if now.Sub(state.lastFailure) > ingestFailureWindow {
		state.count = 0
	}
	state.count++
	state.lastFailure = now
	if state.count >= ingestFailureThreshold {
		state.blockedUntil = now.Add(ingestBlocklistDuration)
	}
	t.entries[host] = state
	return !state.blockedUntil.IsZero()
}

func (t *failureTracker) clear(remote string) {
	host := remoteHost(remote)
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, host)
}

func remoteHost(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return strings.Trim(remote, "[]")
	}
	return host
}

var allowedIngestRemotePrefixes = []netip.Prefix{
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
}

func isAllowedRemoteAddr(remote string) bool {
	host := remoteHost(remote)
	if host == "" {
		return false
	}
	host, _, _ = strings.Cut(host, "%")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return slices.ContainsFunc(allowedIngestRemotePrefixes, func(prefix netip.Prefix) bool {
		return prefix.Contains(addr)
	})
}

type tcpIngestServer struct {
	cfg               *config.Config
	store             *storage.Store
	pipeline          *telemetryPipeline
	failures          *failureTracker
	activeConnections chan struct{}
}

func newTCPIngestServer(cfg *config.Config, store *storage.Store, handler *Handlers) *tcpIngestServer {
	return &tcpIngestServer{
		cfg:               cfg,
		store:             store,
		pipeline:          newTelemetryPipeline(handler),
		failures:          newFailureTracker(),
		activeConnections: make(chan struct{}, maxConcurrentIngestConnections),
	}
}

func (s *tcpIngestServer) Start(ctx context.Context) error {
	if s == nil {
		return fmt.Errorf("ingest server is nil")
	}
	if s.cfg == nil {
		return fmt.Errorf("ingest config is nil")
	}
	addr := fmt.Sprintf("[::]:%d", s.cfg.IngestTCPPort)
	ln, err := listen(addr)
	if err != nil {
		return fmt.Errorf("ingest listen: %w", err)
	}
	if s.cfg.IngestTCPTLS {
		log.Printf("ingest: TLS is enabled; the Pico bridge TCP client does not support TLS and cannot connect")
		if s.cfg.TLSCertPath == "" || s.cfg.TLSKeyPath == "" {
			_ = ln.Close()
			return fmt.Errorf("ingest TLS requires TLS_CERT_PATH and TLS_KEY_PATH")
		}
		cert, err := tls.LoadX509KeyPair(s.cfg.TLSCertPath, s.cfg.TLSKeyPath)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("load ingest TLS cert/key: %w", err)
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
		log.Printf("ingest: listening with TLS on %s", addr)
	} else {
		log.Printf("ingest: listening on %s", addr)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				log.Printf("ingest: timeout on accept: %v", err)
				continue
			}
			return fmt.Errorf("accept ingest connection: %w", err)
		}
		if !s.tryStartConn(conn) {
			log.Printf("ingest: connection limit reached; rejecting %s", conn.RemoteAddr())
		}
	}
}

func (s *tcpIngestServer) tryStartConn(conn net.Conn) bool {
	if s == nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return false
	}
	select {
	case s.activeConnections <- struct{}{}:
		go func() {
			defer func() { <-s.activeConnections }()
			s.handleConn(conn)
		}()
		return true
	default:
		_ = conn.Close()
		return false
	}
}

func (s *tcpIngestServer) handleConn(conn net.Conn) {
	if s == nil || conn == nil {
		return
	}
	defer func() {
		if err := conn.Close(); err != nil {
			log.Printf("ingest: failed to close client connection: %v", err)
		}
	}()
	remote := conn.RemoteAddr().String()
	now := time.Now()
	if !isAllowedRemoteAddr(remote) {
		log.Printf("ingest: rejecting non-local client %s", remote)
		return
	}
	if s.failures == nil {
		log.Printf("ingest: no failure tracker available for %s", remote)
		return
	}
	if s.failures.blocked(remote, now) {
		log.Printf("ingest: dropping blocked client %s", remote)
		return
	}
	log.Printf("ingest: accepted connection from %s", remote)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(ingestReadTimeout)); err != nil {
			log.Printf("ingest: set deadline failed for %s: %v", remote, err)
			return
		}
		payload, err := ingestcodec.ReadFrame(conn)
		if err != nil {
			if isConnectionClose(err) {
				return
			}
			s.rejectRemote(remote, "frame", err)
			return
		}
		if err := s.processPayload(payload, remote, time.Now()); err != nil {
			s.rejectRemote(remote, "payload", err)
			return
		}
		s.failures.clear(remote)
	}
}

func isConnectionClose(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	// An idle connection timing out is not a protocol failure.
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (s *tcpIngestServer) rejectRemote(remote string, subject string, err error) {
	if s == nil || s.failures == nil {
		log.Printf("ingest: rejected %s from %s: %v", subject, remote, err)
		return
	}
	blocked := s.failures.recordFailure(remote, time.Now())
	log.Printf("ingest: rejected %s from %s: %v", subject, remote, err)
	if blocked {
		log.Printf("ingest: blacklisted %s after repeated failures", remoteHost(remote))
	}
}

func (s *tcpIngestServer) authenticatePayload(payload ingestcodec.Payload) error {
	if s == nil {
		return fmt.Errorf("ingest server is nil")
	}
	if s.store == nil {
		return fmt.Errorf("ingest store is nil")
	}
	if payload.Device == "" {
		return fmt.Errorf("missing device identifier")
	}
	record, ok := s.store.Device(payload.Device)
	if !ok {
		return fmt.Errorf("unknown device %q", payload.Device)
	}
	if err := ingestcodec.VerifySignature(record.Key, payload); err != nil {
		return err
	}
	return s.store.AcceptSequence(payload.Device, payload.Seq)
}

func buildIngestFallbackRecord(payload ingestcodec.Payload, remote string, receivedAt time.Time) map[string]any {
	return map[string]any{
		"received_at": receivedAt.UTC().Format(time.RFC3339Nano),
		"remote_addr": remote,
		"payload":     payload,
		"reason":      "ingest queue full",
	}
}

func (s *tcpIngestServer) enqueueAcceptedPayload(payload ingestcodec.Payload, remote string, receivedAt time.Time) error {
	env := telemetryEnvelope{
		Payload:    payload,
		RemoteAddr: remote,
		ReceivedAt: receivedAt,
	}
	if s != nil && s.pipeline != nil && s.pipeline.enqueue(env) {
		return nil
	}
	if s == nil || s.store == nil {
		return fmt.Errorf("ingest store is nil")
	}
	if err := s.store.AppendIngestFallback(buildIngestFallbackRecord(payload, remote, receivedAt)); err != nil {
		log.Printf("ingest: failed to append fallback record: %v", err)
		return fmt.Errorf("append ingest fallback: %w", err)
	}
	log.Printf("ingest: queued overflow fallback for device=%s seq=%d", payload.Device, payload.Seq)
	return nil
}

func (s *tcpIngestServer) processPayload(payload ingestcodec.Payload, remote string, receivedAt time.Time) error {
	if err := s.authenticatePayload(payload); err != nil {
		return err
	}
	return s.enqueueAcceptedPayload(payload, remote, receivedAt)
}
