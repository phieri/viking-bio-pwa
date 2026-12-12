/* Copyright (C) 2026 Philip Eriksson. All rights reserved. */

package provisioning

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/phieri/viking-bio-pwa/configurator/internal/serial"
	"github.com/phieri/viking-bio-pwa/configurator/internal/server"
	"github.com/phieri/viking-bio-pwa/configurator/internal/storage"
	appversion "github.com/phieri/viking-bio-pwa/configurator/internal/version"
	"golang.org/x/term"
)

const (
	colorReset  = "\033[0m"
	colorCyan   = "\033[36m"
	colorYellow = "\033[33m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorBold   = "\033[1m"
)

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func color(s, c string) string {
	if !isTTY() {
		return s
	}
	return c + s + colorReset
}

// TUI provides the interactive device configurator menu.
type tuiLogBuffer struct {
	mu       sync.Mutex
	lines    []string
	maxLines int
}

func newTuiLogBuffer(maxLines int) *tuiLogBuffer {
	if maxLines <= 0 {
		maxLines = 24
	}
	return &tuiLogBuffer{maxLines: maxLines}
}

func (b *tuiLogBuffer) add(line string) {
	if b == nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines = append(b.lines, line)
	if len(b.lines) > b.maxLines {
		b.lines = b.lines[len(b.lines)-b.maxLines:]
	}
}

func (b *tuiLogBuffer) snapshot() []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.lines))
	copy(out, b.lines)
	return out
}

type tuiLogWriter struct {
	buffer *tuiLogBuffer
}

func (w *tuiLogWriter) Write(p []byte) (int, error) {
	if w == nil || w.buffer == nil {
		return len(p), nil
	}
	for _, part := range strings.Split(strings.TrimRight(string(p), "\r\n"), "\n") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		w.buffer.add(part)
	}
	return len(p), nil
}

type TUI struct {
	bridge         *serial.Bridge
	store          *storage.Store
	scanner        *bufio.Scanner
	telemetryState *server.State
	localizer      provisioningLocalizer
	logBuffer      *tuiLogBuffer
	logWriter      io.Writer
}

// NewTUI creates a TUI attached to the given bridge.
func NewTUI(bridge *serial.Bridge, store *storage.Store, telemetryState ...*server.State) *TUI {
	var state *server.State
	if len(telemetryState) > 0 {
		state = telemetryState[0]
	}
	t := &TUI{
		bridge:         bridge,
		store:          store,
		scanner:        bufio.NewScanner(os.Stdin),
		telemetryState: state,
		localizer:      newProvisioningLocalizer(),
		logBuffer:      newTuiLogBuffer(24),
	}
	t.logWriter = &tuiLogWriter{buffer: t.logBuffer}
	return t
}

func (t *TUI) readLine(prompt string) string {
	fmt.Print(prompt)
	if t.scanner.Scan() {
		return strings.TrimSpace(t.scanner.Text())
	}
	return ""
}

func (t *TUI) readPassword(prompt string) (string, error) {
	fmt.Print(prompt)
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		if t.scanner.Scan() {
			return strings.TrimSpace(t.scanner.Text()), nil
		}
		return "", t.scanner.Err()
	}

	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	return string(password), err
}

func formatHeaderLine(content string) string {
	const width = 34
	runes := []rune(content)
	if len(runes) > width {
		content = string([]rune(content)[:width-1]) + "…"
		runes = []rune(content)
	}
	return color("║ "+content+strings.Repeat(" ", width-len(runes))+" ║", colorCyan)
}

func (t *TUI) printHeader() {
	fmt.Println()
	fmt.Println(color("╔"+strings.Repeat("═", 36)+"╗", colorCyan))
	fmt.Println(formatHeaderLine(t.localizer.Text("app.title")))
	fmt.Println(formatHeaderLine(t.localizer.Text("app.version", appversion.String())))
	fmt.Println(color("╚"+strings.Repeat("═", 36)+"╝", colorCyan))
	fmt.Println()
}

func formatBoxLine(content string, width int) string {
	if len([]rune(content)) > width {
		content = string([]rune(content)[:width-1]) + "…"
	}
	return content + strings.Repeat(" ", width-len([]rune(content)))
}

func renderBox(title string, lines []string, width int) {
	renderBoxWithStyle(title, lines, width, nil)
}

func renderBoxWithStyle(title string, lines []string, width int, styleLine func(string) string) {
	if len(lines) == 0 {
		return
	}
	newlineLines := make([]string, 0, len(lines))
	for _, line := range lines {
		for _, part := range strings.Split(line, "\n") {
			newlineLines = append(newlineLines, strings.TrimRight(part, "\r"))
		}
	}
	fmt.Println()
	fmt.Println(color("╔"+strings.Repeat("═", width)+"╗", colorCyan))
	if title != "" {
		titleLine := " " + title + " "
		if len([]rune(titleLine)) > width-2 {
			titleLine = string([]rune(titleLine)[:width-3]) + "…"
		}
		fmt.Println(color("║"+formatBoxLine(titleLine, width-2)+"║", colorCyan))
		fmt.Println(color("╠"+strings.Repeat("═", width)+"╣", colorCyan))
	} else {
		fmt.Println(color("╠"+strings.Repeat("═", width)+"╣", colorCyan))
	}
	for _, line := range newlineLines {
		content := formatBoxLine(line, width-4)
		if styleLine != nil {
			content = styleLine(content)
		}
		fmt.Println(color("║", colorCyan) + " " + content + " " + color("║", colorCyan))
	}
	fmt.Println(color("╚"+strings.Repeat("═", width)+"╝", colorCyan))
	fmt.Println()
}

func (t *TUI) printStatusBox(title string, lines []string) {
	renderBox(title, lines, 62)
}

func (t *TUI) printSuccessBox(title string, lines []string) {
	renderBoxWithStyle(title, lines, 62, func(line string) string {
		return color(line, colorGreen)
	})
}

func (t *TUI) printErrorBox(title string, lines []string) {
	renderBoxWithStyle(title, lines, 62, func(line string) string {
		return color(line, colorRed)
	})
}

func (t *TUI) appendLog(lines ...string) {
	for _, line := range lines {
		t.logBuffer.add(line)
	}
}

func (t *TUI) printLogBox(title string) {
	if title == "" {
		title = "configurator log"
	}
	logLines := t.logBuffer.snapshot()
	if len(logLines) == 0 {
		return
	}
	renderBoxWithStyle(title, logLines, 62, func(line string) string {
		switch {
		case strings.HasPrefix(strings.TrimSpace(line), "Error:"):
			return color(line, colorRed)
		case strings.HasPrefix(strings.TrimSpace(line), "→"):
			return color(line, colorCyan)
		case strings.HasPrefix(strings.TrimSpace(line), "(hidden)"):
			return color(line, colorYellow)
		default:
			return line
		}
	})
}

func (t *TUI) printMenu() {
	fmt.Println(color("  1.", colorYellow) + " " + t.localizer.Text("menu.option1"))
	fmt.Println(color("  2.", colorYellow) + " " + t.localizer.Text("menu.option2"))
	fmt.Println(color("  3.", colorYellow) + " " + t.localizer.Text("menu.option3"))
	fmt.Println(color("  4.", colorYellow) + " " + t.localizer.Text("menu.option4"))
	fmt.Println(color("  5.", colorYellow) + " " + t.localizer.Text("menu.option5"))
	fmt.Println(color("  6.", colorYellow) + " " + t.localizer.Text("menu.option6"))
	fmt.Println(color("  7.", colorYellow) + " " + t.localizer.Text("menu.option7"))
	fmt.Println(color("  8.", colorYellow) + " " + t.localizer.Text("menu.option8"))
	fmt.Println(color("  9.", colorYellow) + " " + t.localizer.Text("menu.option9"))
	fmt.Println(color(" 10.", colorYellow) + " " + t.localizer.Text("menu.option10"))
	fmt.Println(color("  0.", colorRed) + " " + t.localizer.Text("menu.option0"))
	fmt.Println()
}

func (t *TUI) sendAndPrint(cmd string, confirmation ...string) error {
	return t.sendCommand(cmd, false, confirmation...)
}

// sendSilent sends a command without echoing it to stdout (for sensitive values).
func (t *TUI) sendSilent(cmd string, confirmation ...string) error {
	return t.sendCommand(cmd, true, confirmation...)
}

func (t *TUI) sendCommand(cmd string, hidden bool, confirmation ...string) error {
	lines := []string{"→ " + cmd}
	if hidden {
		lines = []string{"(hidden)"}
	}
	resp, err := t.bridge.SendCommand(cmd)
	if err != nil {
		lines = append(lines, "Error: "+err.Error())
		t.appendLog(lines...)
		t.printLogBox("command log")
		return err
	}
	lines = append(lines, resp...)
	if len(confirmation) > 0 {
		if err := commandConfirmationError(resp, confirmation[0]); err != nil {
			lines = append(lines, "Error: "+err.Error())
			t.appendLog(lines...)
			t.printLogBox("command log")
			return err
		}
	}
	t.appendLog(lines...)
	t.printLogBox("command log")
	return nil
}

func commandConfirmationError(lines []string, confirmation string) error {
	for _, line := range lines {
		if strings.TrimSpace(line) == confirmation {
			return nil
		}
	}
	if len(lines) == 0 {
		return fmt.Errorf("serial: Pico did not respond to command")
	}
	return fmt.Errorf("serial: Pico rejected command: %s", strings.Join(lines, "; "))
}

func formatDeviceStatus(localizer provisioningLocalizer, status *serial.StatusResult, prefix string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s%-10s ", prefix, localizer.Text("field.wifi")+":")
	if status.Connected {
		sb.WriteString(localizer.Text("status.wifi.connected") + "\n")
	} else {
		sb.WriteString(localizer.Text("status.wifi.disconnected") + "\n")
	}
	for _, addr := range status.Addresses {
		fmt.Fprintf(&sb, "%s%-10s %s\n", prefix, localizer.Text("field.address")+":", addr)
	}
	if status.Country != "" {
		fmt.Fprintf(&sb, "%s%-10s %s\n", prefix, localizer.Text("field.country")+":", localizer.regionLabel(status.Country))
	}
	if status.DeviceID != "" {
		fmt.Fprintf(&sb, "%s%-10s %s\n", prefix, localizer.Text("field.device")+":", status.DeviceID)
	}
	if status.FirmwareVersion != "" {
		fmt.Fprintf(&sb, "%s%-10s %s\n", prefix, localizer.Text("field.firmware")+":", status.FirmwareVersion)
	}
	if status.Server != "" {
		fmt.Fprintf(&sb, "%s%-10s %s:%d\n", prefix, localizer.Text("field.server")+":", status.Server, status.Port)
	}
	if status.Telemetry != "" {
		fmt.Fprintf(&sb, "%s%-10s %s\n", prefix, localizer.Text("field.telemetry")+":", status.Telemetry)
	}
	if status.DeviceKey != "" {
		fmt.Fprintf(&sb, "%s%-10s %s\n", prefix, localizer.Text("field.device_key")+":", maskSensitiveConfiguredValue(status.DeviceKey))
	}
	if status.Webhook != "" {
		fmt.Fprintf(&sb, "%s%-10s %s\n", prefix, localizer.Text("field.webhook")+":", normaliseConfiguredValue(status.Webhook))
	}
	if status.WebhookCA != "" {
		fmt.Fprintf(&sb, "%s%-10s %s\n", prefix, localizer.Text("field.webhook_ca")+":", status.WebhookCA)
	}
	return strings.TrimRight(sb.String(), "\n")
}

func formatTelemetrySnapshot(localizer provisioningLocalizer, flame bool, fan, temp, errValue float64, valid bool, flameSecs int64, updatedAt int64) string {
	return fmt.Sprintf(
		"%s: %t\n%s: %.1f\n%s: %.1f°C\n%s: %.0f\n%s: %t\n%s: %d\n%s: %s",
		localizer.Text("field.flame"),
		flame,
		localizer.Text("field.fan"),
		fan,
		localizer.Text("field.temp"),
		temp,
		localizer.Text("field.err"),
		errValue,
		localizer.Text("field.valid"),
		valid,
		localizer.Text("field.flame_seconds"),
		flameSecs,
		localizer.Text("status.last_contact"),
		time.UnixMilli(updatedAt).Format(time.RFC3339),
	)
}

func (t *TUI) showStatus() {
	status, err := t.bridge.GetStatus()
	if err != nil {
		t.printErrorBox("status", []string{t.localizer.Text("error.reading_status", err.Error())})
		return
	}
	t.printStatusBox("status", []string{
		t.localizer.Text("tui.device_status"),
		formatDeviceStatus(t.localizer, &status, "  "),
	})
}

func (t *TUI) showTelemetry() {
	if t.telemetryState == nil {
		t.printStatusBox("telemetry", []string{t.localizer.Text("status.live_telemetry_unavailable")})
		return
	}
	snapshot := t.telemetryState.Snapshot()
	if snapshot.UpdatedAt == 0 {
		t.printStatusBox("telemetry", []string{t.localizer.Text("status.live_telemetry_empty")})
		return
	}
	t.printStatusBox("telemetry", []string{
		t.localizer.Text("tui.live_telemetry"),
		strings.ReplaceAll(formatTelemetrySnapshot(
			t.localizer,
			snapshot.Flame,
			snapshot.Fan,
			snapshot.Temp,
			snapshot.Err,
			snapshot.Valid,
			snapshot.FlameSecs,
			snapshot.UpdatedAt,
		), "\n", "\n  "),
	})
}

func (t *TUI) configureWiFi() {
	ssid := t.readLine(t.localizer.Text("form.ssid") + ": ")
	if ssid == "" {
		t.printStatusBox("status", []string{t.localizer.Text("tui.cancelled")})
		return
	}
	password, err := t.readPassword(t.localizer.Text("form.password") + ": ")
	if err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	if err := t.sendAndPrint("SSID="+ssid, "wifi: SSID staged – send PASS=<password> to save"); err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	if err := t.sendSilent("PASS="+password, "wifi: credentials saved – rebooting"); err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	t.printSuccessBox("status", []string{t.localizer.Text("tui.credentials_saved")})
}

func (t *TUI) setCountry() {
	cc := t.readLine(t.localizer.Text("tui.country_prompt"))
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 {
		t.printErrorBox("status", []string{t.localizer.Text("tui.invalid_country")})
		return
	}
	if err := t.sendAndPrint("COUNTRY=" + cc); err != nil {
		t.printErrorBox("status", []string{err.Error()})
	}
}

func (t *TUI) setServer() {
	addr := t.readLine(t.localizer.Text("tui.server_prompt"))
	if addr == "" {
		t.printStatusBox("status", []string{t.localizer.Text("tui.cancelled")})
		return
	}
	port := t.readLine(t.localizer.Text("tui.server_port_prompt"))
	if port == "" {
		port = "9000"
	}
	if err := t.sendAndPrint("SERVER=" + addr); err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	if err := t.sendAndPrint("PORT=" + port); err != nil {
		t.printErrorBox("status", []string{err.Error()})
	}
}

func (t *TUI) setWebhook() {
	url := t.readLine(t.localizer.Text("tui.webhook_prompt"))
	if url == "" {
		t.printStatusBox("status", []string{t.localizer.Text("tui.cancelled")})
		return
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		t.printErrorBox("status", []string{t.localizer.Text("tui.invalid_webhook")})
		return
	}
	usedExistingCA, err := configureWebhook(t.bridge, url, discoverWebhookCA)
	if err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	lines := []string{t.localizer.Text("tui.webhook_saved")}
	if strings.HasPrefix(url, "https://") && usedExistingCA {
		lines = append(lines, t.localizer.Text("tui.webhook_ca_manual_used"))
	} else if strings.HasPrefix(url, "https://") {
		lines = append(lines, t.localizer.Text("tui.webhook_ca_auto_used"))
	}
	t.printSuccessBox("status", lines)
}

func (t *TUI) setWebhookCA() {
	path := t.readLine(t.localizer.Text("tui.webhook_ca_prompt"))
	if path == "" {
		t.printStatusBox("status", []string{t.localizer.Text("tui.cancelled")})
		return
	}
	data, err := os.ReadFile(path)
	if err == nil {
		err = t.bridge.ProvisionWebhookCA(data)
	}
	if err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	t.printSuccessBox("status", []string{t.localizer.Text("tui.webhook_ca_saved")})
}

func (t *TUI) clearWebhookCA() {
	if t.readLine(t.localizer.Text("tui.webhook_ca_clear_confirm")) != "YES" {
		t.printStatusBox("status", []string{t.localizer.Text("tui.cancelled")})
		return
	}
	if err := t.bridge.ClearWebhookCA(); err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	t.printSuccessBox("status", []string{t.localizer.Text("tui.webhook_ca_cleared")})
}

func randomDeviceKey() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (t *TUI) provisionDeviceKey() {
	status, err := t.bridge.GetStatus()
	if err != nil {
		t.printErrorBox("status", []string{t.localizer.Text("error.reading_status", err.Error())})
		return
	}
	if status.DeviceID == "" {
		t.printErrorBox("status", []string{t.localizer.Text("error.device_id_missing")})
		return
	}
	key, err := randomDeviceKey()
	if err != nil {
		t.printErrorBox("status", []string{t.localizer.Text("error.generating_key", err.Error())})
		return
	}
	if err := t.bridge.SendConfirmedCommand("DEVICEKEY="+key, "telemetry: device key saved – reboot to apply"); err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	t.appendLog("→ DEVICEKEY=*** (confirmed)")
	if err := t.store.ProvisionDevice(status.DeviceID, key); err != nil {
		t.printErrorBox("status", []string{t.localizer.Text("error.storing_key", err.Error())})
		return
	}
	t.printSuccessBox("status", []string{t.localizer.Text("tui.telemetry_provisioned", status.DeviceID)})
}

func (t *TUI) clearCredentials() {
	confirm := t.readLine(t.localizer.Text("tui.clear_confirm"))
	if confirm != "YES" {
		t.printStatusBox("status", []string{t.localizer.Text("tui.cancelled")})
		return
	}
	if err := t.sendAndPrint("CLEAR", "wifi: credentials cleared – rebooting"); err != nil {
		t.printErrorBox("status", []string{err.Error()})
		return
	}
	t.printSuccessBox("status", []string{t.localizer.Text("tui.credentials_cleared")})
}

// Run starts the interactive TUI loop.
func (t *TUI) Run() {
	prevLogWriter := log.Writer()
	log.SetOutput(t.logWriter)
	defer func() {
		log.SetOutput(prevLogWriter)
	}()
	for {
		t.printHeader()
		t.printMenu()
		t.printLogBox("configurator log")
		choice := t.readLine(color(t.localizer.Text("menu.choice"), colorBold))
		switch choice {
		case "1":
			t.showStatus()
		case "2":
			t.configureWiFi()
		case "3":
			t.setCountry()
		case "4":
			t.setServer()
		case "5":
			t.setWebhook()
		case "6":
			t.provisionDeviceKey()
		case "7":
			t.clearCredentials()
		case "8":
			t.showTelemetry()
		case "9":
			t.setWebhookCA()
		case "10":
			t.clearWebhookCA()
		case "0", "q", "quit", "exit":
			t.printSuccessBox("status", []string{t.localizer.Text("tui.bye")})
			return
		default:
			t.printErrorBox("status", []string{t.localizer.Text("error.unknown_option")})
		}
	}
}
