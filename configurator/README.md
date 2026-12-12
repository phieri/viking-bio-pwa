# Viking Bio Configurator (Go)

Go implementation of the Viking Bio pellet-burner configurator. It receives
signed telemetry from the Pico W bridge, listens for the ingest stream, and
manages the bridge configuration flow without sending outbound webhook
payloads itself.

## Build

Go 1.27 or later is required. On macOS, Go 1.27 requires macOS 13 Ventura or later.

Build the desktop GUI version on Ubuntu/Linux with CGO enabled. The GUI is compiled from the `cgo` build tag and falls back to the TUI only when no graphical display is available.

```bash
cd configurator

# Ubuntu/Linux desktop build (GUI enabled)
sudo apt-get update -q
sudo apt-get install -y libgl1-mesa-dev xorg-dev libasound2-dev libglfw3-dev libxkbcommon-dev

CGO_ENABLED=1 go build -o viking-bio-configurator ./cmd/configurator
# or
make build
```

For a headless-only build, use `CGO_ENABLED=0` or `make build-headless`. That intentionally disables the Fyne GUI and leaves the TUI-only path active.

## Run

The configurator runs as a local Go service and can also launch a desktop GUI or
interactive terminal TUI for provisioning when an interactive session is available.
Start it directly or deploy it as a system service (see the systemd and Windows
Service sections below):

```bash
# Start the ingest listener on port 9000
./viking-bio-configurator

# With environment variables
INGEST_TCP_PORT=9000 ./viking-bio-configurator

# Using make
make run
```

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `INGEST_TCP_PORT` | `9000` | Framed TCP telemetry ingest port |
| `INGEST_TCP_TLS` | `false` | Require TLS on the ingest listener (uses `TLS_CERT_PATH`/`TLS_KEY_PATH`) |
| `TLS_CERT_PATH` | _(empty)_ | Path to TLS certificate (PEM) |
| `TLS_KEY_PATH` | _(empty)_ | Path to TLS private key (PEM) |
| `MDNS_NAME` | `Viking Bio Configurator` | mDNS/DNS-SD service instance name |
| `MDNS_DISABLE` | `false` | Disable mDNS advertisement (`1` or `true`) |
| `PICO_SERIAL_PORT` | _(empty)_ | Default serial port for the local provisioning GUI |
| `CONFIGURATOR_LANGUAGE` | auto-detected from locale | Override the provisioning GUI/TUI language (`en`, `sv`, `no`, `fi`, `da`, `is`) |
| `DATA_DIR` | `~/.viking-bio-bridge` on Linux, `<exe_dir>/data` otherwise | Directory for device registry, logs, and local config |

## Configuration Files

The configurator loads configuration in this order (earlier sources take precedence):

1. **Environment variables** – highest priority.
2. **`.env`** – read from the current working directory at startup.
3. **`<DATA_DIR>/viking-bio.conf`** – created automatically on first run if it does not exist,
   but an existing file is never overwritten or reset; the binary only fills in a template when
   the file is missing.

An explicitly empty value also takes precedence over later sources; individual settings may
then use their documented defaults. Set `DATA_DIR` in the environment or `.env` to select the
directory from which `viking-bio.conf` is read. Missing configuration files are optional; other
file read errors and invalid environment variable names are logged.

Example `.env` / `viking-bio.conf` snippet:

```env
INGEST_TCP_PORT=9000
MDNS_NAME=Viking Bio Configurator
```

The bridge owns outbound webhook delivery during runtime; the configurator stays
responsible for provisioning the Pico and managing the local USB setup flow.
The Pico's signed TCP client does not support TLS. Leave `INGEST_TCP_TLS=false`
for a direct Pico connection; enabling it prevents the Pico from connecting.
The bridge publishes alert and heartbeat messages directly to the configured ntfy
topic using ntfy's HTTP API; the configurator does not deliver notifications.
Self-host ntfy on your home network for control over notification delivery and
data. Set the bridge URL to your ntfy server and topic, for example
`https://ntfy.example.com/viking-bio`; no relay is required. The bridge sends a
plain-text message and supports ntfy access tokens over HTTPS. For an authenticated
topic, include the token as URL user-info, for example
`https://tk_example@ntfy.example.com/viking-bio`; the bridge sends it as a Bearer token.
When setting an HTTPS ntfy URL, the configurator connects to the endpoint
using the computer's trusted CA store, verifies its certificate and hostname,
then transfers the matching trusted root CA to the Pico over USB before saving
the URL. Reboot the Pico to apply the settings. The Pico verifies the
certificate chain against that CA and checks the URL's DNS hostname, including
SNI. An HTTPS target without a valid CA fails closed; TLS errors do not fall
back to HTTP.

For a private CA that is not trusted by the configurator computer, manually
provision its certificate first: select **Manually provision webhook CA
certificate** and choose a single CA certificate in PEM or DER format (maximum
4096 DER bytes). The configurator validates that it is a CA and transfers it
to the Pico. When automatic verification cannot select a CA, the configurator
will use an already-provisioned CA if present. Replacing the CA requires
another reboot; clearing all credentials also removes it.

**Certificate validity dates are not checked**: the Pico has no trusted clock,
so an expired or not-yet-valid server certificate may be accepted if its chain
and hostname are valid. Protect USB provisioning, keep the CA tightly scoped,
and rotate it when appropriate. HTTP remains suitable only for testing on an
isolated, trusted network; do not send webhook tokens across untrusted networks.

## TLS / HTTPS

### Manual TLS

```env
TLS_CERT_PATH=/etc/ssl/certs/server.crt
TLS_KEY_PATH=/etc/ssl/private/server.key
```

## Device Configurator

Connect the Pico W via USB and start `./viking-bio-configurator` from a local desktop or
interactive terminal session. If `PICO_SERIAL_PORT` is set, the configurator opens that
USB serial port automatically. Otherwise the configurator still launches the local
setup UI whenever a graphical or interactive session is available; if no Pico is
currently attached, it opens in offline/network mode instead of exiting early.

When a graphical display is available (X11 `DISPLAY` or Wayland `WAYLAND_DISPLAY` on
Linux; always on Windows and macOS) the configurator opens a **Fyne-based GUI window**.
Without a graphical display, it falls back to the interactive terminal UI when started
from a TTY. The provisioning UI follows `CONFIGURATOR_LANGUAGE` when set, otherwise it
uses the current process locale and falls back to English.

The configurator allows you to:

- View device status (IP, country, server, telemetry state)
- View whether the bridge-side webhook target is configured
- Set WiFi SSID + password
- Set Wi-Fi country code
- Set server address and port
- Set the bridge's outbound URL to an ntfy server and topic
- Automatically provision the trusted webhook CA for HTTPS, or manually provision a private CA
- Provision and sync a per-device telemetry key over USB
- Clear all stored credentials

Provisioning stores the configurator-side device secret in `<DATA_DIR>/devices.json`
and sends the same key to the Pico over USB. The Pico then uses that key to
sign each TCP telemetry frame with HMAC-SHA256.
The configurator requires the Pico's success response before saving its copy of
the key. Power-cycle the Pico after setting its key, server, port, country, or
webhook URL or webhook CA; those values are loaded when the firmware starts.

### Building with GUI support on Linux

The Fyne GUI requires native C libraries at compile time. Install the Ubuntu/Linux desktop dependencies before building the GUI version:

```bash
sudo apt-get update -q
sudo apt-get install -y libgl1-mesa-dev xorg-dev libasound2-dev libglfw3-dev libxkbcommon-dev
```

Then build with CGO enabled so the Fyne GUI code is included:

```bash
CGO_ENABLED=1 go build -o viking-bio-configurator ./cmd/configurator
```

The app checks `DISPLAY` and `WAYLAND_DISPLAY` before launching the Fyne window. When neither is set it remains in terminal/TUI mode. For headless-only builds, use `CGO_ENABLED=0` or `make build-headless` to intentionally disable the desktop GUI.

## Telemetry ingest

The Pico bridge now opens a long-lived TCP connection to the configurator's ingest
port and sends length-prefixed JSON frames:

```text
4-byte big-endian payload length + {"device","seq","ts","data","sig"}
```

The configurator verifies the per-device HMAC signature, persists `last_seq` for
anti-replay protection, forwards accepted messages asynchronously into the
normal state/update pipeline, and writes overflow traffic to
`<DATA_DIR>/ingest-fallback.log`. At most 64 ingest connections are handled
concurrently; connections accepted while that limit is full are closed.

> **Note:** the default Pico server port for telemetry is now `9000` to match
> `INGEST_TCP_PORT`. The legacy HTTP webhook and older service port (`3000`) have
> been removed; existing devices still configured for that legacy path must be
> reprovisioned or updated over USB with a server/port change and a per-device
> telemetry key.

## mDNS / DNS-SD

The configurator advertises itself as `Viking Bio Configurator._viking-bio._tcp`
on the ingest port used by Pico devices, with a periodic re-announcement every
30 seconds to keep discovery alive while the bridge is idle.
Disable with `MDNS_DISABLE=1` (useful in Docker/CI environments without multicast).

### Local-only IPv6 addressing

The configurator enumerates its network interfaces at startup and advertises **only**
ULA (`fc00::/7`) and link-local (`fe80::/10`) IPv6 addresses via
`zeroconf.RegisterProxy`.  Global/public IPv6 addresses are excluded so that
Pico devices always discover a local-network address.  If no ULA or link-local
addresses are found the configurator falls back to advertising all addresses and logs
a warning.

The Pico-bridge DNS-SD browser accepts any instance name under
`_viking-bio._tcp.local`, including a customised `MDNS_NAME`. It applies the
same local-address policy when selecting an address from an mDNS announcement:
it prefers link-local, then ULA, and ignores packets carrying only global IPv6
addresses. The Pico only listens for unsolicited announcements containing the
service record and address in the same packet; confirm multicast reachability
on the actual network if discovery does not occur.

## Running as a systemd Service

```ini
# /etc/systemd/system/viking-bio-configurator.service
[Unit]
Description=Viking Bio Configurator
After=network.target

[Service]
ExecStart=/usr/local/bin/viking-bio-configurator
Restart=on-failure
User=viking-bio
WorkingDirectory=/opt/viking-bio
EnvironmentFile=/opt/viking-bio/.env
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now viking-bio-configurator
```

## Running as a Windows Service

Using [NSSM](https://nssm.cc/):

```cmd
nssm install VikingBioConfigurator C:\viking-bio\viking-bio-configurator.exe
nssm set VikingBioConfigurator AppDirectory C:\viking-bio
nssm set VikingBioConfigurator AppEnvironmentExtra INGEST_TCP_PORT=9000
nssm start VikingBioConfigurator
```

## Data Files

| File | Description |
|---|---|
| `<DATA_DIR>/viking-bio.conf` | Local config file; created on first run if missing, otherwise preserved |
| `<DATA_DIR>/devices.json` | Provisioned device secrets and last accepted sequence numbers |
| `<DATA_DIR>/ingest-fallback.log` | JSONL fallback log when the ingest queue overflows |
