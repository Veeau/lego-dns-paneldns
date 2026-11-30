# lego DNS provider for PanelDNS

[![CI](https://github.com/hostingsimple/lego-dns-paneldns/actions/workflows/ci.yml/badge.svg)](https://github.com/hostingsimple/lego-dns-paneldns/actions/workflows/ci.yml) [![License](https://img.shields.io/github/license/hostingsimple/lego-dns-paneldns)](LICENSE) ![lego](https://img.shields.io/badge/lego-DNS--01-green)

Go library and exec binary that lets [lego](https://github.com/go-acme/lego) — and any tool built on it (Traefik, Nginx Proxy Manager, Coolify, Caprover) — complete ACME DNS-01 challenges using [PanelDNS](https://paneldns.com).

## API token

Create an API token in PanelDNS with these scopes:

- `zones:read` — find the zone that holds the challenge name
- `records:read` — find the TXT record again at cleanup
- `records:write` — create and delete the TXT record

Tokens look like `12|pdns_…`. Quote the value in shells and `.env` files, because `|` is the pipe character.

If your organisation requires approval for record changes, use a token whose user can write records without approval. A queued change (HTTP 202) is reported as an error, because the challenge cannot pass until the record exists.

## Traefik

Traefik runs lego's `exec` provider, which calls the binary set in `EXEC_PATH`. Put the binary inside the Traefik container (mount it or build it into the image) and set the environment variables on that container.

```yaml
# traefik.yml
certificatesResolvers:
  paneldns:
    acme:
      email: admin@example.com
      storage: /data/acme.json
      dnsChallenge:
        provider: exec
```

```yaml
# docker-compose.yml
services:
  traefik:
    image: traefik:v3
    volumes:
      - ./lego-dns-paneldns:/usr/local/bin/lego-dns-paneldns:ro
    environment:
      EXEC_PATH: /usr/local/bin/lego-dns-paneldns
      PANELDNS_URL: https://app.paneldns.com
      PANELDNS_TOKEN: "12|pdns_xxxx"

  app:
    labels:
      - "traefik.http.routers.app.tls.certresolver=paneldns"
      - "traefik.http.routers.app.tls.domains[0].main=*.example.com"
      - "traefik.http.routers.app.tls.domains[0].sans=example.com"
```

## lego CLI

```sh
PANELDNS_URL=https://app.paneldns.com \
PANELDNS_TOKEN='12|pdns_xxxx' \
EXEC_PATH=/usr/local/bin/lego-dns-paneldns \
lego --dns exec --email you@example.com \
     --domains example.com --domains '*.example.com' run
```

Both lego exec modes work: the default (`present <fqdn> <value>`) and `EXEC_MODE=RAW` (`present -- <domain> <token> <keyAuth>`).

## Download the exec binary

Pre-built binaries for Linux, macOS, and Windows are on the [Releases](https://github.com/hostingsimple/lego-dns-paneldns/releases) page. Archive names include the version, without the leading `v`:

```sh
# Linux amd64 example
VERSION=0.1.1   # the release you want, from the Releases page
curl -fsSL "https://github.com/hostingsimple/lego-dns-paneldns/releases/download/v${VERSION}/lego-dns-paneldns_${VERSION}_linux_amd64.tar.gz" \
  | sudo tar xz -C /usr/local/bin lego-dns-paneldns
lego-dns-paneldns --version
```

Other platforms: replace `linux_amd64` with `linux_arm64`, `darwin_amd64`, `darwin_arm64`, `windows_amd64` or `windows_arm64` (Windows archives are `.zip`). Check downloads against `checksums.txt` in the same release.

Or build it with Go:

```sh
go install github.com/hostingsimple/lego-dns-paneldns/cmd/lego-dns-paneldns@latest
```

## Use as a Go library

```go
import "github.com/hostingsimple/lego-dns-paneldns/paneldns"

cfg := paneldns.NewDefaultConfig() // reads the PANELDNS_* variables below
cfg.APIToken = "12|pdns_xxxx"

provider, err := paneldns.NewDNSProviderConfig(cfg)
if err != nil {
	return err
}
// provider implements challenge.Provider and challenge.ProviderTimeout
err = client.Challenge.SetDNS01Provider(provider)
```

## How it works

- The provider finds the zone by asking PanelDNS for each parent of the challenge name in turn (`GET /api/v1/zones?name=…`, exact match), longest first, so sub-zones held in PanelDNS win over their parents.
- If `_acme-challenge.<domain>` is a CNAME, lego follows it and the TXT record is written in the zone the CNAME points to, which must also be in PanelDNS.
- Cleanup deletes the record ID that Present created. In exec mode every call is a new process, so cleanup instead finds the TXT record by its value, reading every page of the zone's records.
- Requesting `example.com` and `*.example.com` together creates two TXT records at the same name; each cleanup removes only its own.
- If Present is retried after a response was lost (the record was created, but the request timed out), PanelDNS refuses the second create as a duplicate (`422`, `"reason": "duplicate_record"` with the existing `record_id`). The provider adopts that record, so the retry succeeds and cleanup deletes it. Against a PanelDNS that sends no `reason`, it finds the record by its value instead: a challenge value is a fresh random digest, so a TXT record holding it is the provider's own. Any other `422` is still an error.

## Environment variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `PANELDNS_TOKEN` | **Yes** | — | API token (`<id>\|pdns_…`) with `zones:read`, `records:read`, `records:write` |
| `PANELDNS_URL` | No | `https://app.paneldns.com` | PanelDNS instance URL |
| `PANELDNS_TTL` | No | `60` | TXT record TTL in seconds; values outside PanelDNS's 60–86400 are clamped |
| `PANELDNS_PROPAGATION_TIMEOUT` | No | `120` | Seconds to wait for DNS propagation (library mode; exec mode uses `EXEC_PROPAGATION_TIMEOUT`) |
| `PANELDNS_POLLING_INTERVAL` | No | `5` | Seconds between propagation checks (library mode; exec mode uses `EXEC_POLLING_INTERVAL`) |
| `PANELDNS_HTTP_TIMEOUT` | No | `30` | Seconds before an API request times out |

## Development

```sh
go vet ./...
go test ./...
```

Tests run against an in-memory stub of the PanelDNS v1 API (`internal/stub`); they never contact a real PanelDNS.

## Changes

- **0.1.1**: a retried Present adopts the TXT record an earlier, lost request created, instead of failing on PanelDNS's duplicate `422`; cleanup deletes it.
- **0.1.0**: first release.

## License

MIT
