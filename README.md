# lego DNS provider for PanelDNS

[![CI](https://github.com/hostingsimple/lego-dns-paneldns/actions/workflows/ci.yml/badge.svg)](https://github.com/hostingsimple/lego-dns-paneldns/actions/workflows/ci.yml) [![License](https://img.shields.io/github/license/hostingsimple/lego-dns-paneldns)](LICENSE) ![lego](https://img.shields.io/badge/lego-DNS--01-green)

Go library and exec binary that lets [lego](https://github.com/go-acme/lego) — and any tool built on it (Traefik, Nginx Proxy Manager, Coolify, Caprover) — complete ACME DNS-01 challenges using [PanelDNS](https://paneldns.com).

## API token

Create the token with the **ACME DNS-01** preset (PanelDNS 3.159.0 or later):

1. In PanelDNS, go to **Settings → API tokens → New token**.
2. Under **Access**, choose **ACME DNS-01** and select the zones your certificates are for.
3. Create the token and copy it; it is shown only once. Tokens look like `12|pdns_…`. Quote the value in shells and `.env` files, because `|` is the pipe character.

The preset sets the scopes for you (`zones:read`, `records:read`, `records:write`) and limits the token to the zones you chose. In those zones it can only create and delete TXT records named `_acme-challenge` or `_acme-challenge.<anything>`. It cannot touch any other record, and every other zone is invisible to it, so a leaked token cannot be used to change your real DNS.

**Older PanelDNS (before 3.159.0)** has no presets. Create a full-scope token instead, with `zones:read`, `records:read` and `records:write`. It still works with this tool, but it can change any record in your account, so keep it in a secrets store.

**CNAME-delegated challenges.** If `_acme-challenge.example.com` is a CNAME to a name in another zone (for example `_acme-challenge.example.com CNAME _acme-challenge.other-zone.net`), the TXT record is written in the target zone. The token must reach that zone too: add it to the preset's zones, or use **Chosen zones and records** with a rule for the target zone and the name `_acme-challenge` (or `_acme-challenge.*`), type TXT, create and delete.

**If the token lacks access.** PanelDNS answers a zone or record outside the token's limits with `404`, as if it did not exist, so a missing zone can also mean the token was not given that zone. A write the token's rules refuse on a zone it can see answers `403` with `{"reason":"token_restricted"}`; the exec binary and the Go library reports it as `token_restricted` with a hint. Fix it by making a new token (restrictions are fixed when a token is created) that covers the zone, then update the stored token.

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
VERSION=0.1.2   # the release you want, from the Releases page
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
| `PANELDNS_TOKEN` | **Yes** | — | API token (`<id>\|pdns_…`), ideally made with the ACME DNS-01 preset (see [API token](#api-token)) |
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

- **0.1.2**: an error from a token limited to other records (PanelDNS `token_restricted`) now says so and points to the ACME DNS-01 preset; the README recommends that preset (PanelDNS 3.159.0+).
- **0.1.1**: a retried Present adopts the TXT record an earlier, lost request created, instead of failing on PanelDNS's duplicate `422`; cleanup deletes it.
- **0.1.0**: first release.

## License

MIT
