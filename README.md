# junos4noob

**A standalone, dependency-free visual rule builder for Juniper SRX
(Junos) — turns "let my service in `dev` talk to the API in `dmz` on port
8443" into a ready-to-review `set` command block, no Junos knowledge
required.**

```
go build .          # zero external dependency, stdlib only (see go.mod)
go vet ./...          # clean
go test ./...          # clean
```

## Why

This tool is aimed at people who need a firewall rule but have no reason
to know Junos: developers, mostly. It hides zone syntax, address-book
syntax, and application/protocol vocabulary behind a small wizard —
pick where the traffic comes from, where it goes, and what it is — and
writes the `set` commands for you, pre-drafted for the network team to
review.

**It never pushes anything to a device.** Every command it produces is
meant to be reviewed and loaded manually (`configure private`, then
`commit check`), exactly like the tools it's a companion to.

## Relationship to srxtool-go

junos4noob is **its own repository/module** — it does not import
[srxtool-go](../srxtool-go)'s code and has zero build-time dependency on
it. The only connection is a **data contract**: this tool's zone/object/
application pickers are populated by uploading, in the browser, the
inventory JSON that srxtool-go's own "Analyze" page lets you download
(`.../inventory/report.json`) — or the equivalent produced by
`srxtool inventory config.xml --json`. That file is parsed **entirely
client-side**, in `web/app.js`; this server never sees it, stores it, or
does anything with it beyond serving the static wizard page.

Concretely, the expected shape is:

```jsonc
{
  "zones": { "trust": { ... }, "dmz": { ... } },
  "address_objects": [
    { "name": "SRV-WEB-1", "prefix": "10.10.10.5/32", "zones": ["trust"], ... }
  ],
  "application_objects": [
    { "name": "APP-CUSTOM-8443", "protocol": ["tcp"], "destination_port": ["8443"] }
  ],
  "application_sets": [ { "name": "APP-SET-WEB", "applications": ["..."] } ]
}
```

If srxtool-go's inventory export ever changes this shape, only
`web/app.js`'s parsing needs updating — nothing in this repo imports
srxtool-go, so there is no compile-time coupling to break.

## How it works

1. **Import an inventory.** Drop the `report.json` file in the browser.
   Parsed in-memory, never uploaded.
2. **Build the rule.** Pick a source zone and destination zone (from the
   inventory), add source/destination objects (existing ones from the
   inventory, brand-new ones via a small dialog, or "any"), add one or
   several protocols/applications (any mix of existing applications and
   freshly-defined ones, or "any"), name the rule, and choose `permit` or
   `deny`.
3. **Get the commands.** A ready-to-copy `set` block, plus its exact
   rollback (`delete ...`), downloadable as `.set` files.

A dark theme is the default; the toggle in the top-right corner switches
to a cream/light theme (preference remembered in the browser).

New address objects are always created in the **local address book of
the zone they're used from** (source objects in the source zone's book,
destination objects in the destination zone's book) — deliberately not a
choice offered to the operator, since it has no bearing on whether the
rule works and is exactly the kind of decision this tool exists to
remove.

### Why `permit`/`deny` only, not `reject`

Junos also has `reject`, which behaves differently from `deny`: it
actively answers the caller (a TCP RST or an ICMP unreachable) instead of
silently dropping the packet. That's a real trade-off — `reject` is
friendlier to the calling application's timeout behavior but reveals the
firewall's presence; `deny` is stealthier but the caller just hangs. It
isn't a syntax question, so it isn't offered here: the wizard exposes
exactly "allow it" or "block it", and whoever owns the firewall makes the
`deny`-vs-`reject` call at review time.

## Endpoint

The server exposes exactly one API route, stateless:

```
POST /api/generate
```

See `builder.go` (`Request`/`Result` types, `GenerateRule`) for the exact
JSON shape and `main.go`'s `handleGenerate` for how it's wired. No
session, no file on disk, no re-parsing of any configuration — it only
ever turns the operator's picks into commands.

## Running it

```sh
# Pure binary, no Docker
go build -o junos4noob .
J4N_HOST=127.0.0.1 J4N_PORT=8090 ./junos4noob
# -> http://127.0.0.1:8090

# Or via Docker (localhost only, see docker-compose.yml)
docker compose up --build
```

Environment variables: `J4N_HOST` (default `127.0.0.1`), `J4N_PORT`
(default `8090`).

**No authentication.** Like srxtool-go, this is meant to run locally or
on a trusted LAN, for a handful of developers — the network boundary
(localhost-only port binding, see `docker-compose.yml`) is the actual
security boundary. Don't expose it to the open internet as-is.

## Layout

```
go.mod              module junos4noob, go 1.22, no external dependency
main.go              HTTP server: static frontend, /api/generate, /healthz,
                       rate limiting, security headers
builder.go            GenerateRule — the whole rule-generation logic,
                       pure function, no I/O
builder_test.go
names.go              Junos-safe name quoting/validation (small, self-
                       contained — no import from srxtool-go)
web/                  static frontend: index.html, app.js, style.css —
                       vanilla HTML/CSS/JS, no framework, no build step
Dockerfile
docker-compose.yml
docs/guide-fr.md      French quick-start guide for end users
```

## What it deliberately does not do

- It does not push anything to a device.
- It does not read or generate a full Junos configuration — only one
  policy (plus the objects it needs) at a time.
- It does not validate that picked zones/objects still exist on a live
  device — only against whatever inventory JSON you last imported. If
  the real configuration changed since that export, re-export it first.
- It does not detect shadowing/overlap against existing policies (e.g.
  "a broader rule already permits this") — that's left to the reviewer.
