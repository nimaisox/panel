# PasarGuard

PasarGuard is a proxy-management panel with a web dashboard, an HTTP API, PostgreSQL-backed account management, and optional gRPC synchronization with supported Xray nodes.

> **Go migration status:** This branch contains an ongoing Go backend migration. It is not yet a drop-in replacement for every feature in the existing Python application. Review the supported functionality and operational limitations below before using it in production.

## Project scope

The Go migration is intentionally focused on the panel backend and its PostgreSQL data store.

- **Database:** PostgreSQL only. SQLite, MySQL, MariaDB, and TimescaleDB are not supported by this Go backend.
- **WireGuard:** Not implemented as a Go panel feature and not part of this migration.
- **Telegram:** No Telegram bot, Telegram commands, or Telegram notifications are included.
- **Node communication:** Optional direct gRPC over TLS for supported Xray nodes. REST-based node delivery is not implemented in this Go migration.

The existing database schema may retain legacy columns and tables for compatibility with existing PasarGuard data. Their presence does not mean that the corresponding feature is implemented in the Go backend.

## Current capabilities

The migration currently includes:

- A Go HTTP server and the compiled web dashboard.
- PostgreSQL connection handling and an embedded initial schema.
- Owner initialization, JWT-based owner authentication, and restricted API-key authentication for active owner accounts.
- User, group, host, subscription, and system API functionality implemented in this branch.
- Read-only operation by default, with explicit write-mode opt-in.
- API keys currently require write mode for atomic request accounting and are accepted only for active owners with inherited permissions. Custom API-key permissions and non-owner API keys remain disabled until endpoint-level RBAC is implemented.
- Optional gRPC node registration, synchronization, and traffic accounting for supported Xray nodes.
- User expiry, traffic-limit processing, usage history, and queued next-plan activation, including User Template activation.
- Automated Go formatting, static analysis, and PostgreSQL-backed tests.

This list describes the current migration work, not feature parity with the Python application. Some endpoints and workflows remain incomplete.

## Requirements

- Go **1.25.5** or newer.
- PostgreSQL **17** is used by the migration CI tests. A compatible supported PostgreSQL server is required at runtime.
- Bun, if you want to build the dashboard locally.
- Docker, if you prefer the container image.

## Configuration

Set `DATABASE_URL` to a PostgreSQL connection string:

```bash
export DATABASE_URL='postgresql://panel:YOUR_PASSWORD@127.0.0.1:5432/panel?sslmode=disable'
```

Use a properly secured PostgreSQL connection in production. URL-encode special characters in the username or password.

The Go backend accepts PostgreSQL URLs beginning with `postgres://` or `postgresql://`. It does not open SQLite files or connect to MySQL-compatible databases.

## Initialize a new database

Create an empty PostgreSQL database and a database role with the required permissions. Build the backend and initialize the owner account:

```bash
go build -o panel-go .

read -rs -p 'Owner password: ' PANEL_OWNER_PASSWORD
export PANEL_OWNER_PASSWORD
./panel-go -init-owner owner
unset PANEL_OWNER_PASSWORD
```

The owner password must be between 12 and 72 bytes. Run `-init-owner` only once against a new, empty database. The command creates the initial schema, JWT signing key, and owner account.

Do not run initialization against a database containing existing application data.

## Build and run

Build the dashboard:

```bash
cd dashboard
bun install --frozen-lockfile
VITE_BASE_API=/ bun run build
cd ..
```

Start the panel in its default read-only mode:

```bash
./panel-go -listen 127.0.0.1:8080 -dashboard dashboard/build
```

The dashboard is available at `/dashboard/`; the health endpoint is `/health`.

### Write mode

The server is read-only unless explicitly started with `-write`:

```bash
./panel-go -listen 127.0.0.1:8080 -dashboard dashboard/build -write
```

### Optional Xray node synchronization

For supported gRPC Xray nodes, enable node synchronization explicitly:

```bash
./panel-go -listen 127.0.0.1:8080 -dashboard dashboard/build -write -sync-nodes
```

Traffic accounting can be enabled with `-collect-usage` as well:

```bash
./panel-go -listen 127.0.0.1:8080 -dashboard dashboard/build -write -sync-nodes -collect-usage
```

Before enabling traffic accounting, stop any other process that collects or resets the same node counters. Do not run the Go and Python node synchronizers against the same nodes at the same time. Only use full node synchronization on nodes whose complete user list is managed by this panel.

## Docker

Build the image:

```bash
docker build -t pasarguard-go .
```

Run it with a reachable PostgreSQL database:

```bash
docker run --rm \
  -p 127.0.0.1:8080:8080 \
  -e DATABASE_URL='postgresql://panel:YOUR_PASSWORD@host.docker.internal:5432/panel?sslmode=disable' \
  pasarguard-go
```

The image builds and serves the dashboard and listens on port `8080`. The database must be provisioned separately; the container does not start a database server or initialize an owner automatically.

For Docker Compose, copy `.env.example` to `.env`, set `DATABASE_URL`, and review the published port before starting the service:

```bash
docker compose build
docker compose up -d
```

Terminate TLS at a reverse proxy in front of the panel. Do not expose the plain HTTP listener directly to the public internet.

## Tests and checks

The Go migration workflow runs against PostgreSQL 17 and checks formatting, static analysis, and tests with the race detector:

```bash
gofmt -w .
go vet ./...
PANEL_TEST_DSN='postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable' go test -race -count=1 ./...
```

A PostgreSQL server must be available for the test command. The GitHub Actions workflow provisions one automatically.

## Operational notes

- This migration branch is separate from the default branch.
- Back up PostgreSQL before testing against any database containing important data.
- Start in read-only mode and validate the API and dashboard before enabling writes or node synchronization.
- The Go backend does not run the Python application, Telegram bot, or WireGuard service.
- Do not assume complete API or feature parity until the remaining migration work and regression tests are finished.

## License

See [LICENSE](LICENSE).
