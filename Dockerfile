FROM golang:1.25-alpine AS backend
RUN --mount=type=tmpfs,target=/tmp --mount=type=bind,target=/src --mount=type=secret,id=ca,target=/etc/ssl/certs/ca-certificates.crt cd /src && GOCACHE=/tmp/cache GOPATH=/tmp/go CGO_ENABLED=0 go build -trimpath -o /panel .

FROM oven/bun:1 AS ui
WORKDIR /src/dashboard
COPY dashboard/ ./
RUN --mount=type=secret,id=ca,target=/run/secrets/ca if [ -f /run/secrets/ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/ca; fi; bun install --frozen-lockfile && VITE_BASE_API=/ bun run build && cp build/index.html build/404.html

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=backend /panel /panel
COPY --from=ui /src/dashboard/build /dashboard
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["/panel", "-healthcheck"]
ENTRYPOINT ["/panel"]
CMD ["-listen", "0.0.0.0:8080", "-dashboard", "/dashboard"]
