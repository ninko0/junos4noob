# junos4noob — standalone, stdlib-only Go binary. Multi-stage build so the
# final image ships no Go toolchain, no shell tools beyond what's needed.
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -o /out/junos4noob .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/junos4noob /junos4noob
USER nonroot:nonroot
EXPOSE 8090
ENV J4N_HOST=0.0.0.0
ENV J4N_PORT=8090
ENTRYPOINT ["/junos4noob"]
