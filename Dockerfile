FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /postern ./cmd/postern
# postern-agent, handed out to your app servers from Apps → Servers.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /agent/postern-agent-linux-amd64 ./cmd/postern-agent && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /agent/postern-agent-linux-arm64 ./cmd/postern-agent

# Alpine (not distroless) so gateway mode has the nft tool.
FROM alpine:3.20
# git (with git-http-backend) hosts the Code section's repositories.
# docker-cli runs Actions jobs when the Docker socket is mounted (see compose.yaml).
RUN apk add --no-cache nftables ca-certificates git docker-cli
COPY --from=build /postern /usr/local/bin/postern
COPY --from=build /agent /usr/local/share/postern
ENTRYPOINT ["/usr/local/bin/postern"]
