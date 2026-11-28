FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /postern ./cmd/postern

# Alpine (not distroless) so gateway mode has the nft tool.
FROM alpine:3.20
# git (with git-http-backend) hosts the Code section's repositories.
# docker-cli runs Actions jobs when the Docker socket is mounted (see compose.yaml).
RUN apk add --no-cache nftables ca-certificates git docker-cli
COPY --from=build /postern /usr/local/bin/postern
ENTRYPOINT ["/usr/local/bin/postern"]
