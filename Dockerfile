FROM --platform=$BUILDPLATFORM golang:1.26 AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY templates ./templates
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o waiteway .

FROM alpine:3.22

RUN apk add --no-cache ca-certificates \
    && adduser -D -H -u 65532 waiteway \
    && mkdir /data \
    && chown waiteway /data
WORKDIR /app
COPY --from=builder /app/waiteway .

USER waiteway

EXPOSE 8080 9090

ENTRYPOINT ["./waiteway"]
CMD ["/data/waiteway.db"]
