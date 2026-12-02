# Build the ride POC. The TIDAL token is never copied in: it comes from a Fly secret at runtime.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod ./
COPY internal ./internal
COPY cmd/ridepoc ./cmd/ridepoc
RUN CGO_ENABLED=0 go build -o /out/ridepoc ./cmd/ridepoc

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=build /out/ridepoc /app/ridepoc
COPY ride-display.html /app/ride-display.html
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/app/ridepoc"]
CMD ["-playlist", "288e23ec-e497-4cc6-acb8-6297034433bb", "-display", "/app/ride-display.html", "-token", "/app/.tidal-token.json"]
