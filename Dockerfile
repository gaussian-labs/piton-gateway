FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/piton ./cmd/piton

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/piton /piton
EXPOSE 4040
ENTRYPOINT ["/piton"]
CMD ["serve"]
