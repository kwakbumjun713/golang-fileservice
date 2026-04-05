FROM golang:1.24-alpine AS builder
WORKDIR /app
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o fileshare .

FROM alpine:3.20
RUN apk --no-cache add ca-certificates
WORKDIR /app
COPY --from=builder /app/fileshare .
COPY templates/ templates/
COPY static/ static/
RUN mkdir -p uploads
EXPOSE 8080
CMD ["./fileshare"]
