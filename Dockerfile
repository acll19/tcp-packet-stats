FROM golang:1.26.4 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/tcp-packet-stats .

FROM scratch
COPY --from=build /out/tcp-packet-stats /tcp-packet-stats
ENTRYPOINT ["/tcp-packet-stats"]
