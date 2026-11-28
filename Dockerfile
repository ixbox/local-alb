FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/local-alb .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/local-alb /local-alb
ENV LISTEN_ADDR=:8080 ALB_KEY_FILE=/data/alb-key.pem
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/local-alb"]
CMD ["run"]
