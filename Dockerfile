FROM golang:1.27 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sablewarden ./cmd/sablewarden && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sablewarden /sablewarden
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV SABLEWARDEN_DATA_DIR=/data
VOLUME /data
EXPOSE 8080 9090
ENTRYPOINT ["/sablewarden"]
CMD ["run"]
