# 公式イメージ（design.md 11.11、13.8、ADR 0073）。
#   全部入り: docker build -t iam .
#   最小構成: docker build --build-arg BUILD_SPEC=build/minimal.yaml -t iam:minimal .
# 自分の構成は build.yaml を置いて BUILD_SPEC に指定する。

# 本人の画面（web/account）と運営者の画面（web/console）をビルドする（ADR 0144）。出力は環境によらないので、ビルドする側の
# 環境で 1 度だけ動かす。
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS web
WORKDIR /src/web/account
COPY web/account/package.json web/account/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
WORKDIR /src/web/console
COPY web/console/package.json web/console/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/scripts/ /src/web/scripts/
COPY web/account/ /src/web/account/
COPY web/console/ /src/web/console/
RUN cd /src/web/account && npm run build && cd /src/web/console && npm run build

# Go もビルドする側の環境で動かし、出す先の環境向けに作る（ほかの環境のまねをせずに済む）。
FROM --platform=$BUILDPLATFORM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY . .
COPY --from=web /src/server/app/accountweb/ ./server/app/accountweb/
COPY --from=web /src/server/app/consoleweb/ ./server/app/consoleweb/
ARG BUILD_SPEC=""
ARG VERSION=dev
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
# manifest.json は動かして取り出すので、同じ構成のものをビルドする側の環境向けにも作る（iam build は GOOS・GOARCH を引き継ぐ）。
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod \
    cd cmd/iam && \
    go build -trimpath -ldflags "-X main.version=$VERSION" -o /tmp/iam . && \
    if [ -n "$BUILD_SPEC" ]; then \
      GOOS=$TARGETOS GOARCH=$TARGETARCH /tmp/iam build -f "/src/$BUILD_SPEC" -o /out/iam -version "$VERSION" && \
      /tmp/iam build -f "/src/$BUILD_SPEC" -o /tmp/iam-spec -version "$VERSION" && mv /tmp/iam-spec /tmp/iam; \
    else \
      GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-X main.version=$VERSION" -o /out/iam .; \
    fi && \
    /tmp/iam version -manifest > /out/manifest.json && \
    cd /src && \
    go run ./scripts/licenses -o /out/THIRD_PARTY_LICENSES.txt \
      -web server/app/accountweb/assets/licenses.txt -web server/app/consoleweb/assets/licenses.txt /out/iam

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/iam /usr/local/bin/iam
COPY --from=build /out/manifest.json /usr/share/iam/manifest.json
# iam のライセンスと、バイナリに入っている依存先のライセンス文（design.md 13.8）
COPY LICENSE /usr/share/iam/LICENSE
COPY --from=build /out/THIRD_PARTY_LICENSES.txt /usr/share/iam/THIRD_PARTY_LICENSES.txt
USER nonroot:nonroot
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/iam"]
CMD ["serve", "-config", "/etc/iam/iam.yaml"]
