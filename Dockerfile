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
COPY web/account/ /src/web/account/
COPY web/console/ /src/web/console/
RUN cd /src/web/account && npm run build && cd /src/web/console && npm run build

FROM golang:1.27@sha256:2920bb124f1a2e12a1d39f0cab756ae0068441ee1da7655dec7f5e374944095b AS build
WORKDIR /src
COPY . .
COPY --from=web /src/server/app/accountweb/ ./server/app/accountweb/
COPY --from=web /src/server/app/consoleweb/ ./server/app/consoleweb/
ARG BUILD_SPEC=""
ARG VERSION=dev
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod \
    cd cmd/iam && \
    if [ -n "$BUILD_SPEC" ]; then \
      go run . build -f "/src/$BUILD_SPEC" -o /out/iam -version "$VERSION"; \
    else \
      go build -trimpath -ldflags "-X main.version=$VERSION" -o /out/iam .; \
    fi && \
    /out/iam version -manifest > /out/manifest.json && \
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
