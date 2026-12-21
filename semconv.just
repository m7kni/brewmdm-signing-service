# OpenTelemetry Weaver recipes for TypeScript semconv generation and drift checks.
# Uses `docker create` + `docker cp` + `docker start -a` instead of `-v` bind mounts so
# recipes work inside Docker-out-of-Docker CI runners (where host paths differ from the
# runner container's workspace).

# renovate: datasource=docker depName=otel/weaver
weaver_version := "v0.30.0@sha256:1a9837faa7794f8a69f2bfe1f79be5cf5bd0055a07d4b38b8b4ec4cb961070e2"
weaver_image := "otel/weaver:" + weaver_version

# Check the telemetry registry and regenerate worker/semconv.ts and docs/telemetry.md
[group('gen')]
semconv:
    #!/usr/bin/env bash
    set -euo pipefail
    cids=()
    tmp_dirs=()
    cleanup() {
        for cid in "${cids[@]+"${cids[@]}"}"; do
            docker rm -f "$cid" >/dev/null 2>&1 || true
        done
        for d in "${tmp_dirs[@]+"${tmp_dirs[@]}"}"; do
            rm -rf "$d"
        done
    }
    trap cleanup EXIT

    run_weaver_gen() {
        local target="$1"
        local dest="$2"
        local out_seed
        out_seed=$(mktemp -d)
        tmp_dirs+=("$out_seed")
        chmod 0777 "$out_seed"
        local cid
        cid=$(docker create -u "$(id -u):$(id -g)" -e HOME=/tmp -w /tmp/telemetry "{{ weaver_image }}" \
            registry generate -r registry -t templates "$target" /tmp/out)
        cids+=("$cid")
        docker cp "{{ justfile_directory() }}/telemetry/." "$cid:/tmp/telemetry"
        docker cp "$out_seed" "$cid:/tmp/out"
        docker start -a "$cid"
        docker cp "$cid:/tmp/out/." "$dest"
    }

    mkdir -p "{{ justfile_directory() }}/worker" "{{ justfile_directory() }}/docs"
    check_cid=$(docker create -u "$(id -u):$(id -g)" -e HOME=/tmp -w /tmp/telemetry "{{ weaver_image }}" \
        registry check -r registry)
    cids+=("$check_cid")
    docker cp "{{ justfile_directory() }}/telemetry/." "$check_cid:/tmp/telemetry"
    docker start -a "$check_cid"

    run_weaver_gen ts "{{ justfile_directory() }}/worker"
    run_weaver_gen markdown "{{ justfile_directory() }}/docs"
    npx biome format --write "{{ justfile_directory() }}/worker/semconv.ts"

# Fail if the telemetry registry is invalid or the generated TS constants or Markdown docs drifted
[group('check')]
[no-exit-message]
semconv-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cids=()
    tmp_dirs=()
    cleanup() {
        for cid in "${cids[@]+"${cids[@]}"}"; do
            docker rm -f "$cid" >/dev/null 2>&1 || true
        done
        for d in "${tmp_dirs[@]+"${tmp_dirs[@]}"}"; do
            rm -rf "$d"
        done
    }
    trap cleanup EXIT

    tools_dir="{{ justfile_directory() }}/.tools"
    mkdir -p "$tools_dir"
    out=$(mktemp -d "${tools_dir}/semconv-check.XXXXXX")
    tmp_dirs+=("$out")
    mkdir -p "$out/ts" "$out/markdown"

    run_weaver_gen() {
        local target="$1"
        local dest="$2"
        local out_seed
        out_seed=$(mktemp -d)
        tmp_dirs+=("$out_seed")
        chmod 0777 "$out_seed"
        local cid
        cid=$(docker create -u "$(id -u):$(id -g)" -e HOME=/tmp -w /tmp/telemetry "{{ weaver_image }}" \
            registry generate -r registry -t templates "$target" /tmp/out)
        cids+=("$cid")
        docker cp "{{ justfile_directory() }}/telemetry/." "$cid:/tmp/telemetry"
        docker cp "$out_seed" "$cid:/tmp/out"
        docker start -a "$cid"
        docker cp "$cid:/tmp/out/." "$dest"
    }

    check_cid=$(docker create -u "$(id -u):$(id -g)" -e HOME=/tmp -w /tmp/telemetry "{{ weaver_image }}" \
        registry check -r registry)
    cids+=("$check_cid")
    docker cp "{{ justfile_directory() }}/telemetry/." "$check_cid:/tmp/telemetry"
    docker start -a "$check_cid"

    run_weaver_gen ts "$out/ts"
    run_weaver_gen markdown "$out/markdown"
    npx biome format --stdin-file-path worker/semconv.ts < "$out/ts/semconv.ts" > "$out/ts/semconv.ts.fmt"
    mv "$out/ts/semconv.ts.fmt" "$out/ts/semconv.ts"
    diff -u "{{ justfile_directory() }}/worker/semconv.ts" "$out/ts/semconv.ts"
    diff -u "{{ justfile_directory() }}/docs/telemetry.md" "$out/markdown/telemetry.md"
    echo "semconv: generated files are current"

# Check emitted telemetry against telemetry/registry (OTLP listener or stdin JSON samples)
[group('check')]
[no-exit-message]
semconv-live-check source="otlp" timeout="30":
    #!/usr/bin/env bash
    set -euo pipefail
    cid=""
    cleanup() {
        if [ -n "$cid" ]; then
            docker rm -f "$cid" >/dev/null 2>&1 || true
        fi
    }
    trap cleanup EXIT

    if [ "{{ source }}" = "stdin" ]; then
        cid=$(docker create -i -u "$(id -u):$(id -g)" -e HOME=/tmp -w /tmp/telemetry "{{ weaver_image }}" \
            registry live-check -r registry --input-source stdin --input-format json --no-stream)
        docker cp "{{ justfile_directory() }}/telemetry/." "$cid:/tmp/telemetry"
        docker start -a -i "$cid"
    else
        cid=$(docker create -u "$(id -u):$(id -g)" -e HOME=/tmp -w /tmp/telemetry \
            -p 127.0.0.1:4317:4317 \
            -p 127.0.0.1:4318:4318 \
            -p 127.0.0.1:4320:4320 \
            "{{ weaver_image }}" \
            registry live-check -r registry --input-source otlp --otlp-grpc-address 0.0.0.0 --otlp-http-port 4318 --admin-port 4320 --inactivity-timeout "{{ timeout }}")
        docker cp "{{ justfile_directory() }}/telemetry/." "$cid:/tmp/telemetry"
        docker start -a "$cid"
    fi
