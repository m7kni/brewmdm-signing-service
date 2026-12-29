set shell := ["bash", "-euo", "pipefail", "-c"]

import 'semconv.just'

# show the task surface
default:
    @just --list

# install the pre-push hook, then the Node toolchain
setup:
    if git rev-parse --git-dir >/dev/null 2>&1; then git config core.hooksPath .githooks; fi
    npm ci

# format Worker source in place
[group('dev')]
fmt:
    npx biome format --write .

# sweep the lines this branch adds for identifiers that must not be published
[group('check')]
privacy:
    python3 .github/privacy/sweep

# verify formatting without changing files
[group('check')]
[no-exit-message]
fmt-check:
    npx biome format .
    just --fmt --check

# static analysis on the Worker source
[group('check')]
[no-exit-message]
lint: lint-workflows
    npx biome lint .

# validate the workflows
[group('check')]
[no-exit-message]
lint-workflows:
    arbitre --profile correctness .github/workflows/ci.yml .github/workflows/deploy.yml .github/workflows/pr-metadata.yml .github/workflows/release-please.yml .github/workflows/workflow-policy.yml

# typecheck the Worker source and its tests
[group('check')]
[no-exit-message]
typecheck:
    npx tsc --noEmit

# detect unused files, dependencies and exports
[group('check')]
[no-exit-message]
knip:
    npx knip --treat-config-hints-as-errors

# run the Worker test suite
[group('check')]
[no-exit-message]
test filter="":
    npx vitest run {{ filter }}
    if [[ -z {{ quote(filter) }} ]]; then node --test test/restore.node.mjs; fi

# dry-run the Worker bundle
[group('build')]
[no-exit-message]
build:
    npx wrangler deploy --dry-run --outdir dist

# regenerate committed generated files: the Worker environment types
[group('gen')]
gen:
    npx wrangler types

# the full gate, and the pre-commit bar
[group('check')]
check: fmt-check lint typecheck knip build test

# the fast pre-push tier: format, lint, typecheck, knip and unit tests, without the bundle dry-run
[group('check')]
check-fast: fmt-check lint typecheck knip test

# apply the signing registry migrations to the database named in wrangler.production.toml
[group('infra')]
db-migrate:
    npx wrangler d1 migrations apply REGISTRY --remote --config wrangler.production.toml

# export the deployed signing registry to a local SQL file for off-Cloudflare archival
[group('infra')]
db-export output:
    npx wrangler d1 export REGISTRY --remote --config wrangler.production.toml --output {{ quote(output) }}

# verify a version 2 registry snapshot and write a private SQL file without connecting to D1
[group('infra')]
db-restore-sql snapshot sha256 output:
    @node tools/restore.mjs {{ quote(snapshot) }} {{ quote(sha256) }} {{ quote(output) }}

# write wrangler.production.toml from deployment variables in the environment (docs/self-hosting.md lists them)
[group('release')]
production-config:
    node tools/production-config.mjs

# deploy the signing Worker from wrangler.production.toml (your own copy; see docs/self-hosting.md)
[group('release')]
deploy:
    npx wrangler deploy --config wrangler.production.toml

# GitHub issues and the m7kni Project; maintainers only (needs the tracker tools and credentials)
[group('tracker')]
[positional-arguments]
tracker *args:
    #!/usr/bin/env bash
    set -euo pipefail
    export TRACKER_REPO=m7kni/brewmdm-signing-service TRACKER_PROJECT_OWNER=m7kni TRACKER_PROJECT=2
    export TRACKER_ISSUE_IDENTITY=app TRACKER_PROJECT_IDENTITY=user
    exec tracker-with-token "$@"
