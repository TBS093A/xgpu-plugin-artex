# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **release:** keep ghcr.io login active for SLSA OCI provenance attestation (#25)

### Security
- **security:** add SECURITY.md, CODEOWNERS, Dependabot, and SLSA/Cosign release attestations (#19)

## [v0.9.1] - 2026-12-30

### Other
- **license:** relicense to GNU AGPL-3.0 (#18)

## [v0.9.0] - 2026-12-30

### Added
- **artex:** deterministic HTTP/SAST scanners, signed Alertmanager/Loki webhook & SARIF 2.1.0 export (#17)

## [v0.8.0] - 2026-12-30

### Added
- **artex:** Blue-Team auto-remediation, signed OTel/Loki alert triage, swarm inspect & manifest v1.3.0 (#16)

## [v0.7.0] - 2026-12-30

### Added
- **artex:** Core PLG03 Harness capability proxy & operator-attested SEC08 digest admission in artex.authorize (#15)

## [v0.6.0] - 2026-12-30

### Added
- **artex:** scoped Red/Blue/Purple security swarm, durable store, optional Harness PLG03 DRY bridge & full UI (#14)

## [v0.5.1] - 2026-12-17

### Other
- Merge pull request #11 from TBS093A/chore/ai-workflow
- **ci:** take the gate scripts from TBS093A/xgpu-ci (d0849f63) (#12)
- **ai:** let the reviewer navigate with rag-local
- manifest contract against Core develop, coverage floor; CLAUDE.md and reviewer

## [v0.5.0] - 2026-12-11

### Added
- **ui:** dashboard section in crimson

### Other
- Merge pull request #10 from TBS093A/feat/dashboard-section

## [v0.4.0] - 2026-12-11

### Added
- **image:** container image, built and smoke-tested in pre-merge, published on release

### Other
- Merge pull request #9 from TBS093A/feat/container-image

## [v0.3.2] - 2026-12-11

### Fixed
- **security:** fail closed without XGPU_DELEGATION_SECRET; insecure dev mode only explicitly

### Other
- Merge pull request #8 from TBS093A/fix/delegation-fail-closed

## [v0.3.1] - 2026-12-11

### Fixed
- **security:** defer default app startup check to ASGI lifespan so explicit secret injection works (#7)

## [v0.3.0] - 2026-12-11

### Added
- **security:** require XGPU_DELEGATION_SECRET at startup in production (#6)

## [v0.2.1] - 2026-12-11

### Other
- **pre-merge:** upload merged gate-results.json artifact for async agent callbacks (#5)

## [v0.2.0] - 2026-12-11

### Added
- **artex:** add FastAPI HTTP plugin service with receiver-side Core delegation verification

### Fixed
- **artex:** export __version__ in xgpu_artex package

### Other
- Merge pull request #4 from TBS093A/feat/artex-http-service-and-delegation

## [v0.1.1] - 2026-12-11

### Other
- Merge pull request #3 from TBS093A/chore/rename-to-xgpu-plugin-artex
- align package metadata, workflows and docs with TBS093A/xgpu-plugin-artex

## [v0.1.0] - 2026-12-11

### Added
- **artex:** implement scoped engagements, findings/retest, Pod-Artex shadow/TTL defense & red/blue eval gates (Stage A1, A2)

### Other
- Merge pull request #2 from TBS093A/chore/standardize-ci-and-gplv3
- **ci:** standardize pre-merge/post-merge/release gates and add GNU GPLv3 LICENSE
- Merge pull request #1 from TBS093A/feat/a1-a2-artex-and-pod-defense
- initialize xgpu-artex repository
