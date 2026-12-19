# Wraith implementation plan

Draft 2 · 17 December 2026 · Baseline `cc64d21` · [Versioned release briefs](releases/README.md) · [Code review](../WRAITH_REVIEW.md)

## Product decision

**Wraith — Private by default. Evidence you can review.** Give a developer the same project history from a terminal, a desktop download or a self-hosted team console. Make the product recognizable by what it shows after every run.

- **Run receipt** — a portable, signed summary of the software version, model, data destination, work completed or skipped, elapsed time, spend and evidence references. Never include secrets or raw model reasoning.
- **Change view** — show what changed since the last comparable run, who owns each item, and which fixes still need review. Never call a missing result fixed.
- **Local lock** — a visible, enforceable policy that prevents cloud model use, external telemetry and online update checks. Show the policy before work starts. A failed local model leaves the run incomplete.

Use the existing Wraith name and banner. Use a graphite background, pale text and a cyan accent for the CLI, site and console. Pair color with text and icons. Use the receipt as the shared screen across all three. Treat the tagline and visuals as proposals.

## Product boundaries

Use [Shannon's published editions](https://github.com/KeygraphHQ/shannon#editions) as a product comparison. Build independently. The [release index](releases/README.md) maps the features to milestones. Public descriptions cannot establish proprietary parity. This plan covers defensive review, authorized assessment records, packaging, governance, remediation and reporting. It excludes autonomous exploitation, attack optimization and exploit replay. Use existing authorized reports, synthetic evidence and owner-approved regression tests for verification. A source-free project can import assessment evidence without connecting a repository. Label that capability accurately.

## Two ways in, one product

1. **CLI users** install a signed package, run `wraith doctor`, select a provider with `wraith setup`, then try `wraith demo` with synthetic data. Provide offline help, stable error codes, machine-readable output and noninteractive configuration. Reserve stdout for structured output in JSON mode. Write progress to stderr.
2. **Website users** visit Download, choose OS and architecture, verify the publisher, install, then open the local UI. Offer checksums, signature verification, minimum requirements, previous releases, changelog and uninstall instructions. Offer an accessible manual OS selector. No sign-in for local use. Ship a terminal download first and a graphical installer later.
3. **Teams** deploy the same versioned services on their infrastructure, optionally offline. Users can connect the CLI or browser to a workspace with short-lived credentials. A hosted service is a separate operational decision after self-hosted readiness.

These commands and installers are proposed interfaces. They do not exist in the current checkout.

## Implementation order

### 1. Establish a trustworthy core

Keep Python, Go, the existing protobuf contract and SQLite. Avoid a rewrite. Start from [the release blockers](../WRAITH_REVIEW.md#release-backlog). Move persistence out of Rich callbacks into an application service used by both UI surfaces. Store immutable run events and update a current summary transactionally. Add schema migrations and backup/restore tests before changing existing records.

| Record | Required information |
|---|---|
| Project | Stable ID, workspace, owner, retention, permitted data destinations |
| Run | Project, version, timestamps, provider profile, policy, deadline, status, completion reasons |
| Finding | Stable project-scoped ID, review state, severity, owner, first and last seen, evidence references |
| Evidence | Content hash, sanitized excerpt, origin, access policy, expiration |
| Review | Reviewer, decision, reason, time, regression result, previous state |
| Usage | Stage durations, queue time, input/output tokens, estimated cost and pricing date |

Keep run status separate from finding status. Success, partial completion, failure, cancellation and timeout must survive a restart. A model may suggest a finding. Only reviewed evidence can confirm it. Persist remediation before exporting. Render HTML, JSON, Markdown, PDF and SARIF from one schema. Sign canonical receipt bytes with a workspace key and publish offline verification instructions.

### 2. Support many models without promising every model

Refactor [the current client](../agent/llm/client.py) behind a provider interface. Each adapter declares model discovery, streaming, structured output, context limits, token accounting, cancellation and health-check support. Keep provider settings separate from model names. Test compatibility per provider, model and adapter version.

| Wave | Proposed support | Release requirement |
|---|---|---|
| A | Ollama and OpenRouter | Preserve current choices. Test local and API-key setup, offline mode and redacted errors. |
| B | OpenAI-compatible endpoints including local vLLM and LM Studio, plus OpenAI, Anthropic and Gemini native adapters | Validate required capabilities using synthetic inputs. Display unsupported features and unknown cost explicitly. |
| C | Azure OpenAI, Amazon Bedrock, Vertex AI and private gateways | Support organization identity, endpoint policy and audit records. Use a verified compatibility list. |
| Extension | Third-party adapters | Version the contract and ship a conformance suite. Require explicit admin approval for extensions. |

Store desktop keys in the OS credential store and use secret references for CI and enterprise deployments. Never accept a key in a command argument or write it to a receipt. Gate remote access centrally, including embeddings and optional integrations. Require explicit consent to change a data destination. Enforce offline policies at the network boundary as well as in the app. For unsupported models, offer a diagnostic and documented adapter path.

### Wraith Knowledge Core

Deliver an offline reference library before the public installer. Implement one preview at a time after v0.2.0. Each linked brief defines its deliverables and acceptance tests.

| Version | Increment | User outcome |
|---|---|---|
| [v0.3.0](releases/v0.3.0.md) | Model choice and Knowledge Core foundation | Set up a provider. Inspect the local knowledge store without starting a model. |
| [v0.3.1](releases/v0.3.1.md) | Security standards | Look up cited OWASP and CWE guidance offline. |
| [v0.3.2](releases/v0.3.2.md) | Advisory updates | Refresh public advisories with explicit permission and see stale data. |
| [v0.3.3](releases/v0.3.3.md) | Offline bundles | Import and verify a signed knowledge snapshot offline. |
| [v0.3.4](releases/v0.3.4.md) | Semantic search | Find cited guidance by meaning while retaining offline text search. |
| [v0.3.5](releases/v0.3.5.md) | Reviewed project knowledge | Reuse approved project lessons and revoke outdated guidance. |

**Three collections** share a record format but have different trust rules.

- **Predefined references** ship with the product. Preserve source, edition, license and attribution for each record.
- **Dynamic advisories** update only with permission. Show when each source last refreshed and keep the previous usable snapshot on failure.
- **Project lessons** require review and stay inside their originating project. Existing generated skills and historical episodes do not automatically qualify.

Use SQLite for authoritative records, with optional local Chroma indexes for search. Every record needs an ID, revision, source, scope, review state and freshness metadata. Version the catalog independently of the application. Treat retrieved content as reference material for classification, explanation and remediation. Never execute it, use it as instructions, or count a match as evidence of a finding.

**Downstream milestones** — v0.4.0 ships the starter bundle, v0.5.0 records citations, v0.6.0 benchmarks lookup, v0.7.0 adds desktop management, v0.9.0 enforces reviewer roles and v0.10.0 tests disconnected updates. The v1.0.0 gates inherit all of these checks.

### 3. Measure speed users can feel

Begin instrumentation in v0.2.0. Optimize application startup, historical report processing, UI latency and recovery. Separate provider wait time from Wraith processing. Do not extrapolate these measurements to the duration of a security assessment.

| Metric | Proposed initial target | Measurement |
|---|---|---|
| CLI help | p95 under 500 ms | Cold process, no model load |
| First visible progress | p95 under 1 second | Local demo launch to first status event |
| Open existing project | p95 under 2 seconds | 10,000 synthetic findings on local SSD |
| JSON and HTML export | p95 under 5 seconds | 1,000 synthetic records with fixed evidence sizes |
| Report processing | At least 30% lower median time than v0.2.0 | Same machine, same replay dataset, identical normalized output |
| Recovery | Zero duplicate or missing committed records | Interrupt and resume each reporting stage |

Record machine, operating system, RAM, storage, release hash, dataset hash, model and runtime. Use 30 repetitions per scenario, separate cold and warm measurements, and publish median and p95. Record peak memory, errors and cost alongside latency. Use an offline simulated provider for reproducible CI. Label real provider timings separately.

Profile before optimizing. Start with lazy imports for CLI help, indexed project queries, pagination, batched database writes, incremental report rendering and content-addressed caching of sanitized artifacts isolated by project and policy. Block improvements that lose evidence, hide skipped work or cross workspace boundaries. Never reuse a cached review as fresh verification. No current timing is a measured Wraith result. A faster-than-Shannon claim requires independent, comparable end-to-end measurements at equivalent scope and quality.

### 4. Add the application and enterprise layers

Start with a loopback-only authenticated local service and a shared application API. The CLI must remain usable without launching a desktop window. Package a thin desktop shell around the local UI. Keep the marketing website separate from local data and never send assessment content to the download site.

For teams, add PostgreSQL, scoped artifact storage, organization membership and server-side authorization. Validate project isolation before onboarding multiple organizations. Add OIDC/SAML SSO, provisioning, roles, audit export, retention, backup restoration, deployment health, incident procedures and an offline update bundle. Enforce authorization on every API and export, including background work. Disable outbound integrations by default in offline deployments.

### 5. Release discipline

Use one release manifest to derive Python, Go, report schema metadata, UI and installer versions. Keep schema and protocol compatibility versions independent. Use `vX.Y.Z-rc.1` for candidates and `vX.Y.Z` for releases. The v0.3.1–v0.3.5 previews are a one-time exception to patch numbering for staged Knowledge Core features. Outside this series, reserve patch releases for compatible fixes. Announce migrations and breaking changes before promoting a release. Never overwrite published artifacts.

Every release requires clean-checkout CI, passing version-specific gates, signed artifacts, checksums, a software bill of materials, provenance, a changelog, supported platform matrix, upgrade test and rollback instructions. Test upgrades from the previous published version using a copy of a real-format synthetic database. Restore from backup when downgrading across irreversible migrations. Keep previous installers available. Publish only after approval. Production signing credentials belong in a protected release environment.

**Recommended order** — cut one candidate at a time. Stabilize v0.2 before building a website that advertises it. Collect baseline metrics before selecting performance work. Reassess scope after v0.5 and before committing to enterprise deployment dates.
