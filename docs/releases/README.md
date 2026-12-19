# Wraith release train

[Implementation plan](../IMPLEMENTATION_PLAN.md) · [Baseline review](../../WRAITH_REVIEW.md)

v0.2.0 is in progress with open release gates. Later entries are planned. No tags, installers or releases have been published by this plan. Each version inherits the previous release's gates. v0.1.0 is the version in source.

| Version | Theme | Channel | User outcome |
|---|---|---|---|
| [v0.2.0](v0.2.0.md) | Reliable core | Developer preview | Reproduce a clean build and trust the final run status. |
| [v0.3.0](v0.3.0.md) | Model choice and Knowledge Core foundation | CLI preview | Set up a provider. Inspect the local knowledge store without starting a model. |
| [v0.3.1](v0.3.1.md) | Security standards | Knowledge preview | Look up cited OWASP and CWE guidance offline. |
| [v0.3.2](v0.3.2.md) | Advisory updates | Knowledge preview | Refresh public advisories with explicit permission and see stale data. |
| [v0.3.3](v0.3.3.md) | Offline bundles | Knowledge preview | Import and verify a signed knowledge snapshot offline. |
| [v0.3.4](v0.3.4.md) | Semantic search | Knowledge preview | Find cited guidance by meaning while retaining offline text search. |
| [v0.3.5](v0.3.5.md) | Reviewed project knowledge | Knowledge preview | Reuse approved project lessons and revoke outdated guidance. |
| [v0.4.0](v0.4.0.md) | Download and install | Public alpha | Install from the website or terminal on a clean machine. |
| [v0.5.0](v0.5.0.md) | Run receipts | Public beta | Export one consistent, reviewable record from every completed or interrupted run. |
| [v0.6.0](v0.6.0.md) | Speed and recovery | Performance beta | Open large projects quickly and recover unfinished report work. |
| [v0.7.0](v0.7.0.md) | Wraith Desktop | Desktop beta | Use a graphical application and CLI against the same local projects. |
| [v0.8.0](v0.8.0.md) | Developer workflow | Integration beta | Bring authorized security results into the development workflow. |
| [v0.9.0](v0.9.0.md) | Team workspaces | Private enterprise beta | Assign owners and manage shared security records with access controls. |
| [v0.10.0](v0.10.0.md) | Offline enterprise | Enterprise preview | Run and update a managed deployment with no external connectivity. |
| [v1.0.0](v1.0.0.md) | Stable platform | General availability | Offer a supported CLI, desktop and self-hosted team platform. |

## Enterprise capability map

Compare with [Keygraph's public feature list](https://github.com/KeygraphHQ/shannon#editions). This is a scope map, not a claim of equivalence.

| Capability | Wraith milestone | Boundary |
|---|---|---|
| Local and hosted models | 0.3, 0.9 | Publish per-model compatibility results |
| Evidence, reports and recovery | 0.5, 0.6 | Reviewed findings and resumable report processing |
| No-source projects | 0.5 | Authorized evidence imports only |
| Dependency reachability and repository secret history | 0.8 | Integrate existing approved results |
| CI, remediation PRs and verification | 0.8 | Opt-in writes and approved regression checks |
| Cross-tool history, assignment and SLAs | 0.5, 0.7, 0.9 | Shared records and workspace dashboards |
| Jira, SSO, role controls and audit | 0.9 | Pilot required |
| Self-hosted and air-gapped operation | 0.9, 0.10 | Verify with networking disabled |
| Managed hosting | Deferred | Requires a separate hosting, data handling and support decision |

## First sprint

Start with [v0.2.0](v0.2.0.md). In order, establish a clean build, protect local secrets, make final state authoritative, exercise synthetic failure cases and capture performance data. Defer public installer promotion until clean-machine tests pass.
