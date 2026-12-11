# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/).

> **Types of changes:**
>
> - **Added**: for new features.
> - **Changed**: for changes in existing functionality.
> - **Deprecated**: for soon-to-be removed features.
> - **Removed**: for now removed features.
> - **Fixed**: for any bug fixes.
> - **Security**: in case of vulnerabilities.

## [Unreleased]

## [0.4.0] - 2026-12-10

### Added

- Bundle Basic authentication, Kubernetes TokenReview and SubjectAccessReview, OAuth introspection and HTTP metadata fetching. JWT identity supports OIDC discovery.
- Go CMF resources carry titles and icons; prompt results carry descriptions. Legacy Python prompt plugins preserve and can edit descriptions.

### Changed

- Upgrade the engine to PPE 0.8.0 with an explicit RustCrypto backend.
- Preserve inbound identity headers in Python and Go bindings and thread request context through fused identity calls.
- **Breaking:** CIBA plugins require `store: { kind: memory }` or an explicit Valkey store. JWT credential extraction uses location-independent denial codes.
- **Breaking:** conversation history contains CMF messages; Go uses `[]Message`. FFI ABI is now 4; rebuild the Go module and native library together.
- Go HTTP extensions carry query strings and normalized client addresses; identities carry verified DPoP key bindings. Serialized queries are redacted and must be restored from the original request between hooks.
- The legacy Python worker rejects unsupported query, LLM-request and acquired-metadata access rather than dropping it. Rate-limit hook dispatch and nonserialized LLM-request/acquired-metadata inputs require a Rust host.
- **Breaking:** ordinary APL plugin capability grants apply to the request or response half where the plugin runs. Opposite-half client/workload predicates need host baseline grants. Credential-header assertions require `allow_credential_target: true`, and file secrets confined by `base_dir` require relative symlinks.
- Direct binding dispatch of typed metadata, revocation and LLM rate-limit hooks is rejected; APL performs metadata and revocation dispatch internally.
- PPE now accepts enabled audit sinks alongside policy routes. Reference sinks require explicit output destinations and remain outside the bundled set.

### Fixed

- Make the parity gate propagate Cargo failures on macOS Make 3.81.
- Install pinned Dart Sass for current Hugo documentation builds and deployment; pin cargo-machete to a version compatible with the Rust toolchain.

### Security

- Update `ctutils`, `rustls-webpki`, `webpki-roots`, `serde_json` and `url` to patched versions; replace yanked `pin-project-lite` with 0.2.19. Upgrade Biscuit to 7.0.0, resolving `crypto-bigint` RUSTSEC-2026-0387 and `curve25519-dalek` RUSTSEC-2026-0620. Document narrow maintenance exceptions for PPE's unmaintained runtime `chrono` and `chrono-tz`, which have no patched releases; vulnerability advisories remain denied.

## [0.3.1] - 2026-10-15

### Added

- Host opt-in for delegated credentials: `cpex_apl_install` flag `CPEX_APL_EXPOSE_DELEGATED_CREDENTIALS` (Go `WithDelegatedCredentials()`) returns the credentials `delegate()` minted on allowed results as `delegated_credentials` (Go `PipelineResult.DelegatedCredentials`, value redacted when printed). Additive; the C ABI stays at 3.

## [0.3.0] - 2026-10-14

CPEX now runs on the [praxis-policy engine](https://github.com/praxis-proxy/policy) (PPE) 0.5.0 from crates.io instead of its own engine crates. API names, hook names, several config keys, defaults and security checks change. The [migration guide](docs/content/docs/migration-0.3.md) lists every change by surface.

PPE 0.5.0 also updates CEL to 0.15, adds the `delegator/vault` builtin, validates OAuth token responses more strictly, preserves secret-header provenance, and retains secret last-success timestamps after failed refreshes. Changes to resolved `secrets:` declarations require a restart. The migration guide documents these changes and their parity effects.

### Added

- **OPA, CIBA, api-key identity and the Vault secret provider in the Python wheel and Go FFI library.** Bindings now ship every non-experimental PPE builtin.
- **Secret refresh from every surface.** Python `refresh_secrets()` and `secrets_last_success()`, Go `RefreshSecrets()` and `SecretsLastSuccess()`, and C `cpex_refresh_secrets` and `cpex_secrets_last_success`. Vault values only renew when the host calls refresh, so binding hosts should call it on an interval and alarm on the last-success time.
- **Private-destination opt-in for outbound HTTP.** Bindings install PPE's HTTP transport, which refuses loopback and private addresses by default. Python `PolicyEngine(..., allow_private_destinations=True)`, Go `EnableAPL(WithPrivateDestinations())` and the C `cpex_apl_install` flag bit allow them. The switch also opens link-local addresses, including cloud metadata, for every outbound builtin, so keep it to development and trusted networks.
- **Typed `identity.resolve` from Python.** The binding sends an `IdentityPayload`, so JWT identity works from Python.
- **Legacy payload translation in the Python plugin host.** Plugins written for the 0.1.x Python worker keep working on PPE's `cmf.*` tool, prompt and resource hooks. The host translates payloads for workers that do not report the new `cmf_hooks` feature, and refuses any message it cannot represent with `legacy_shim_unsupported`. LLM hooks have no legacy form, so a plugin declaring one requires a worker with `cmf_hooks` at startup.
- **Parity and acceptance suites.** `tests/parity` replays 68 recorded 0.2.3 decisions against 0.3.0 and fails on any difference not listed with its cause. Python and Go acceptance suites drive identity, delegation, Cedar, OPA and session labels through the native libraries. CI also builds and smoke-tests the Python wheel and runs Go race tests on Linux and macOS.
- **Docs pages adapted from PPE:** HTTP routing, assertions, auditing, identity claim mapping, CMF extensions and a crate map.
- **`cpex::host` module.** The defaults every binding host shares: `install_host_defaults`, `secret_error_kind`, `REMOVED_HOOKS`, `removed_hook_replacement` and `resolved_identity_fields`. A Rust host that embeds the engine the way the bindings do can call them instead of copying the logic.
- **PPE identity and delegation payloads in the Python plugin host.** A Python plugin on `identity.resolve` or `token.delegate` now accepts PPE's `IdentityPayload` and `DelegationPayload`, which PPE's FFI, its Python bindings and the APL `delegate(...)` step build. The plugin's `IdentityResult` or `DelegationResult` maps back onto the dispatched payload. A field PPE's types cannot hold fails closed.
- **Go extension slots.** `SecurityExtension.Client`, `CallerWorkload` and `ThisWorkload`, `Extensions.CandidateConstraint`, the HTTP request line (`Method`, `Path`, `Host`, `Scheme`) and response `Status` on `HttpExtension`, and the MCP and delegation fields Go was missing.

### Changed

- **BREAKING: `PluginManager` is `PolicyEngine` on every surface.** Rust `cpex::PolicyEngine`, Go `NewPolicyEngine` / `NewPolicyEngineDefault` / `PolicyEngine`. Python keeps `PluginManager` as an alias of `PolicyEngine`.
- **BREAKING: C ABI version 2 -> 3.** `cpex_manager_new*` is `cpex_engine_new*`, `CpexManagerInner` is `CpexEngineInner` (built with `CpexEngineInner::new`), and `cpex_apl_install` takes a `flags` argument. Go and the FFI artifact must be upgraded together.
- **BREAKING: Rust paths follow PPE.** `cpex_sdk` items come from `cpex::prelude`, engine modules from `cpex::praxis_policy_core`, and `PipelineResult` from `cpex::praxis_policy_core::executor`.
- **BREAKING: facade features removed.** `pii`, `audit`, `jwt`, `oauth`, `elicitation-ciba`, `cedar`, `cel`, `valkey`, `builtins` and `full` are gone. All stable builtins are always on; `python-host` is the only feature.
- **BREAKING: hook names follow PPE.** The unprefixed names (`tool_pre_invoke`, `identity_resolve`, `token_delegate`, `prompt_pre_fetch` and the rest) are rejected at load. Use `cmf.*`, `cmf.prompt_pre_invoke`, `identity.resolve` and `token.delegate`.
- **BREAKING (Go): `SubjectExtension.Claims` is `map[string]any`.** Claims keep their JSON shape, so read one with a type switch or assertion. A token with a non-string claim used to fail to decode.
- **BREAKING (Go): `SecurityExtension.Agent` and `AgentIdentity` are removed.** Rust has no such field, so the values were dropped on the way in. Use `ThisWorkload` (`WorkloadIdentity`, with `SpiffeID`, `TrustDomain` and `ClientID`).
- **BREAKING (Python plugin host): a `token.delegate` plugin on PPE's `DelegationPayload` needs `read_inbound_credentials` to receive the bearer token.** It used to be gated on `read_delegated_tokens`. The bearer token is the caller's inbound credential, and PPE's own OAuth delegator declares `read_inbound_credentials`. A plugin that declared only `read_delegated_tokens` now gets an error instead of the token.
- **Python `PolicyEngine` lifecycle.** `shutdown()` starts when called, immediately refuses new work, and waits for an `initialize()` in flight. Awaiting reports completion; dropping or cancelling the awaitable does not stop teardown. A timed-out `shutdown()` can be retried. An `initialize()` that times out rolls back the plugins it started once it ends, and leaves the engine terminal. A panicking secret provider makes `refresh_secrets()` raise `RuntimeError`.
- **Legacy payload shim: siblings on pre hooks pass through.** On `cmf.tool_pre_invoke`, `cmf.prompt_pre_invoke` and `cmf.resource_pre_fetch`, content parts beside the one the legacy payload carries are returned unchanged. The plugin authorizes the part it sees.
- **BREAKING: the policy document follows PPE 0.5.0.** The `apl:` wrapper and `global.apl:` are gone, phase lists nest under `authorization:`, empty authorization blocks fail, `plugin_settings` is `engine_settings`, `global.policies` is replaced by top-level `groups:`, route `plugins:` lists are removed, `priority:` is valid only under hook dispatch, and `plugin(x)` steps are `run(x)`.
- **BREAKING: dispatch defaults to `policy`.** Identity runs only on routes that list `authentication:`, requests select routes by `meta`, and a request without it is denied with `unidentified_request` when the config declares a policy. A declared plugin no policy reaches fails the load.
- **BREAKING: outbound plugins must declare `perform_http`.** JWT with `jwks_url`, OAuth delegation, CIBA and Vault fail to initialize without it. A blocked private JWKS shows as `auth.jwks_unavailable`.
- **A plugin panic is a denial.** PPE contains it and reports violation code `plugin_panic`; the FFI returns `RC_OK` with that violation instead of `RC_PANIC`.
- **Rule-path deny codes drop `.apl.`.** `routes.tool:x.apl.pre_invocation[0]` is `routes.tool:x.pre_invocation[0]`.
- **Rust edition 2024 and resolver 3.** The toolchain stays pinned to 1.96.0.

### Removed

- **The engine crates.** `cpex-core`, `cpex-orchestration`, `cpex-sdk`, `cpex-builtins`, `apl-core`, `apl-cmf`, `apl-cpex`, and the `cpex-plugin-*`, `cpex-pdp-*` and `cpex-session-valkey` crates are no longer built. Their 0.2.3 releases stay on crates.io.
- **`pii-scanner` and `audit-logger`.** They are now unpublished PPE reference plugins. Rust hosts can copy their source into their own workspace and register them; the bindings do not include them. A CEL or APL rule, the APL `str | redact` pipeline, or a host plugin replaces most uses.

### Fixed

- **Release preparation.** Version and publish-set checks cover the four retained crates and the PPE pins. Local FFI packaging verifies checksums, metadata and ABI v3, then runs the Go race tests against the extracted static library. Manual FFI workflow runs default to packaging and verification without publishing.
- **FFI download helper output.** Checksum diagnostics go to stderr so callers capturing the artifact directory receive a usable path.
- **Dependency and CI maintenance.** Updated `base64` to 0.23.1, refreshed routine Rust dependencies, updated the `rustls-webpki` advisory exception and repaired external documentation link checks.
- **`cpex_invoke_resolved` passes the caller's extensions to identity resolution.** Without them every Go `InvokeResolved` call was refused under policy dispatch.
- **Go `InvokeResolved` no longer double-frees a context table after an error.**
- **Go `Resource.Blob` and messages without content parts decode across the FFI.** Both used to fail. `Resource.Blob` is now `ByteArray`, which matches the wire format Rust uses for bytes; a `[]byte` value still assigns to it.
- **`EnableAPL` and `cpex_apl_install` stay failed after a panic.** A panicked call used to leave a half-installed engine that a second call reported as installed. Now that call and every later one return `ErrCpexPanic` / `RC_PANIC`; discard the engine.
- **Python plugin host worker lifecycle.** A respawn under way when the plugin shuts down no longer starts a worker nothing stops. A respawn whose replacement fails verification no longer disables the plugin for good: the next call retries within the same budget. A capabilities probe that failed at startup is retried once, the first time a `cmf.*` hook needs it, instead of pinning the worker to the legacy shim.

### Security

- **OAuth token-exchange denials no longer forward the IdP's `error_description`.** From PPE 0.2.0.
- **Removed hook names are refused at invoke time.** A Go `InvokeByName` or `InvokeResolved`, Python `invoke_hook` or C `cpex_invoke` / `cpex_invoke_resolved` call naming one reached no handler and came back allowed with no policy evaluated. Go now returns `ErrCpexInvalidInput`, Python raises `ValueError` naming the replacement, and the FFI returns `RC_INVALID_INPUT`.
- **`identity.resolve` input cannot carry a resolved identity.** An input may set only `source`, `source_header`, `headers`, `client_host` and `client_port`. One that sets `subject`, `client`, `caller_workload`, `delegation`, `raw_credentials`, `resolved_at` or `raw_claims` could forge the identity resolvers return, and is refused on every binding (`ValueError`, `ErrCpexInvalidInput`, `RC_INVALID_INPUT`).
- **The `identity.resolve` result no longer echoes the request `headers`.** They include the credential header, so echoing them handed the inbound token back to anything that logs or forwards the result. Applies to Python `modified_payload` and to the Go and C identity payload. Every other field comes back as before.
- **Go: an empty `DataPolicy.AllowedActions` no longer allows every action.** An empty slice was dropped on the way to Rust and read as unconstrained. Now nil allows every action and an empty non-nil slice allows none.
- **Python plugin host withholds raw headers by default.** PPE's public `IdentityPayload` and the outbound `http` extension send empty raw header maps to a worker, because an unknown header name or an unvalidated value can hold a credential. Request-line fields still cross. Only a plugin declaring `read_inbound_credentials` receives the full identity header map, through the gated `credential` object. Worker-returned header edits still require `write_headers` and have known credential names removed.
- **Legacy payload shim refuses post-hook messages with unseen content.** On `cmf.tool_post_invoke`, `cmf.prompt_post_invoke` and `cmf.resource_post_fetch`, a message holding a content part beside the result the legacy payload carries fails closed with `legacy_shim_unsupported`. The plugin cannot see that part, so a filter would pass it through unredacted.
- **CIBA approvals are bound to requester, route and tool and redeemed once.** PPE 0.5.0 fixes the cross-subject approval reuse present in 0.2.3. Dispatch requires a non-empty authenticated subject id.

## [0.2.3] - 2026-10-02

### Added

- **Multi-principal delegation.** A `delegate(...)` step can now name **whose** identity the minted token speaks for (`subject: user | client | caller_workload | this_workload`) and **who** is acting (`actor: user | client | caller_workload`, an RFC 8693 `actor_token` recording `act` alongside `sub`). The mode is *derived* from the subject, never declared, so a route can't claim on-behalf-of-user while handing over a workload SVID. Adds SPIFFE JWT-SVID workload ingress (`role: caller_workload`, validated into `caller_workload.*` and stashed as `TokenKind::SpiffeJwt`) and, for `subject: caller_workload`, a two-leg OAuth delegator (SVID as an RFC 7523 `client_assertion` → base token → RFC 8693 exchange). (#131)
- **Top-level `groups:` config section.** Reusable policy bundles (authentication + authorization + plugins) now live at a canonical top-level `groups:`, and a route joins one with a first-class `groups:` field (string-or-list). `groups:` is sugar over tags — it folds into the route's tag set at resolution, so host-injected runtime tags still join groups the same way. A route naming an undefined group is rejected at load. (#131)
- **`restrict` effect and static `data.*` attributes.** Policies can accumulate backend constraints for the host router to enforce, including allowed models, regions, sites, and cost tiers. File-backed static attributes and request-based interpolation let one policy apply per tenant or caller. Missing references and contradictory constraints fail closed. (#114)
- **Embedded OPA/Rego PDP.** The `cpex-pdp-opa` builtin evaluates Rego in process, with boolean, decision-object, and deny-set results. Undefined decisions deny, and inline modules cannot override an operator's global package. (#142)
- **Out-of-process host for existing Python CPEX plugins.** A new `cpex-hosts-python` crate registers `kind: isolated_venv`, running an unmodified Python CPEX plugin in its own cached virtualenv as a subprocess instead of in-process through the PyO3 bindings. Each plugin gets a venv keyed by a SHA-256 fingerprint of its requirements + manifest (rebuilt when either changes, `rmtree`d rather than upgraded in place so a removed dependency actually disappears), and the host drives the Python framework's `worker.py` over a newline-delimited JSON stdio protocol. Hook payloads, `context`, and the capability-filtered `Extensions` view cross as JSON; returns come back as a serialized `PluginResult`, with `modified_extensions` merged through the executor's existing copy-on-write tier validation — the host implements no tier logic of its own. Failure modes the executor cannot otherwise distinguish (venv build failure, worker death mid-flight, a task over `max_content_size`, per-invocation timeout) map to distinct `PluginError`s carrying a stable `code` and structured `details`, so the executor's configured `on_error` policy applies unchanged. Pure Rust plus a subprocess — no libpython link, so the crate is in `default-members` and a plain `cargo build` does not require a Python dev install. The wire contract is pinned in `docs/specs/extensions-wire-contract.md`; CMF §3 remains normative for the extension slots themselves. (#149)

### Changed

- **BREAKING: `TokenRole::Workload` renamed to `TokenRole::CallerWorkload`.** A serde `alias = "workload"` keeps existing serialized config loading, but the Rust symbol is renamed — downstream Rust code must update. (#131)
- **BREAKING: `DelegationMode::AsGateway` renamed to `AsThisWorkload`.** A serde `alias = "as_gateway"` keeps persisted values deserializing. (#131)
- **BREAKING: `DelegationKey` is now `#[non_exhaustive]`** and gained a `client_id` field (partitioning the delegated-token cache per calling OAuth client, mirroring `workload_id`). Construct it via `DelegationKey::new(mode, audience, scopes)` + the `with_subject_id` / `with_workload_id` / `with_client_id` setters rather than a struct literal. (#131)
- **BREAKING: `PipelineResult` is now `#[non_exhaustive]`** and gained a `payload_modified` field. `modified_payload` is `Some` on every allowed pipeline, carrying the final payload whether or not a plugin touched it, so it never answered "did anything change?" — read the new flag for that. Construct via `allowed_with` / `denied` plus the `with_errors` / `with_payload_modified` builders rather than a struct literal; exhaustive destructuring must gain a `..` arm. (#157)
- **`payload_modified` is carried across the FFI to the Python and Go bindings.** `FfiPipelineResult`, `PyPipelineResult` (as a `payload_modified` property), and Go's `PipelineResult` / `TypedPipelineResult` all expose it, so non-Rust hosts can distinguish an accepted mutation from a payload the pipeline merely carried. Additive on the MessagePack wire, so the FFI ABI version is unchanged. The Go `Invoke` doc example no longer presents `ModifiedPayload != nil` as a mutation test — it is true on every allowed pipeline. (#157)
- **BREAKING: a pipeline field name reported to a plugin is now root-relative everywhere.** A `do:`-block field op passed `args.city` where the `args:` / `result:` sections passed `city`; both now pass `city`, with the phase selecting the root. The type of `PluginInvocation::Field.name` is unchanged, so this is a silent semantic change: any out-of-tree `PluginInvoker` that stripped an `args.` / `result.` prefix must drop that handling or it will mis-resolve the field. (#157)
- **A pipeline stage plugin that rewrites a field to the value it already held is treated as no change.** Previously any returned payload marked the field replaced. (#157)
- **`payload_modified` errs toward reporting a change.** It records that the executor *accepted* an edit, not that the bytes differ, so it trips on a plugin returning an untouched clone and on a field pipeline writing a field the value it already held. Both previously reported no change. Operators sizing this: inside the engine it costs a `Value` clone and a `Message` clone with no serialization, but a host that keys its wire re-encode off "did the payload change?" will now re-encode on somewhat more routes, and for FFI hosts the MessagePack step rides along. The direction is deliberate. A false positive costs one redundant re-encode; the false negative was the vulnerability fixed in this release, so a modest throughput shift on mutating routes is expected rather than a regression. (#157)

- **CEL policies now use `cel` 0.14.** List membership uses `in`; the upstream interpreter no longer provides container `.contains()` or the default `min`/`max` functions. Host-registered functions should use names distinct from CEL built-ins such as `double`, because built-in overloads can take precedence. (#185; supersedes #102)
- **The Python plugin host is opt-in through the facade's `python-host` feature.** It is excluded from the default `cpex` dependency and the `builtins` and `full` feature sets. Hosts that use `cpex::IsolatedVenvFactory` must enable `python-host`; its kind constant is exported as `ISOLATED_VENV_KIND`. (#164)
- **Documentation and examples expanded.** Added a runnable policy tutorial, identity and static-attribute lessons, and a quickstart; improved identity and delegation guidance and repaired demo links. (#122, #124, #156, #165, #167, #169)
- **Design documentation added.** The OpenShell integration plan and Vault SecretProvider requirements are recorded for future work. (#123, #168)
- **Dependencies and CI refreshed.** Updated 14 routine Rust dependencies, moved direct SHA-256 users to `sha2` 0.11, and refreshed GitHub Actions while keeping the Rust toolchain pinned to 1.96.0. (#177, #185)
- **Internal cleanup and CI maintenance.** Simplified code across the workspace and corrected the 0.1.x CI branch target. (#127, #162)

### Deprecated

- The reserved `all` group and the `global.policies:` bundle location, in favor of the top-level `groups:` section. Both still load. (#131)

### Fixed

- **Plugin payload mutations are no longer silently discarded.** A plugin that rewrote anything other than a message's text — a tool result, a tool call's arguments, a thinking block, an attachment — had its mutation dropped by the APL route handler, which decided "was this modified?" by comparing concatenated text content. Redaction and sanitisation plugins are precisely the ones that rewrite tool results, so the failure was fail-open on the path that matters most: the plugin reported a successful redaction and the host forwarded the original secret. Mutation is now reported by the executor at the point it accepts a plugin's payload (`PipelineResult.payload_modified`) and read from there, so it no longer depends on which part of the message changed. Plugins that appended a throwaway text part to force the old check to fire can drop that workaround. (#157)
- **A field pipeline no longer clobbers a plugin's edit to the same content part.** Folding an `args:` or `result:` pipeline's rewrite back into the message replaced the whole argument map / result content, discarding edits a plugin had made to other fields of it. Only the paths the pipeline actually changed are applied now, so a pipeline redacting one argument and a plugin scrubbing another both survive. (#157)
- **A plugin invoked as a pipeline stage now reports a value for the field it was pointed at.** It previously reported the message's concatenated text as the field's new value, which for a structured tool call meant an unrelated argument was overwritten with chat text. A plugin that rewrote some other part of the payload now reports no field change, and its mutation travels with the payload instead. The reported value is compared against the field as the payload held it before the plugin ran, so a `plugin(...)` stage that leaves the field alone can no longer undo an earlier `mask` / `redact` / `hash` stage in the same chain — those interim edits live only in the pipeline, never in the payload, and comparing against them handed the pre-redaction value back as if the plugin had produced it. (#157)
- **A field pipeline that conflicts with a plugin on the same path now logs the tie-break.** `args:` / `result:` pipeline edits take precedence over a plugin's edit to the same field (config-author-wins), a key the plugin removed comes back if the pipeline rewrote it, and a key the pipeline omitted goes even if the plugin had rewritten it. Every case warns with the field name instead of resolving silently. (#157)

- **A failed `python3 -m venv` or `pip install` now reports its exit code and stderr as structured `details`.** Both paths returned a `VenvBuild` error whose entire content was a prose string, so an operator's log pipeline had to string-match English to recover pip's own diagnosis. They now build `HostError::VenvCommand`, which carries the failing `step`, the exit code (`null` when the child was killed by a signal), and a bounded stderr excerpt into `PluginError::Execution.details`. The stable `code` is unchanged (`venv_build_failed`), and the pip *timeout* path is deliberately still message-only — nothing exited, so there is no exit code to report. (#149)

### Security

- **Updated the locked TLS dependency to `rustls` 0.23.45**, fixing RUSTSEC-2026-0285, and replaced the yanked `chacha20` 0.10.1 with 0.10.2. (#185)

- **The host now verifies the worker understands what it is about to be sent, and fails closed at startup when it does not.** An older `worker.py` does not reject a wire field it predates — it ignores it, so a plugin declaring `read_inbound_credentials` against one started cleanly and then ran with **no credential at all**, silently, which is precisely what fail-closed rule 2 exists to prevent. Version strings cannot distinguish the two cases: two framework builds shipped as `0.1.2` with different worker protocols. `initialize()` therefore probes the worker with a new `capabilities` task before any plugin code loads, and the worker answers with the feature names it actually implements. A worker predating the handshake replies `task type not supported.`, which the host reads as "no features" — the conservative answer — while a timeout or a dead worker stays an error, since those mean the probe never completed. Enforcement is per plugin rather than a blanket version gate: a credential capability requires the `credential` feature, an extensions capability requires `extensions`, and a plugin declaring nothing gated still starts on any worker. A mismatch fails that plugin at startup with an error naming the missing feature and what the worker did report, rather than deferring the discovery to a live request; the respawn path re-verifies, because the replacement resolves `worker.py` from a venv that may have been rebuilt since. (#149)

- **Raw credential material can now reach an out-of-process worker.** `RawInboundToken.token` and `RawDelegatedToken.token` are `#[serde(skip)]`, and the "raw credentials never leave the host process" invariant has held because nothing read those fields directly. The `isolated_venv` host narrowly reverses that for two hooks — `identity_resolve` and `token_delegate`, the only ones whose Python payload models a raw token at all — by reading the in-memory field and sending the plaintext in a dedicated `credential` DTO. This is opt-in twice over and fails closed: a plugin receives nothing unless it declares `read_inbound_credentials` or `read_delegated_tokens`, and a plugin that declares one but cannot be served (no extension, empty token) causes the dispatch to error rather than silently sending no credential — an empty bearer would otherwise read as "no authentication required". The `raw_credentials` extension slot itself is never carried, so no hollow token slot invites a plugin to misread "not on this channel" as "no credential present". Outbound `http` header maps are empty by default; worker-returned edits are filtered for known credential names and guarded by `write_headers`. The FFI, Python-bindings, and audit paths are untouched, and the in-process hosts are unaffected.

  **Operators should note the residual exposure the capability gate does not close.** Once the plaintext is resident in the worker process it is readable by every transitively-installed dependency in that plugin's venv — a materially larger and less audited trust boundary than the in-process host, which neither the gate nor the transport can constrain. Grant these two capabilities only to plugins whose venv contents you control, and treat a plugin's requirements file as credential-adjacent supply chain. (#149)

## [0.2.2] - 2026-07-15

### Added

- **Human-in-the-loop (HIL) elicitation for APL.** A policy can pause an operation to ask a human — manager approval, a confirm, a step-up re-auth, an attestation — and resume once the human responds, without blocking the request path. Sugar verbs (`require_approval` / `confirm` / `require_step_up` / `require_attestation` / `request_info` / `require_review`) desugar to one `Step::Elicit`, resolved by name to an `ElicitationHandler` plugin exactly like `delegate(...)`. While the human hasn't answered, the phase *suspends* (`Decision` stays `Allow` with a pending bundle) and the host emits JSON-RPC `-32120` so the agent retries by echoing the elicitation id; expiry, channel error, denial, or a failed validation fail closed (default `on_error: deny`). The approval is bound to the live request args via an APL `scope:` expression (`args.amount <= 25000`) the runtime checks at resolution — never an LLM summary. Ships a working Keycloak **CIBA** channel plugin (`kind: elicitation/ciba`, in `cpex-builtins` default features). See [Elicitation]({{< relref "/docs/apl/elicitation" >}}). (#115)

### Changed

- **`read_headers` granted to every synthetic policy handler.** The entity-less HTTP catch-all, per-entity routes (tool/prompt/resource), and defaults are now all granted the `read_headers` capability at install time, so `http.*` request attributes (`http.method` / `http.path` / `http.host` / `http.scheme` / `http.request_headers.*`) are available to policy evaluation wherever the host attaches an `HttpExtension`. Previously only the `global` HTTP catch-all had it, so a per-entity rule could not read the HTTP request line. This lets one policy combine `http.*` with entity/`args.*` predicates in a single evaluation (e.g. an MCP tool route that also gates on `http.method`). It is a no-op for hosts that never populate the HTTP extension — there is nothing to read — and `http.host` continues to be sourced from a validated request authority, never a raw client `Host` header.
- **APL order comparisons now coerce numeric-looking strings.** `numeric_compare` parses string operands as `f64` for order operators (`>`, `>=`, `<`, `<=`), so `args.amount > 10000` fires when the arg arrives as the string `"25000"` — as LLM tool arguments routinely do. This affects **all** order comparisons in the engine, not just elicitation `scope:` bindings: a comparison that previously returned `false` because one side was a numeric string may now evaluate numerically. Equality (`==`) is unchanged, and genuinely non-numeric strings still don't order-compare (they yield `false`, per spec §2.3). (#115)

## [0.2.1] - 2026-07-14

### Added

- **HTTP request-line attributes.** `HttpExtension` now carries optional `method` / `path` / `host` / `scheme`, surfaced in the APL attribute bag as `http.method` / `http.path` / `http.host` / `http.scheme` so CEL/APL predicates can reason over the HTTP request line. They ride the existing `read_headers` capability (the `http` extension slot is gated as a whole). `http.host` must be populated from a validated request authority (e.g. HTTP/2 `:authority`), never a raw client `Host` header, so host-based policy cannot be spoofed.
- **Custom denial response (`response:` block).** A route — or `global` — may declare a custom HTTP `status` / `body` / `headers` for its denials via a `response:` block (a sibling of `authorization:`). On a deny, these are carried on `PluginViolation.details` (`http.status` / `http.body` / `http.headers`) for the host to render; absent, the host default is unchanged. No new APL grammar and no new `PluginViolation` fields. It is scope-local: a `global` response is not inherited by entity routes, and the block warns (inert) at `defaults` / policy-bundle scope.
- **Entity-less HTTP authorization.** The catch-all `global` policy now authorizes generic (non-MCP/A2A) HTTP requests that carry no entity, via new reserved coordinates (`http` / `*`) and the `cmf.http_request` hook. A host fires `cmf.http_request` with those coordinates; the global `authorization` (or `args`) block is evaluated with `read_headers` granted, and a global `response:` decorates the denial. Fail-closed session-store denials carry the response too.
- **Python bindings (PyO3).** Native `cpex` Python package wrapping the cpex-core `PluginManager`, built with maturin/PyO3. ([#70](https://github.com/contextforge-org/cpex/pull/70))

### Changed

- **BREAKING — APL authz/authn config keys renamed** for clarity. The old key names no longer parse; a config using them fails to load with an error naming the replacement (a dropped authorization or authentication block would otherwise fail open, so the rejection is deliberate). Migration:
  - `identity:` → `authentication:` (at `global`, per-route, and policy-group scope)
  - `policy:` → `authorization.pre_invocation:` (or flat `pre_invocation:`)
  - `post_policy:` → `authorization.post_invocation:` (or flat `post_invocation:`)

  The two authorization phases may be written either nested under an `authorization:` block or flat directly on the section; the forms are equivalent. The field-pipeline keys `args:` / `result:` are unchanged (they stay aligned with the `args.*` / `result.*` attribute namespaces that predicates and interpolation read). Internal APL IR is unchanged. (#105)

- **Canonical APL config shape in docs.** All documentation, the README, and the bundled examples now use one canonical shape — no `apl:` wrapper, with `authentication:` and `authorization:` as sibling blocks (`pre_invocation:` / `post_invocation:` nested under `authorization:`; `args:` / `result:` / `pdp:` / `session_store:` / `response:` as siblings). Both the `apl:` wrapper and the wrapper-free form remain accepted by the parser; this only standardizes the examples authors copy from.

## [0.2.0] - 2026-06-26

### Added

- CPEX redesign as a Rust framework with Go bindings
- APL (Authorization Policy Language) governance is now bundled into `libcpex_ffi.a`. New `cpex_apl_install` extern C entry point registers the standard APL plugin/PDP factories (`validator/pii-scan`, `audit/logger`, `identity/jwt`, `delegator/oauth`, `cedar-direct`) and installs the APL config visitor on a manager. Call it after `cpex_manager_new_default` and before `cpex_load_config`. Go hosts use `PluginManager.EnableAPL()`. (#60)
- Publish `libcpex_ffi.a` as signed GitHub Release artifacts on every semver tag push (`linux-amd64-gnu`, `linux-arm64-gnu`, `linux-amd64-musl`, `linux-arm64-musl`, `darwin-arm64`). Cosign keyless signatures + SHA256 checksums; see `crates/cpex-ffi/RELEASE.md` for the schema and the verify-and-consume recipe. (#60)
- FFI ABI versioning: `cpex_ffi_abi_version()` extern C accessor exposes `FFI_ABI_VERSION`. The Go binding checks this in `init()` and panics on mismatch. Other language bindings must replicate the check. (#60)
- CEL (Common Expression Language) policy decision backend. A new `apl-pdp-cel` crate registers `kind: cel`, letting authors write inline boolean predicates (`cel: { expr: ... }`) over the common attribute vocabulary (`subject.id`, `delegation.depth`, `session.labels`, ...), evaluated through the existing `PdpResolver` seam alongside Cedar, OPA, and AuthZen. Expressions compile once and cache by source; compile errors, undeclared-variable references, and non-boolean results fail closed (deny), overridable with `on_error: allow`. No change to APL evaluation semantics. (#68)
- APL authoring ergonomics (backwards-compatible). The `apl:` wrapper is now optional — recognized APL terms (`policy`, `post_policy`, `args`, `result`, `pdp`, `session_store`) written directly on a section are honored, with the explicit `apl:` form still taking precedence. `run(name)` is accepted as an alias for `plugin(name)` in both policy steps and field pipelines. Unconditional `deny('reason')` / `deny('reason', 'code')` now parses as a bare action (e.g. in `on_deny:` lists), so a reason/code can be attached without a conditional. (#71)
- Valkey-backed `SessionStore` for cross-node and cross-restart session label propagation. Selectable via a `kind: valkey` block under `global.apl.session_store` (factory pattern mirroring `pdp`), shipped in the `apl-session-valkey` crate and wired into `cpex-ffi` behind the optional `valkey` cargo feature (the default build and `.a` artifact are unaffected). Labels live in a Redis SET so appends are an atomic server-side union (`SADD`); the store is fail-closed (a load/append error denies the request rather than under-labeling), serves primary-only reads, supports an optional sliding TTL, requires TLS for non-localhost endpoints, and SHA-256s session ids out of the keyspace. When no block is configured the default remains the in-process memory store. See the operator runbook at `docs/operations/valkey-session-store.md`. (#74)
- `cpex` host facade crate: a single dependency that re-exports the host runtime (`PluginManager`, `AplOptions`, `register_apl`) and the bundled plugin factories, each behind a cargo feature (`jwt`, `oauth`, `pii`, `audit`, `cedar`, `cel`, `valkey`). Hosts depend on `cpex` and enable the plugins they want instead of pinning `apl-cmf` / `apl-cpex` / `apl-pdp-*` / `apl-session-*` individually. `install_builtins(&mgr)` registers every enabled factory and installs the APL config visitor in one call; `register_builtin_plugins`, `builtin_pdp_factories`, and `builtin_session_store_factories` expose the pieces for hosts that assemble `AplOptions` themselves. (#77)
- `cpex-builtins` aggregator crate: the bundled extension set (plugins, PDPs, session stores) behind a 1:1 cargo-feature map, with a declarative `register_builtins!` macro that expands to explicit, `#[cfg]`-gated `register_factory` calls (kept explicit rather than `inventory`/`linkme` so factory symbols survive the linker GC inside `libcpex_ffi.a`). `register_builtins`, `builtin_pdps`, `builtin_session_store_factories`, and `install_builtins` are the single source of truth that both the `cpex` facade and `cpex-ffi` now delegate to. (#72)

### Changed

- The `cpex` facade is now **engine-only by default**: `cpex = "0.2"` compiles no builtin plugins. The bundled set is opt-in via the new `builtins` feature (the common in-process set) or `full` (everything, incl. Valkey), with the granular plugin features (`jwt`, `oauth`, `pii`, `audit`, `cedar`, `cel`, `valkey`) preserved as passthroughs. The registration helpers and concrete factory types are re-exported from `cpex-builtins` and appear only when a builtins feature is enabled. `cpex-ffi` keeps its prior bundled set (four hook plugins + `cedar-direct`) by selecting that exact `cpex-builtins` feature subset. No FFI ABI change. (#72)
- `PluginFactoryRegistry::register` now logs a `tracing::warn!` when a registration overwrites an existing `kind` (last-writer-wins is unchanged, but silent override was a footgun). (#72)
- Builtin extension crates moved out of the flat `crates/` directory into a `builtins/` tree (`builtins/plugins/`, `builtins/pdps/`, `builtins/session/`, `builtins/cedarling/`) and renamed off the `apl-` prefix, since they are CPEX plugins that *use* APL hooks rather than APL itself: `apl-pii-scanner` → `cpex-plugin-pii-scanner`, `apl-audit-logger` → `cpex-plugin-audit-logger`, `apl-identity-jwt` → `cpex-plugin-identity-jwt`, `apl-delegator-oauth` → `cpex-plugin-delegator-oauth`, `apl-delegator-biscuit` → `cpex-plugin-delegator-biscuit`, `apl-pdp-cedar-direct` → `cpex-pdp-cedar-direct`, `apl-pdp-cel` → `cpex-pdp-cel`, `apl-session-valkey` → `cpex-session-valkey`, `apl-cedarling` → `cpex-cedarling`. The policy crates (`apl-core`, `apl-cmf`, `apl-cpex`) keep their names. Config-facing `kind:` strings and the FFI C ABI are unchanged. (#72)
- FFI `FFI_ABI_VERSION` bumped `1 → 2`: added the `cpex_apl_install` extern C function and changed `cpex_load_config` to run registered config visitors (it now calls `load_config_yaml` internally so `apl:` blocks are walked). The Go binding's `expectedFFIABIVersion` is bumped in lockstep. (#60)
- Size-first `[profile.release]`: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`. `libcpex_ffi.a` is linked statically into host binaries, so this flows straight into their image size — a representative statically-linked consumer shrank ~21%. `panic = "abort"` is intentionally not set (the FFI relies on `catch_unwind` at its `#[no_mangle]` boundary). No API or ABI change. (#69)
- Trimmed the workspace `tokio` feature floor from `["full"]` to `["rt", "rt-multi-thread", "sync", "time", "macros"]` — the union of what the crates actually use; `reqwest`/`hyper` still pull `net`/`io` where they need them via feature unification. Drops the unused `fs`/`process`/`signal` surface (and the `signal-hook-registry` dependency). (#69)
- `SessionStore` trait methods (`load_labels` / `append_labels`) now return `Result` so backend failures propagate to callers — the error channel fail-closed requires. `MemorySessionStore` is infallible and adapts trivially; the CMF invoker (`for_request` / `persist_session`) and the route handler propagate the error and fail the request closed on a load/append failure. This is part of the shared `SessionStore` contract that future bridges inherit. (#74)

### Removed

- Removed the `cpex-cedarling` crate (a Sub-step A stub with no real Cedarling calls), its `cpex-ffi` optional dependency + `cedarling` cargo feature, and the `cedarling` PDP dialect from the APL grammar (`PdpDialect::Cedarling` and `cedarling:` step recognition). This drops the only `git` dependency in the workspace (the Janssen `cedarling` crate, ~200 transitive deps), making every crate publishable to crates.io. Cedarling was wired nowhere — no config, host, or Go binding referenced it — so there is no functional change; the remaining PDP `kind:` strings (`cedar-direct`, `cel`) and the FFI C ABI are unchanged. A `cedarling`-backed PDP can still be supplied out-of-tree (it degrades to `PdpDialect::Custom`, alongside the resolver-less `opa` / `authzen` / `nemo` dialects).

### Fixed

- Cedar evaluation no longer fails with "recursion limit reached" on hosts that give the FFI a small thread stack (notably musl, whose default is 128 KiB). `cedar-policy` aborts when `stacker::remaining_stack()` is below its 100 KiB floor; the cedar dispatch in `apl-pdp-cedar-direct` is now wrapped in `stacker::maybe_grow`, so it runs on an adequately sized stack regardless of the host (a no-op when there is already headroom, e.g. glibc's 8 MiB threads). Regression test exercises a real evaluation on a 128 KiB stack. (#69)

## [0.1.1] - 2026-06-04

### Added

- Plugin bundling, catalog, installation and versioning ([#31](https://github.com/contextforge-org/cpex/pull/31))

### Fixed

- Implement `__eq__` and `__ne__` for CopyOnWriteDict ([#55](https://github.com/contextforge-org/cpex/pull/55))
- Respect `PLUGINS_LOG_LEVEL` environment variable in all runtime.py files ([#48](https://github.com/contextforge-org/cpex/pull/48))

## [0.1.0] - 2026-05-05

### Added

- Initial release

[Unreleased]: https://github.com/contextforge-org/cpex/compare/0.3.1...HEAD
[0.3.1]: https://github.com/contextforge-org/cpex/compare/0.3.0...0.3.1
[0.3.0]: https://github.com/contextforge-org/cpex/compare/0.2.3...0.3.0
[0.2.3]: https://github.com/contextforge-org/cpex/compare/0.2.2...0.2.3
[0.2.2]: https://github.com/contextforge-org/cpex/compare/0.2.1...0.2.2
[0.2.1]: https://github.com/contextforge-org/cpex/compare/0.2.0...0.2.1
[0.2.0]: https://github.com/contextforge-org/cpex/compare/0.1.1...0.2.0
[0.1.1]: https://github.com/contextforge-org/cpex/compare/0.1.0...0.1.1
[0.1.0]: https://github.com/contextforge-org/cpex/releases/tag/0.1.0
