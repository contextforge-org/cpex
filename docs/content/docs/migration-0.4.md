---
title: "Migrating to 0.4"
weight: 124
---

# Migrating to CPEX 0.4

CPEX 0.4.0 uses PPE 0.8.0 with the RustCrypto backend. It requires no FIPS provider or OpenSSL FIPS installation. The stable builtin set now includes Basic authentication, Kubernetes TokenReview and SubjectAccessReview, OAuth introspection and HTTP metadata fetching. Experimental rate limiting is not enabled.

Upgrade the Rust/Python packages and Go module together. The native FFI artifact now uses **ABI 4** because the conversation-history wire contract changed. An older Go module rejects the new library at startup.

## Configuration

CIBA requires an explicit correlation store and rejects unknown config keys:

```yaml
plugins:
  - name: approver
    kind: elicitation/ciba
    hooks: [elicit]
    capabilities: [perform_http]
    config:
      backchannel_endpoint: https://idp.example.com/ciba
      token_endpoint: https://idp.example.com/token
      client_id: gateway
      client_secret_source: { kind: env_var, name: CIBA_CLIENT_SECRET }
      store: { kind: memory }
```

Memory state is local to the plugin instance. Shared deployments can configure PPE's Valkey correlation store. Storage failures halt approval as `elicitation.store_unavailable` / JSON-RPC `-32122`; do not forward the operation.

JWT credential locations now use `credential: { kind: header, name: Authorization }`. Legacy `header:` remains accepted. Bare-token Rust callers must provide a matching `source_header` for custom locations. Python and Go callers should supply the original header map; identity results omit those secret inputs. Resolver-owned fields remain invalid on binding input.

Review monitoring that matches extraction codes: malformed JWT credentials now report `auth.malformed_credential`; missing, empty and ambiguous locations have distinct credential codes. DPoP is opt in per trusted issuer, needs `read_headers`, and returns verified `key_binding` on the resolved subject, client or workload.

## Changes from PPE 0.6.0 through 0.8.0

Ordinary `run()` and field-pipeline capabilities now apply only to the request or response half where the plugin runs. A pre-invocation plugin's `read_client` or `read_workload` no longer unlocks a post-invocation predicate. Rust hosts can supply explicit baseline grants through `AplOptions.base_capabilities`; bindings use PPE's defaults. Move the reader to the applicable half or use a Rust host with deliberate baseline grants. Delegation, elicitation and metadata-fetch grants remain route-wide.

Assertions targeting `Authorization`, `Proxy-Authorization`, `Cookie` or `Set-Cookie` require `allow_credential_target: true`. Rust `HeaderEntry` and `ResolvedHeader` literals need that field. Metadata assertions require an earlier reachable `fetch(instance)`; Cedar schemas using metadata must declare `context.metadata` and `context.metadata_provenance`.

APL fetch sources declare `hooks: [metadata.fetch]`, `mode: sequential` and `on_error: fail` or `ignore`. Each source can be fetched once per compiled route, outside `parallel`. APL acquires and consumes facts internally on every binding surface; caller-supplied acquired metadata and direct typed fetch/revocation dispatch remain unsupported.

With `base_dir` set on the file secret provider, use relative symlinks. Absolute symlinks now fail even when the target is inside the directory. HTTP retries respect invocation deadlines and return `HttpTransportError::Timeout` on expiry.

Rust callers must account for `Effect::Fetch`, `RouteDispatchPlan.metadata_entries`, revocation config fields and errors, `DecodingKeySource::OidcDiscovery`, and `RawInboundToken.issuer`. `RoutePluginEntry::pick_entry` takes a leading hook-family name. `PdpFactory` lives in APL runtime and takes `&PdpHostServices` in `build`; the facade path is preserved. Install HTTP transport before loading HTTP-backed PDPs. `PdpDecision` adds `cacheable`. `OcsfAuditConfig` uses `output: OutputSelection` and `new()`; its YAML shape remains the same. Custom Basic directories accept `BasicCredential` in `lookup`.

PPE adds optional OIDC discovery and revocation configuration. Revocation checkers fail closed; `engine_settings.require_revocation` rejects uncovered authentication routes. These checks require policy configuration. Token-based revocation also needs the live raw credential and its validating issuer: use Go `InvokeResolved` or retain canonical Rust extensions. Separate Python identity/policy calls serialize the extensions and lose the raw token; that flow cannot carry token-based revocation credentials. Replacing an identity drops the previous raw token unless the resolver explicitly supplies it again. JWT and introspection on the same credential header remain unsupported upstream.

Go resources now carry `Title` and `Icons`, and prompt results carry `Description`. These are additive CMF fields; ABI 4 remains the contract for this release. Legacy Python prompt plugins receive and can update descriptions. Resource title/icons stay on the canonical CMF resource during legacy worker edits.

## Request state

Pass each returned context table to the next hook **in the same request**. Start a new table for a new request. Go's `InvokeResolved` carries the table through identity and downstream policy, keeping DPoP proof reuse within one request distinct from replay on another request.

`HttpExtension.query` is the raw query without `?`. Go uses `*string`: nil means no query and an empty string means a bare `?`. Supply `client_address` from the host's trusted peer context; PPE normalizes it. Do not copy these fields from untrusted forwarding headers.

Results redact a present query to `[REDACTED]` and anonymize client addresses (IPv6 to a /64 prefix). Reconstruct live HTTP state from the original request before a separate hook call. Python and FFI reject that query marker as input. Preserve resolved identity and key bindings while restoring HTTP state.

Conversation history is a list of CMF messages, oldest first. Go's `ConversationContext.History` is now `[]Message`; Python uses message dictionaries with `role` and `content`. Move free-form history strings to `summary`.

## Support boundaries

| Capability | Rust host | Python/Go bindings | Isolated Python plugins |
|---|---|---|---|
| Live HTTP query and normalized client address | supported | supported; restore live query between calls | canonical values preserved; query access rejected |
| `llm_request` | typed PPE carrier | non-null input rejected | access and replacement rejected |
| Acquired `metadata` | framework installation API | non-null input rejected | access and replacement rejected |
| `ratelimit.pre_identity`, `ratelimit.post_identity` | typed HTTP hooks; host dispatches stages | rejected; no HTTP payload carrier | unavailable |
| Header credential sources | supported | supported | supported |
| Cookie/query raw credential sources | supported | HTTP state supported; no dedicated raw carrier | rejected rather than converted to headers |

An isolated plugin explicitly requesting `read_query`, `read_llm_request` or `read_metadata` fails before worker startup. `read_all` also fails if its effective view contains these unsupported slots. Use `for_child_request()` for a new Rust child invocation so acquired metadata does not inherit into it.

Direct `ratelimit.llm_input`, `metadata.fetch` and `revocation.check` calls also require typed Rust APIs; the bindings reject them. APL performs metadata and revocation checks internally. Rust hosts enabling a limiter must dispatch pre-identity once before resolution, post-identity once after all resolvers, then the governed hook, including anonymous requests. Stop at a denial. CPEX's helpers do not enable or orchestrate a limiter.

## Policy and auditing

APL `&` and `|` can settle from a decisive operand even when the other operand cannot be ordered. Review policies relying on NaN or other unorderable values.

Enabled hookless audit sinks can load beside routes under `dispatch: policy`. Reference audit loggers need an explicit `destination:`, and transcript recorders need `exporters:`. Register their Rust factories before loading; CPEX does not bundle them. See [Auditing]({{< relref "/docs/auditing" >}}).

Keep the existing once-per-engine Rust builtin-install rule and binding guards. Builtin installation still appends visitors. PPE 0.8.0 adds named private destinations for Rust hosts through `HyperTransport::with_private_destinations`; the binding opt-in remains engine-wide.
