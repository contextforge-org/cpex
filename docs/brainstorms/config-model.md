---
date: 2026-12-02
topic: config-model
---

# Shared CPEX configuration model for Rust and Python

Requiring YAML makes it harder for clients to load CPEX configuration dynamically. For example, a multi-tenant application might store policy in a database and build a configuration for each tenant. Today, Rust callers use YAML text for a full APL load, and the Python constructor takes a YAML file path. A shared config object would let both clients validate a policy revision before saving it and load it directly from memory. [Python constructor](../../bindings/python/src/manager.rs#L266)

## Current loading path

CPEX delegates loading to Praxis Policy Engine (PPE). `load_config_yaml` validates the document, registers plugins, and passes the raw document tree to the Authorization Policy Layer (APL) visitor. The visitor compiles policy and installs handlers. PPE's public Rust `PolicyConfig` represents the typed core fields. Passing it directly to `load_config` skips the APL visitor, even when the host has registered one. For example, a route's `authorization.pre_invocation` rules need the visitor to become enforcement handlers. [CPEX loading architecture](../content/docs/configuration.md#loading-architecture) · [PPE YAML loader](https://github.com/praxis-proxy/policy/blob/v0.5.0/crates/ppe-core/src/engine.rs#L1532)

## Shared public API

Expose one Rust `cpex::Config` and wrap that same type as `cpex.Config` in Python with PyO3. Both constructors build the complete authored document from a structured input, including APL fields and top-level `groups`. They run the same document checks and report invalid rules before an engine is created. The engine loader uses the validated document directly in memory.

Rust can pass a structured value such as a `serde_json::Value` assembled from database records. It can reuse the resulting `Config` when building an engine.

```rust
use std::sync::Arc;

let config = cpex::Config::from_value(tenant_policy)?;
let engine = Arc::new(cpex::PolicyEngine::default());
cpex::host::install_host_defaults(&engine, false);
cpex::load_config_document(&engine, &config)?;
engine.initialize().await?;
```

Python can pass a dictionary with the same fields. The binding converts it directly into the Rust document and calls the same CPEX loader.

```python
config = cpex.Config.from_dict(tenant_policy)
engine = cpex.PolicyEngine(config)
await engine.initialize()
```

YAML remains an input format. The existing YAML entry points parse it into a document and use the same load path. Constructing a `Config` checks document shape, core references, and APL expressions. Loading resolves the target host's factories and installs the compiled handlers. Initialization resolves secrets and starts plugins.

## Option 1 — CPEX owns the model

PPE exposes value-based validation and loading for the in-memory document tree its YAML loader already builds. `load_config_yaml` parses text and delegates to the value loader, which runs the existing factory and visitor passes. CPEX owns `Config` and uses the value-based APIs for both Rust and Python. The value loader can use PPE's existing `serde_yaml::Value` internally. Rust and Python construct the tree directly, so neither has to generate YAML text. [PPE YAML loader](https://github.com/praxis-proxy/policy/blob/v0.5.0/crates/ppe-core/src/engine.rs#L1532)

This gives CPEX control of the public model with a smaller upstream change. The document must retain the authored groups and APL fields that the visitor reads. PPE's normalized `PolicyConfig` folds `groups` into an internal field that serialization omits. [PPE config parser](https://github.com/praxis-proxy/policy/blob/v0.5.0/crates/ppe-core/src/config.rs#L1130)

## Option 2 — PPE owns the model

PPE exposes a complete `PolicyDocument` with typed APL fields and a loader that compiles those fields directly. CPEX re-exports the model as `cpex::Config`, and Python wraps it. YAML, Rust objects, and Python dictionaries feed the same validator and compiler.

This puts the document schema and its loader in the same crate family. It requires a larger PPE change to model the APL sections and adapt the visitor to consume them.

## Multi-tenant lifecycle

The host builds and validates a `Config` when a tenant's policy revision changes. It builds and initializes a candidate engine, then swaps it into that tenant's cache entry after initialization succeeds. If validation or startup fails, the current engine keeps serving. Requests reuse the active engine for that tenant.

