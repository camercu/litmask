# litmask

A Rust library that obfuscates string literals at compile time and
decrypts them at runtime, defeating static binary analysis tools that
recover plaintext from a compiled program (`strings(1)`, disassemblers,
hex editors). The bounded goal is to raise the cost of static binary
analysis from minutes to hours; it is not a credential vault.

For how the pieces fit together, read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
first — this file is the **glossary** that pins the canonical terms.
Definitions are one sentence; byte layouts, derivation formulas, and
ordering rules live under [Relationships](#relationships).

## Language

### Keys

**Mask key** ([`MaskKey`]):
The 32-byte AEAD key that encrypts every **blob** of one **masking crate**.
_Avoid_: "master key", "litmask key", "internal key".

**Unlock key** ([`UnlockKey`]):
The 32-byte AEAD key that encrypts the **mask key** into the **wrapper**.
_Avoid_: "user key", "external key", "configuration key".

**Root seed**:
The 32-byte build-time value supplied by the operator or sourced from OS
randomness. It is an input to artifact seed derivation.
_Avoid_: "rng seed" in code (it's just "seed"); reserve "RNG seed" for the
`LITMASK_RNG_SEED` env var name.

**Artifact seed**:
The 32-byte value derived from the root seed, package identity, and seal
inputs. It derives the mask key and nonces for that package's build.

**Unlock material** ([`UnlockMaterial`]):
Operator-supplied bytes of any length from which the External-tier
**unlock key** is derived, validated as non-empty.
_Avoid_: "key" for the raw bytes (material is not yet a key).

**Weak-mask key**:
The 64-byte XOR key, derived from the **wrapper nonce** alone, that
`weak_mask!` obfuscates with.
_Avoid_: "weak key" (a cryptographic term for a flawed cipher key),
"XOR key", "obfuscation key".

### Cryptographic artifacts

**Wrapper**:
The 61-byte envelope around one **masking crate**'s encrypted **mask key**.
_Avoid_: "envelope", "container", "encrypted mask_key" (the wrapper IS
the encrypted mask key plus its nonce and tag).

**Blob** (per-string ciphertext blob):
The encrypted form of a single masked literal, one per `mask!()` call site.
_Avoid_: "ciphertext" alone (ambiguous with the wrapper's ciphertext field);
"encrypted literal".

**Nonce**:
A 12-byte AEAD nonce, of two kinds: the **wrapper nonce** (one per build)
and the **call-site nonce** (one per `mask!()` call site and plaintext).

**Format version** ([`FormatVersion`]):
The wire-format version byte of the **wrapper**, carried inside the AEAD
plaintext; current value `0x01` (`V1`).

### API surface

**Key provider** ([`KeyProvider`]):
Trait that supplies the **unlock key** at runtime.
_Avoid_: "key source", "key backend".

**Mask** (verb): To encrypt a literal at compile time via `mask!()` or
its variants. **Unmask** is the inverse runtime operation.

**`mask!`**: Strong-obfuscation macro that AEAD-encrypts a literal with
the **mask key** and returns an owned value.

**`mask!` family**: The masking variants of stdlib macros —
`mask_format!`, `mask_print!`/`mask_println!`/`mask_eprint!`/`mask_eprintln!`,
`mask_write!`/`mask_writeln!`, `mask_panic!`/`mask_todo!`/`mask_unimplemented!`/`mask_unreachable!`,
`mask_concat!`, `mask_env!`, `mask_option_env!`, `mask_include_str!`,
`mask_include_bytes!`, `mask_file!`.

**`weak_mask!`**: Anti-`strings(1)` obfuscation macro that XORs a literal
against the **weak-mask key** and is usable before the runtime is unlocked.
_Avoid_: "soft mask", "light mask".

**Bootstrap string**: A non-secret string a governing `init!(<provider>)`
needs before the runtime is unlocked (an env-var name, a file path) —
the only legitimate `weak_mask!` input.

**`mask_stack!`** (EXPERIMENTAL, `unstable-stack` feature): Zero-heap
variant of `mask!` that decrypts into a **stack guard**.

**Stack guard** ([`MaskStr`] / [`MaskBytes`] / [`MaskCStr`]): The
self-zeroizing inline `[u8; N]` buffer `mask_stack!` returns.

**`#[mask_all]`**: Module attribute that rewrites every masking-eligible
literal in a module to the matching **`mask!` family** macro and swaps
plain derives for masking derives.

**Strict mode** (`#[mask_all(strict)]`): The `#[mask_all]` mode that turns
every **skipped literal** warning into a compile error.

**Skipped literal**: A literal `#[mask_all]` leaves in cleartext, reported
by a `deprecated`-lint warning tagged with its skip kind.

**`unmasked!`**: Identity macro marking a literal as deliberately left in
cleartext.

**`#[unmasked_derive]`**: Marker that opts one type out of `#[mask_all]`'s
derive swapping.

**`MaskDebug`**: Derive macro generating a `core::fmt::Debug` impl
whose type, field, and variant names go through the same AEAD pipeline
as `mask!` instead of landing as cleartext in the binary.
_Avoid_: "debug mask", "masked debug derive" (the derive masks names,
not formatted values).

**`MaskSerialize`** (EXPERIMENTAL, `unstable-serde` feature): Derive
macro generating a `serde::Serialize` impl whose type, field, and enum
variant names go through the same AEAD pipeline as `mask!`.
_Avoid_: "serde mask", "masked serde derive" (the derive masks names,
not serialized data).

**`MaskDeserialize`** (EXPERIMENTAL, `unstable-serde` feature): Derive
macro generating a `serde::Deserialize` impl whose type, field, and enum
variant names go through the same AEAD pipeline as `mask!`.
_Avoid_: "serde unmask", "masked deserialize derive" (the derive masks
names, not deserialized data).

**Output zeroization**: Wrapping a masked output in [`Zeroizing`] so its
buffer is overwritten on drop — memory-remanence hygiene, not a Level 4
defence.

**`init!`**: Proc-macro that installs a process-global **governing
provider** and eagerly unlocks the host's own **wrapper** through it.
_Avoid_: "lock to machine", "machine_id form".

**Seal** · **bind** · **govern** (verb triad): The build **seals** (fixes
the tier and key material at compile time); `bind_to_machine` **binds**
(re-reads the host machine id at runtime and succeeds only on the sealed
machine); the host **governs** (installs the **governing provider** for
the graph).

### Errors and failure reporting

**Init error** ([`InitError`]): The failure `init!` returns — a
**key error**, a decryption failure, or an unsupported **format version**.

**Key error** ([`KeyError`]): The failure a **key provider** returns —
not found, permission, invalid format, or an upstream provider error.

**Profile split**: The rule that a runtime failure panics with a bare,
message-less `panic!()` in release and with actionable litmask text in
debug.

**Failure tag**: The closed, hyphenated slug (`non-literal`,
`tier-mismatch`, …) every litmask compile error carries after
`<macro>!`.

### Build pipeline

**Build helper** (`litmask_build::emit()`): The `build.rs` entry point
that seals one **masking crate**.

**Seal tier**: How the **unlock key** is sourced for a build. Prose
names a tier by its enum spelling (**Embedded**, **External**,
**Machine**, **MachineExternal**); the tier tag appears only in code
font.
_Avoid_: "level", "mode", "key tier", "keying tier".

**Embedded** (tier tag `embedded`, enum `Embedded`): The default, keyless **seal tier**
whose **unlock key** is recomputed from the **wrapper nonce** — the
obfuscation floor.
_Avoid_: "no key", "unsealed".

**External** (tier tag `external`, enum `External`): The **seal tier**
whose **unlock key** derives from **unlock material**.

**Machine** (tier tag `machine`, enum `Machine`): The **seal tier** whose
**unlock key** derives from the host **machine id**.

**MachineExternal** (tier tag `machine_external`, enum
`MachineExternal`): The **seal tier** that composes the machine and
external factors: two-factor unlock, needing both the build's host and
the **unlock material**. Prose describes it as two-factor; its name is
**MachineExternal**.
_Avoid_: "two-factor tier" as its name.

**`LITMASK_SEAL_TIER`**: Build-authoritative, non-secret tag published
by `emit()` via `cargo:rustc-env` that names the build's **seal tier**.

**Embedded-floor warning**: The `cargo:warning=` `emit()` prints when a
release build seals at the **Embedded** tier.

### CLI

**`litmask keygen`**: Subcommand that mints **unlock material** — 32
random bytes, base64url-encoded.

**`litmask show-machine-id`**: Subcommand that prints this host's
**machine-id token** to stdout, with usage prose on stderr.

**Machine id** ([`MachineId`]): The raw, non-empty host identifier
(`machine_uid::get()`) the **Machine** tier derives its key from.

**Machine-id token** (self-checking token): The host **machine id**
followed by `.` and a short checksum.
_Avoid_: "machine-id checksum", "fingerprint".

### Usage patterns

How litmask is consumed across a dependency graph. **Self-masking**,
**transparent masking**, and **governed masking** — backed by the
**mask-key cache**, the **governing provider**, the **uniform seal**, and
the **govern** verb — are all implemented (ADR-0001).

**Masking crate**:
Any crate (lib or bin) with `mask!()` call sites and its own build
**seal** — its own `build.rs`/`emit()`, **seed**, **mask key**, and
**wrapper**.
_Avoid_: "mask unit", "masked crate".

**Masking library**:
A **masking crate** shipped as a library dependency — the transitive form
a **host binary** links.

**Host binary**:
The final linked artifact carrying one or more **masking crates**.
_Avoid_: "consumer binary" (overloads the general "consumer crate").

**Self-masking**:
The **host binary** is itself the sole **masking crate**, masking its own
strings.

**Transparent masking**:
A **host binary** links **masking libraries** and is unaware litmask is a
transitive dependency.
_Avoid_: "autonomous masking" (considered, rejected — see flagged ambiguities).

**Governed masking**:
A **host binary** installs one **governing provider** that opens every
masking crate's **wrapper** across the graph.

**Lazy unlock**: Unlocking a **wrapper** on the first `mask!()` that needs
it, rather than in `init!`.
_Avoid_: "lazy init", "self-initialize", "self-unlock" as separate terms
(all name this one mechanism).

**Mask-key cache**:
The process-global store of decrypted **mask keys**, one entry per
**masking crate**, keyed by its complete **wrapper**.
_Avoid_: "key registry", "mask-key cell", "mask_key_store" in prose.

**Governing provider**:
The process-global **unlock key** source a **host binary** installs through
`init!`, consulted for every **wrapper**.
_Avoid_: "ambient provider", "host provider", "governor" in prose (code
name: `Governor`).

**Uniform seal**:
A build in which every **masking crate** in the graph is sealed under the
same **seal tier** and the same factors, so one **governing provider** opens
all their **wrappers**.
_Avoid_: "graph seal", "shared seal".

**Govern** (verb):
What a **host binary** does in **governed masking** — install the
**governing provider** for the whole graph.

## Event model

The model splits by **actor and phase**, which is where the domain splits:
an operator provisions key inputs, the build seals, the compiler masks,
the running process unlocks and unmasks. These four phases are real
boundaries in compile-time obfuscation (each sees different secrets), and
the crate layout mirrors them: `litmask-cli`, `litmask-build`,
`litmask-macros`, `litmask` runtime. `litmask-internal` (shared wire format
and KDFs) is a technical layer, not a domain part.

### Provisioning (operator, `litmask` CLI)

Scenario: an operator mints material for an External seal and captures a
deploy host's id for a Machine seal.

| Command | Events | Standard name | Code |
|---|---|---|---|
| Mint unlock material | Material printed (exit 0); OS randomness unavailable (exit 69) | sysexits `EX_OK`, `EX_UNAVAILABLE` | `litmask keygen` |
| Show machine id | Token printed (exit 0); machine id unreadable or empty (exit 69) | sysexits `EX_UNAVAILABLE`; machine-id(5) | `litmask show-machine-id` |
| | Bad arguments (exit 64) | sysexits `EX_USAGE` | clap parse failure |

Views: **machine-id token** on stdout.

### Sealing (build, `build.rs`)

Scenario: `LITMASK_UNLOCK_KEY="$(litmask keygen)" cargo build --release`.

| Command | Events | Standard name | Code |
|---|---|---|---|
| Seal the build | Seed sourced (env, persisted, or fresh); seal tier selected; wrapper sealed; artifacts written to `OUT_DIR` | key wrapping (AEAD-based, not NIST SP 800-38F KW); envelope encryption | `litmask_build::emit()` |
| | Seal tier published | Cargo `rustc-env` directive | `cargo:rustc-env=LITMASK_SEAL_TIER=<tag>` |
| | Embedded-floor warning emitted (release only) | Cargo `cargo:warning` | `embedded_floor_warning` |
| | Empty material refused (build panic) | | [`EmptyMaterial`] → `emit()` panic |
| | Machine-id token rejected: no check group, check mismatch, empty id (build panic) | | [`MachineTokenError`] `Malformed` / `CheckMismatch` / `EmptyId` |
| | Malformed `LITMASK_RNG_SEED` refused (build panic) | | `decode_env_seed` |

Inputs (related flags share the row above): `LITMASK_UNLOCK_KEY`,
`LITMASK_MACHINE_ID`, `LITMASK_RNG_SEED`, `LITMASK_STACK_LIMIT`, `PROFILE`.
Views: `LITMASK_SEAL_TIER` (read by `init!`).
Automations: tier selected → tier tag published; release profile +
Embedded tier → Embedded-floor warning; any `LITMASK_*` input changed →
build re-runs (`rerun-if-env-changed`).

### Masking (compile time, proc-macros)

Scenario: `mask!("secret")`, then `#[mask_all(strict)]` on a module with
a `match` arm literal.

| Command | Events | Standard name | Code |
|---|---|---|---|
| Mask a literal | Literal masked (blob embedded) | AEAD authenticated encryption (RFC 5116); "string encryption" (obfstr, litcrypt prior art) | `mask!`, `mask_stack!` |
| Mask a formatted / printed / written / panic message | Template fragments masked | `format!` family (Rust std) | `mask_format!`, `mask_print!` … `mask_unreachable!` |
| Mask a compile-time input | Input masked | `include_str!`, `env!`, … (Rust std) | `mask_include_str!`, `mask_include_bytes!`, `mask_concat!`, `mask_env!`, `mask_option_env!`, `mask_file!` |
| Weak-mask a bootstrap string | Literal XOR-obfuscated | XOR cipher | `weak_mask!` |
| Mask a module | Literals rewritten; derives swapped; literal skipped (warning) | | `#[mask_all]`, `#[mask_all(strict)]` |
| Opt a literal or type out | Literal left in cleartext | | `unmasked!`, `#[unmasked_derive]` |
| Mask type names | Names masked | `derive(Debug)`, serde derives | `MaskDebug`, `MaskSerialize`, `MaskDeserialize` |
| Check `init!` form | Form↔tier mismatch, or no tier set (compile error) | | `init! tier-mismatch` |
| | Argument rejected (compile error, one per failure tag) | Rust `compile_error!` | `<macro>! non-literal`, `missing-arg`, `read-failure`, `unset`, `unicode-failure`, `invalid-arg`, `args-not-allowed`, `grammar`, `duplicate-name`, `positional-after-named`, `positional-unused`, `named-unused`, `positional-out-of-range`, `invalid-placeholder`, `template-syntax` |
| | Stack buffer over `LITMASK_STACK_LIMIT` (compile error) | | `mask_stack!` |
| | Build artifacts missing (`OUT_DIR` unset or unreadable; expansion panic) | | every masking macro |

Automations: strict mode + skipped literal → compile error;
`#[mask_all]` + plain `derive(Debug)` / serde derive → masking derive.

### Unlocking and unmasking (runtime)

Scenario: a host on an External seal calls `init!(provider)?`, then a
transitive masking library's first `mask!()` fires.

| Command | Events | Standard name | Code |
|---|---|---|---|
| Govern the graph | Governing provider installed (first wins; a repeat is a no-op); host wrapper unlocked | key unwrapping (AEAD-based) | `init!(provider)`, `init!(bind_to_machine)`, `init!(bind_to_machine + provider)` |
| | Unlock key not found (78); permission denied (77); invalid format (65); upstream provider failed (69) | sysexits `EX_CONFIG`, `EX_NOPERM`, `EX_DATAERR`, `EX_UNAVAILABLE` | `InitError::KeyProvider(KeyError::{NotFound, Permission, InvalidFormat, Provider})` |
| | Wrapper decryption failed — wrong key or tamper (65) | AEAD authentication failure; sysexits `EX_DATAERR` | `InitError::Decryption` |
| | Unknown format version (70) | sysexits `EX_SOFTWARE` | `InitError::UnsupportedFormat` |
| Supply an unlock key | Key supplied; key error | | `KeyProvider::unlock_key`, `EnvVarProvider`, `FileProvider` |
| Unmask a literal | Plaintext returned | AEAD decryption (RFC 5116) | each `mask!` family expansion |
| | Wrapper lazily unlocked | lazy initialization | first `mask!()` per wrapper |
| | Unlock refused: non-Embedded seal, no governing provider (panic) | | init-ordering diagnostic |
| | Blob decryption failed — tamper or wrong key (panic) | AEAD authentication failure | bare `panic!()` in release |
| | Decrypted bytes not valid UTF-8 / C string (panic) | | profile-split diagnostics |
| | Second masking crate refused under `no_std` (panic) | | `extra_masking_crate_no_std` |

Views: [`InitError::sysexit_code`], `EnvVarProvider::var_name`, the
`Display` tokens of [`InitError`] / [`KeyError`] (`key_provider:not_found`,
`decryption_failed`, `unsupported_format`, …).
Automations: first `mask!()` on an uncached wrapper → lazy unlock;
governing provider installed → lazy unlock consults it for every wrapper;
no governing provider + Embedded tag → unlock through
`EmbeddedProvider`; no governing provider + any other tag → refuse; [`KeyError`] → `InitError::KeyProvider`;
[`EmptyMaterial`] → `KeyError::InvalidFormat`.

Unmapped: [`KEY_LEN`] (key-size constant); features `test-util`,
`provider-examples` (test and example hooks). The `#[doc(hidden)]` `__internal` seams and
`__*!` plumbing macros are outside the public surface.

## Relationships

### Key hierarchy

- One **artifact seed** per package build derives one **mask key** and all
  **nonces**.
  The **unlock key** is nonce-derived (Embedded tier; the wrapper nonce
  itself comes from the seed) or provider-supplied, never drawn from the
  seed's ChaCha20 stream.
- The **mask key** is the first 32 bytes of a ChaCha20 RNG seeded with
  the **seed**, so a leaked seed yields the mask key.
- One **mask key** per build → encrypts every per-call-site **blob**
  AND is itself encrypted into the **wrapper** under the **unlock
  key**.
- The **mask key** is generated once per build, decrypted once per process
  per **wrapper** (at `init!` or by **lazy unlock**), and held in the
  **mask-key cache** for the program's lifetime (leaked, never reclaimed).
- The **unlock key** lives outside the binary; the **wrapper** lives
  inside it, sealed under the **unlock key** at build time.
- No **unlock key** is written to disk — the runtime re-derives (Embedded)
  or re-sources (keyed tiers) it.
- The **unlock key** is recomputed identically at build and at runtime in
  the Embedded tier, so nothing is stored between them. Higher seal tiers
  instead source it at runtime from a **key provider**, keeping it out of
  the binary.
- The **root seed** is persisted (debug builds only) at
  `target/<profile>/litmask_seed.bin` so two cargo invocations in the same
  target directory produce matching artifacts.
- Root seed source priority: `LITMASK_RNG_SEED` (base64url, exactly 32 bytes,
  any profile) → persisted seed file (debug only) → fresh OS randomness
  (persisted on debug, not on release).

### Byte layouts

- **Wrapper** (61 bytes): 12-byte cleartext **nonce** + 33-byte ciphertext
  of `format-version byte ‖ mask key` + 16-byte authentication tag.
- The **format version** is authenticated inside the AEAD plaintext, never
  cleartext, and checked only after the tag verifies; the cipher is fixed
  at compile time and never written to the wire.
- The wrapper has no cleartext header: the nonce at offset 0 is its only
  cleartext field.
- The **wrapper** is embedded in the user binary's `.rodata` and read by
  reference via `include_bytes!`.
- **Blob**: 12-byte nonce + ciphertext + 16-byte tag; no version byte, no
  cipher byte, no header.
- **Weak-mask key** (64 bytes): 32 bytes of position-dependent bit rotations of
  the wrapper nonce (`rotated[i] = nonce[i % 12].rotate_left(i)`),
  concatenated with 32 bytes from `BLAKE3::keyed_hash(rotated, nonce)`.
  The derivation uses no string literals (avoiding binary fingerprints)
  and depends only on the nonce.
- **Machine-id token**: `raw_id "." base64url(BLAKE3(raw_id)[..5])` — a
  7-character check group; the raw id never contains `.`, so the token
  splits at its single `.`.

### Derivations (KDF contexts)

Every context string carries a `-v1` suffix; changing one is a breaking
change that orphans every wrapper sealed under it. Runtime callers pass
each context through `weak_mask!` so it never lands in the binary.

- **Embedded** unlock key: `BLAKE3::derive_key("litmask-embedded-v1",
  wrapper_nonce)`.
- **External** unlock key: `BLAKE3::derive_key("litmask-unlock-v1",
  material)` — material-only, no per-build salt, so one external key can
  open every wrapper sealed under it (what makes governed masking work).
- **Machine** unlock key: `salt = BLAKE3::derive_key("litmask-machine-id-salt-v1",
  wrapper_nonce)`; key = `BLAKE3::derive_key("litmask-machine-id-v1",
  len(id) ‖ id ‖ salt)`, `len` an 8-byte little-endian prefix.
- **MachineExternal** unlock key: `BLAKE3::derive_key("litmask-2fa-v1",
  len(machine_key) ‖ machine_key ‖ len(external_key) ‖ external_key)`,
  machine-first, each factor a finished key.
- **Wrapper nonce**: first 12 bytes of `BLAKE3::keyed_hash(seed,
  "wrapper")` — from the seed and a fixed domain separator.
- **Call-site nonce**: first 12 bytes of `BLAKE3::keyed_hash(seed,
  "call-site" ‖ len64le(file) ‖ file ‖ line32le ‖ column32le ‖ plaintext)`,
  where `file` is manifest-relative — from the seed and the site's
  identity plus its plaintext.
- **Unlock material** normalization: strip at most one trailing newline
  (`\r\n` or `\n`), then reject empty; trailing spaces and tabs stay.
  `UnlockMaterial` is the one form the unlock KDF accepts.
- **Machine id**: non-empty by construction (an empty id is a broken read,
  rejected at decode), so the machine KDF cannot be handed one.

### Seal tiers and `init!`

- **Seal tier** ascends in strength: **Embedded** (default — nonce-derived,
  keyless obfuscation floor), **External** (provider-supplied), **Machine**
  (machine-ID-bound), **MachineExternal** (both).
- Tier selection is presence-driven: no input → Embedded;
  `LITMASK_UNLOCK_KEY` → external; `LITMASK_MACHINE_ID` → machine; both →
  machine_external.
- `emit()` publishes the chosen tier as the **`LITMASK_SEAL_TIER`** tag
  (e.g. `embedded`). `init!` reads it at macro-expansion time to
  cross-check that the chosen form matches the sealed tier.
  `LITMASK_SEAL_TIER` is the sole `LITMASK*` value whitelisted onto
  `rustc-env` and is never embedded in the shipped binary.
- `init!` has three forms, each unlocking one tier:
  `init!(<provider>)` takes any **key provider** and unlocks an
  **External** seal; the `init!(bind_to_machine)` keyword form unlocks a
  **Machine** seal; `init!(bind_to_machine + <provider>)` unlocks the
  **MachineExternal** seal. The keyless **Embedded** seal unlocks by
  **lazy unlock** on the first `mask!()`. Any form↔tier mismatch is a
  `compile_error!`. There is no bare `init!()`.
- `init!` returns `Result<(), InitError>`. The first governing `init!`
  wins; a later one is a no-op.
- **Lazy unlock** rule: on the first `mask!()` for an uncached
  **wrapper**, an installed **governing provider** supplies the key
  regardless of tier; otherwise only Embedded wrappers unlock keyless,
  and any other tier refuses (panics), naming the ordering bug.
- A **key provider** supplies the **unlock key** at runtime; the host's
  governing `init!(...)` — or, on an Embedded-sealed build, the first
  `mask!()` call (**lazy unlock**) — invokes it.
- Public built-in providers: [`EnvVarProvider`] (env var, default
  `LITMASK_UNLOCK_KEY`) and [`FileProvider`] (path). The keyless default
  and the machine-ID binding are backed by `pub(crate)` providers —
  `EmbeddedProvider` (recomputes the **unlock key** from the wrapper's
  cleartext **nonce**) and the machine-ID provider (`MachineIdProvider`) —
  reachable only through the tier machinery (`init!(bind_to_machine)`, or
  **lazy unlock** for Embedded), never named in downstream code.
- **Build helper** steps: generate the **seed**, derive the **mask key**
  and **nonces**, establish the **unlock key** for the tier
  (nonce-derived for Embedded, provider- or machine-sourced above it),
  encrypt the **mask key** into the **wrapper**, and write the
  key/seed/wrapper artifacts (`litmask_key.bin`, `litmask_seed.bin`,
  `litmask_wrapper.bin`) to `OUT_DIR`.
- `emit()` decodes and validates a **machine-id token** before it seals
  — rejecting an id mistyped or mangled in transit _before_ it seals a
  binary nobody can open — then derives the **Machine** key from the bare
  raw id. `LITMASK_MACHINE_ID` requires the token form.

### CLI

- `litmask keygen` prints 32 random bytes, base64url without padding
  (43 characters), to stdout, with nothing on stderr — a pure generator:
  pipe it into `LITMASK_UNLOCK_KEY` to seal an **External**-tier build, or
  stash it in a secret store.
- `keygen` output is **unlock material**, not a finished **unlock key**:
  `EnvVarProvider`/`FileProvider` still run the unlock KDF over it.
  Validated material is non-empty after the trailing-newline strip (an
  unpopulated secret is rejected).
- The **machine-id token** printed by `show-machine-id` is the value a
  consumer feeds to `LITMASK_MACHINE_ID` to seal the **Machine** tier.

### Masking macros

- `mask!` tampering is detected by tag verification; it returns `String`,
  `Vec<u8>`, or `CString` for `"…"`, `b"…"`, `c"…"`.
- `weak_mask!` returns `&'static str` / `&'static [u8]` / `&'static CStr`,
  decoded once per call site and cached for the program's lifetime.
  Both the obfuscated bytes and the nonce they derive from live in the
  same binary, so a disassembler-equipped attacker recovers the plaintext
  trivially. Reserved for **bootstrap strings** — e.g. the env-var names
  or file paths a governing `init!(<provider>)` itself needs.
- `MaskDebug` output is byte-identical to the plain derive; names decrypt
  on each `fmt` call and are wiped afterwards (no cache, no leak, no
  feature gate — works in `no_std` + `alloc`).
- `MaskSerialize` output is byte-identical to the plain serde derive;
  names decrypt once at first serialization and stay cached (leaked) for
  the process lifetime.
- `MaskDeserialize`: the plain serde derive leaks the names more widely
  than serialize does — `FIELDS`/`VARIANTS` arrays, field-visitor match
  arms, `expecting()` strings, and `missing field`/`unknown variant`
  diagnostics all carry them. Behaviour is identical to the plain serde
  derive: same accepted inputs, equal values, byte-identical error
  messages, for every serde format. Names decrypt once at first
  deserialization and stay cached (leaked) for the process lifetime.
- `MaskSerialize` and `MaskDeserialize` are semver-exempt until the
  `unstable-serde` feature stabilizes as `serde` (ADR-0002 bar).
- A plain `derive(Debug)` or serde derive on the same type re-embeds every
  name and defeats the masking derive.
- `mask_stack!` rejects a buffer over `LITMASK_STACK_LIMIT` (default 4096
  bytes); semver-exempt until `unstable-stack` stabilizes as `stack`.

### Usage patterns

- Masking is per-crate because every artifact is per-`OUT_DIR`.
- A **host binary** links zero or more **masking libraries**; in
  **self-masking** it is itself the sole **masking crate**. Each masking
  crate carries its own **seed → mask key → wrapper**.
- A **host binary** is a role, not a kind: it may itself be a masking
  crate (**self-masking**) or merely link **masking libraries**
  (**transparent masking**).
- A **masking library** relies on lazy unlock only, never calling
  `init!` (ADR-0001).
- The **mask-key cache** holds one decrypted **mask key** per masking
  crate, replacing the single set-once mask-key cell so multiple masking
  crates coexist in one binary. Under `no_std` it holds one entry: one
  masking crate per `no_std` binary.
- **Transparent masking**: each masking crate unlocks at the Embedded
  floor by **lazy unlock**.
- **Governed masking**: one **governing provider** + **uniform seal** open
  every **wrapper** in the graph, overriding their default Embedded lazy
  unlock.
- When a **governing provider** is installed, the lazy unlock path
  consults it for every **wrapper** regardless of tier; otherwise only
  Embedded wrappers unlock keyless.
- A **uniform seal** arises from one build environment: one
  `LITMASK_UNLOCK_KEY` reaches every crate's `emit()` (External), or one
  `LITMASK_MACHINE_ID` does (Machine, where the **governing provider** re-derives the
  machine factor from each wrapper's own nonce).
- **Govern** sits alongside **seal** (build fixes the key regime) and
  **bind** (machine factor).

### Failure reporting

- A release binary that cannot decrypt fails closed with a bare
  `panic!()` so no litmask-identifying string reaches the artifact; a
  debug binary prints an actionable diagnosis and must never ship.
- After a failed governing `init!`, `mask!()` is unusable, so the
  caller's error path must use plaintext, opaque codes, or
  `InitError::sysexit_code()`.

## Example dialogue

> **Dev:** "My library uses `mask!`. Should it call `init!(provider)` so its strings get real secrecy?"
> **Domain expert:** "No — a **masking library** never calls `init!`. Your **wrapper** unlocks by **lazy unlock** on the first `mask!()`. Governing is the **host binary**'s job."
>
> **Dev:** "So with no `init!` anywhere, what protects the strings?"
> **Domain expert:** "That's **transparent masking**: every **masking crate** sits at the **Embedded** tier. Its **unlock key** comes from the **wrapper nonce**, so it buys `strings(1)` resistance, not secrecy. A release build prints the **Embedded-floor warning**."
>
> **Dev:** "And if the host sets `LITMASK_UNLOCK_KEY` from `litmask keygen` in the build environment?"
> **Domain expert:** "Then every crate's `emit()` **seals** the **External** tier under that **unlock material** — a **uniform seal**. The host calls `init!(provider)` once, which installs the **governing provider**, and one key opens every wrapper: **governed masking**."
>
> **Dev:** "What if a transitive `mask!()` fires before the host's `init!`?"
> **Domain expert:** "No governing provider and a non-Embedded `LITMASK_SEAL_TIER` tag: lazy unlock refuses and panics, naming the ordering bug. In release that panic is bare — the **profile split**."
>
> **Dev:** "Is `weak_mask!` a cheaper `mask!` for hot paths?"
> **Domain expert:** "No. It XORs against the **weak-mask key**, which anyone with the binary can derive. Use it only for **bootstrap strings**, like the env-var name your **key provider** reads."

## Flagged ambiguities

- **"transparent" vs "autonomous" masking** — for the
  host-unaware-transitive pattern (UC2), "autonomous masking" was
  considered (it names the mechanism: each masking crate self-unlocks)
  but **"transparent masking"** was chosen (it names the host's
  obliviousness and reads friendlier in docs). The distinguishing axis
  from **governed masking** is unlock governance — autonomous-self vs
  host-governed — not transitivity (both are transitive).

- **"host binary" is a role, not a kind** — a **self-masking** host is
  simultaneously a **host binary** and a **masking crate**; in
  **transparent masking** the host is _not_ a masking crate (it only
  links **masking libraries**). Always say which hat is meant.

- **"Walking skeleton"** — previously used to name an integration test
  file. The term is a software-development metaphor (Cockburn,
  _Agile Software Development_), referring to a thin end-to-end
  implementation that proves the architecture. It is **not** a litmask
  domain term and carries no meaning for a future reader. The file
  was renamed to `mask_round_trip.rs`, anchoring on the **mask**
  domain verb and the standard testing concept of a round-trip.

- **"Key"** — used for the **mask key**, the **unlock key**, the
  **seed**, and even for the AEAD-internal `Key` type. Always
  qualify: "mask key", "unlock key", "seed". Never just "key" in
  user-facing prose. _Code reflects this_: the types are `MaskKey`,
  `UnlockKey`, and the seed is bytes — none collide.

- **"Wrapper" vs "blob"** — both are AEAD ciphertext with a 12-byte
  nonce + tag. The **wrapper** is fixed-length (61 bytes), one per
  **masking crate**, and wraps the **mask key**; a **blob** is
  variable-length, one per call site, and wraps a string literal.
  Neither carries a header (an earlier entry said the wrapper did; the
  format version moved inside the AEAD plaintext — `litmask-internal/src/wire.rs`).
  Resolved by always using one word for each.

- **"Encrypt" vs "mask"** — outside the library, "mask" means to
  obfuscate a string via the library's facilities; "encrypt" is the
  underlying cryptographic operation. Inside the library, "encrypt"
  is used for the AEAD primitive and "mask" only for user-facing
  macro names and rustdoc.

- **"Dirty word" / "fixture"** — test-suite vocabulary, not domain.
  The **dirty-word scrub** is a regression test that scans compiled
  binaries for forbidden litmask-identifying substrings. A
  **fixture** is a high-entropy test string deliberately chosen to
  avoid `strings(1)` false positives.

- **"lazy init" / "self-initialize" / "self-unlock" / "lazy unlock"** —
  four names for one mechanism across README, ARCHITECTURE, ADR-0001 and
  code. Resolved: **lazy unlock**.

- **"governing provider" vs "governor"** — code and AGENTS.md say
  `Governor`/"governor"; the `Governor::Machine` variant is not a
  `KeyProvider` at all. Resolved: **governing provider** in prose,
  `Governor` in code, defined as an unlock-key source rather than a
  `KeyProvider`.

- **"mask-key cell"** — stale since ADR-0001 replaced the single cell with
  the **mask-key cache**; still in `weak_mask!` rustdoc
  (`litmask-macros/src/lib.rs`), `litmask/src/key.rs`, and
  `litmask/src/runtime/cell.rs`. Resolved: **mask-key cache**; the
  stale docs are fixed.

- **"keying tier" vs "seal tier"** — `litmask-internal/src/tier.rs` and
  `litmask-build` said "keying tier". Resolved: **seal tier**; the stale
  docs are fixed.

- **Uniform seal scope** — ADR-0001 defines it as one `LITMASK_UNLOCK_KEY`;
  the runtime governing provider also unlocks a graph uniformly sealed at the
  **Machine** tier. Resolved: definition widened to "same tier, same
  factors".

- **Tier spelling** — prose mixes `External`/`external`/"External tier"
  and `MachineExternal`/`machine_external`/"two-factor tier". Resolved:
  the enum spelling — **Embedded**, **External**, **Machine**,
  **MachineExternal** — with tier tags in code font.

- **"Weak key"** — in cryptography a "weak key" is a key with a
  cipher-specific flaw (DES weak keys); here it is a deliberately
  recoverable XOR key. Code says `derive_weak_xor_key`. Resolved:
  **weak-mask key**.

- **`UnlockKey::from_base64url`** — public, documented as "the canonical
  user-facing API", but every seal `emit()` produces is a KDF output and
  no litmask tool emits one, so a caller held material, not a key; SPEC §1.6.3 pairs
  it with `keygen` output, which is material, not a key. Resolved:
  removed; `UnlockKey::derive` is the public constructor.

- **Seed independence** — SPEC §1.5.2 says the **mask key** "is
  independent of `seed`"; `litmask-build/src/lib.rs` draws it from
  `ChaCha20Rng::from_seed(seed)`. A leaked seed therefore yields the mask
  key, not only a nonce-confirmation oracle. Resolved: SPEC §1.3.1 and
  §1.5.2 now treat the seed as key-equivalent.

- **"Govern at the floor"** — SPEC §1.4.1 recommends governing `init!`
  "even at the floor"; no `init!` form accepts the `embedded` tag, so that
  call is a `tier-mismatch` compile error. Resolved: SPEC §1.4.1 now
  says no `init!` form applies at the floor.

- **Bare `init!()` remnants** — `litmask-build/src/lib.rs`
  (`embedded_floor_warning` doc: "a deliberately bare `init!()`") and
  `litmask-macros/src/init.rs` (`expand` doc: "Expand `init!()` or …")
  still describe the removed form. Resolved: comments fixed.

- **`weak_mask!` key source** — `weak_mask!` rustdoc and
  `litmask-internal/src/weak.rs` say it XORs "against the per-build wrapper
  bytes"; it XORs against the **weak-mask key**, derived from the wrapper nonce
  only. Resolved: docs fixed.
