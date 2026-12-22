# Threat Model

This document describes what `litmask` protects against, what it does
not, and what limitations apply when things go wrong.

## Attacker levels

`litmask` uses a four-level model. The keyless **Embedded** default tier
targets **Level 1** only — it recomputes `unlock_key` from the wrapper's
cleartext nonce, so the key is recoverable from the artifact; this buys
`strings(1)` resistance, not secrecy. Layered key management
(`EnvVarProvider`, `FileProvider`, the `bind_to_machine` keyword tier, or a
custom provider) raises the baseline to **Level 2** and provides meaningful
**Level 3** resistance.

### Level 1 — Casual inspection

Runs `strings`, opens a hex editor, or browses `.rodata`.

**Stopped by:** any encryption. `litmask` encrypts every masked literal
with ChaCha20-Poly1305 (or AES-256-GCM) at compile time. No masked
plaintext survives in the binary.

### Level 2 — Static reverse engineering

Uses a disassembler (Ghidra, IDA), identifies decryption routines,
manually decrypts embedded ciphertext.

**Stopped by (layered tiers only):** per-string unique nonces, AEAD
ciphers, and the absence of plaintext key material in the binary.
`mask_key` is encrypted under `unlock_key`, which under `EnvVarProvider`,
`FileProvider`, or the Machine tier is sourced at runtime and never
embedded. The keyless **Embedded** default does **not** reach Level 2: it
recomputes `unlock_key` from the wrapper's cleartext nonce, so the key is
recoverable from the binary.

### Level 3 — Automated unpacker

Writes tooling that emulates decryption stubs, processes ciphertext
in bulk.

**Resistance from:**

- `mask_key` encrypted under `unlock_key` that is not in the binary.
- Per-build key uniqueness — a generic unpacker built against one
  binary does not transfer to another.

`litmask` does not promise complete Level 3 resistance. A determined
attacker who runs the binary or controls its environment can observe
decryption.

### Level 4 — Runtime memory inspection

Dumps process memory at runtime, attaches a debugger after key
derivation, instruments the decryption function.

**Out of scope.** Once `unlock_key` is in process memory and
decryption runs, any observer with runtime access sees plaintext.

## Security guarantees by configuration

| Configuration | Defeats |
|---|---|
| Zero-config build (keyless Embedded tier) | `strings`, casual binary inspection (Level 1) — `unlock_key` is recoverable from the artifact |
| `EnvVarProvider` | Above + Level 2: `unlock_key` sourced at runtime, not embedded |
| `FileProvider` + filesystem permissions | Above with OS-enforced access control |
| Machine tier (`init!(bind_to_machine)`) | Above + binary moved to a different machine |
| MachineExternal tier, two-factor (`init!(bind_to_machine + <provider>)`) | Above + the external factor (env/file/vault) the binary alone never carries |
| Custom `KeyProvider` (remote vault, or HSM-unwrapped embedded key) | Above + offline attackers who copy the binary but cannot reach the key service |

"Zero-config" means no project configuration beyond `build.rs` and no
runtime key provisioning — the keyless Embedded default recomputes
`unlock_key` from the embedded nonce. Sourcing the key at runtime (e.g.
`LITMASK_UNLOCK_KEY` via `EnvVarProvider`) is opt-in through `init!(provider)`.

A leaked `target/` directory can expose the plaintext mask key, artifact
seed, and build-time unlock material. Protect the root seed too. It can
reproduce a package's artifact seed when combined with the corresponding
build inputs. See SPECIFICATION §1.5.2 and §1.7.5.

A key channel set to non-UTF-8 bytes after a build with it unset can leave
the crate at the Embedded tier without an error: cargo does not rerun
`build.rs` for that change (DEPLOYMENT.md, "Key providers").

## Explicitly out of scope

The following are **not** threats `litmask` addresses:

- Runtime memory inspection
- Debugger attachment after key derivation
- Compromised runtime environments
- Side-channel attacks (timing, power analysis)
- Control-flow obfuscation or anti-debugging
- Protection of dynamically generated strings
- Perfect secrecy under any threat model

These exclusions are fundamental, not aspirational gaps. An obfuscation
library that claims to defeat runtime memory inspection is lying; we
prefer honesty over false confidence.

## Output zeroization (memory-remanence hygiene)

A masked macro decrypts to an owned heap value that is freed **without**
overwriting; its plaintext lingers in residual memory after it is no
longer needed. `litmask` lets you shrink that window — wrap a masked
output in `litmask::Zeroizing` and it is overwritten on drop, and the
internal transient plaintext of `mask_format!` and `#[derive(MaskDebug)]`
self-wipes. The spec requirements are §2.15.

This is **memory-remanence hygiene only**: it shrinks the window in which
a dropped secret is recoverable from a core/crash dump, swap file,
hibernation image, or freed-heap reuse. **Level 4 stays out of scope** —
this does **not** defend against a live debugger (which reads the value
between decrypt and drop; swap/hibernation can likewise capture a page
while the value is still live), and it does **not** prevent
re-derivation: the `mask_key` is process-resident by design and the
ciphertext blobs live in `.rodata`, so an attacker with any such memory
artifact can re-derive every literal regardless of output wiping. It
defeats a `strings`/grep pass over a dump, not a structural analyst.

The byte-clearing itself is the `zeroize` crate's contract; litmask's
tests pin the wiring (the routing, the wrapper type, the reserved
capacity), not the clearing.

| Surface | Coverage | Pinned by |
|---|---|---|
| `mask!("…")` / `mask_include_str!` / `mask_env!` / `mask_option_env!` / `mask_file!` / `mask_concat!` (`String`); `mask!(b"…")` / `mask_include_bytes!` (`Vec<u8>`) | Wrap in `Zeroizing`; the single decrypt-path allocation is the complete footprint, so the wrapper wipes it all | `litmask/tests/zeroizing_output.rs`; `runtime::tests::zeroizing_drop_calls_zeroize_exactly_once` |
| `mask_format!` (`String`) | Each literal fragment is wiped after it is copied in; result is wrappable; capacity reserved for literal fragments. **Residual:** runtime-argument growth past the reserve may leave un-wiped realloc buffers | `mask_format::tests::fragment_write_routes_through_zeroizing`, `::fragments_reserve_sums_byte_lengths` |
| `mask_print!` / `mask_write!` | Fragments wiped; the assembled output goes to the sink **by design** (the destination owns confidentiality, per each macro's security note) | inherits `mask_format!` |
| `#[derive(MaskDebug)]` | Each decrypted name is wiped after the `fmt` call, automatically | `codegen::tests::maskdebug_kind_wraps_decrypt_in_zeroizing`; `litmask/tests/mask_debug.rs` |
| `mask!(c"…")` (`CString`) | **Excluded** — `CString` exposes no zeroizing wrapper. Escape hatch: `mask!("…")` → wrap the `String` → build a transient `CString` at the FFI boundary | spec §2.15.1.6 |

Beyond these, any `.clone()`, `format!`, or copy of a masked output into
another buffer escapes the wrapper and is not wiped.

## Init-failure plaintext limitation

After a governing `litmask::init!(provider)` fails, `mask!()` cannot be
used because `mask_key` is undecrypted. Any error message the application
displays about the failure must use plaintext strings, opaque error codes,
or sysexits. (The keyless Embedded tier has no fallible init — it lazily
self-initializes — so this applies to the External / Machine tiers.)

This is an inherent property: any decryption mechanism for init-failure
messages would require a second always-available key, which would itself
be embedded as plaintext — defeating the purpose.

The recommended pattern for minimal plaintext:

```rust
if let Err(e) = litmask::init!(litmask::EnvVarProvider::default()) {
    std::process::exit(e.sysexit_code());
}
```

`sysexit_code()` returns numeric exit codes (no string contribution to
the binary). Operators interpret the codes via standard sysexits.h
documentation.

## Library metadata

A Rust library ships crate metadata in its `.rlib`, `.rmeta`, or `dylib`:
every item name, field name, and attribute, `#[serde(rename = "...")]`
text included. The masking derives keep those names out of the runtime
data of a final binary, not out of the metadata of the library that
defines them. Metadata also keeps each `macro_rules!` body as source, so a
literal written inside one stays readable there even when the expansion
masks it. Other masked literal values are absent from every output.
`litmask/tests/library_output_scrub.rs` checks both claims. Ship a
library as source or rlib only to parties who may see its item names.

## Attribute macros under `#[mask_all]`

`#[mask_all]` runs before the attribute macros on the items inside its
module, so such a macro receives each `mask!("...")` call with its literal.
A macro that copies its input into its output as text, for example into a
string it embeds, would carry that literal into the binary unmasked.
`#[mask_all]` does not detect this and does not warn. A macro that
re-emits the item as code, as `#[tokio::main]` does, leaves `mask!` in
place.

Such a macro also receives the item's other attributes. `#[mask_all]` does
not flag literals in attributes rustc consumes at compile time, such as
`#[deprecated(note = "...")]`, and a macro could copy those out too.

An attribute macro written above `#[mask_all]` on the module runs first and
receives the module before any literal is masked. Write `#[mask_all]` as the
module's first attribute.

## Names under `#[mask_all]`

`#[mask_all]` runs before name resolution, so it recognizes macros,
derives, and attributes by the names written in the source. A macro
imported or defined under the name of one it knows, such as
`use leak_attr as test;`, `use DocLeak as Hash;`, a local
`macro_rules! line`, or a local `mod std` whose `println` re-exports
another macro, is treated as the one it shadows. A path that starts with
`::` is shadowed too when a crate named `std`, `core`, `alloc`, or
`litmask` is another one: an `extern crate x as std;`, a Cargo dependency
renamed with `package = "..."`, or an `--extern` flag. Its literals or
the doc comments it reads can then reach the binary without a warning,
under strict too.

## Error variant strings

Auto-derived `Debug` impls produce short variant name strings
(`"NotFound"`, `"Permission"`, etc.). `Display` impls produce short
`category:variant` tags. These are ASCII identifiers common to any Rust
crate with derived `Debug` — they do not identify `litmask` specifically.

Users requiring provable absence of these strings should use
`sysexit_code()` and verify with `strings` on their built binary.

## Timing

`litmask` does not guarantee constant-time operations in the decryption
path. The underlying AEAD crates (ChaCha20-Poly1305, AES-256-GCM) use
constant-time primitives, but surrounding Rust code (comparisons,
branching) is not audited for timing leaks. Side-channel attacks are
explicitly out of scope, but this note is provided for users who
assess timing properties independently.
