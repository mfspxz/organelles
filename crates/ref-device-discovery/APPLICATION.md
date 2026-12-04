# ref-device-discovery (codon `dd`) — APPLICATION

OPERATION MITOCHONDRIA PREP step 5.1: the compute-device discovery
organelle (canonical contracts 1 + 2). Estate recon:
`~/workspace/operation-mitochondria/recon-estate.md` §5.1.

## What it does

- `discover` (ReadOnly) — enumerate the local host's compute devices.
  CPU always: core count (`available_parallelism`), arch, model name
  and total RAM read from `/proc/cpuinfo` / `/proc/meminfo`, SIMD
  flags of interest. Accelerators: probed (`/dev/kfd`,
  `/dev/dri/renderD*`, `rocm-smi` / `hipconfig` / `nvidia-smi` on
  PATH) and advertised **only when enumerable** via `rocm-smi` JSON —
  presence alone is recorded in the probe log, never promoted to a
  device.
- `request_device` (ReadOnly) — select a discovered device by kind
  (`cpu` | `gpu`). A kind discovery did not find returns a typed
  `device_unavailable` refusal. No silent fallback, ever.
- `advertise` (Write, requires `device.advertise`) — write the
  signed capability advertisement file to a caller-supplied path.

## The advertisement file

The estate's manifests were code-constructed values, never files
(recon §2, contract 2: "exportable/remote advertisement MISSING").
This organelle's advertisement is a file by construction:

```json
{
  "format": "cute-city/compute-advertisement",
  "version": 1,
  "issued_unix": …,
  "host": {"hostname": …, "os": …, "arch": …, "probed_unix": …},
  "manifest": { …organelle-manifest, validates against manifest-json-schema.json… },
  "devices": [ … ],
  "accelerators": [ … ],
  "accelerator_probes": [ … ],
  "signature": {
    "algorithm": "ed25519",
    "role": "personal",
    "pubkey_hex": …,
    "signed": "canonical_json(advertisement without \"signature\")",
    "signature_hex": …
  }
}
```

Signing is Ed25519 through `ref-keystore`'s pure API (the estate's
existing keystore machinery); canonical JSON is the capability
registry's sorted-key construction. This crate implements no
cryptography. Verification is standalone: `verify_advertisement`
recomputes the canonical signing input and checks the signature
against the embedded public key — see `tests/consumer_check.rs`,
which performs the full consumer flow (file → verify → manifest
validation → device enumeration → tamper rejection) using only the
public API.

## Signer injection

The signing keystore is constructor-injected
(`organelle_with_signer(keystore, role)`); the passphrase never
crosses the organelle surface (the same reason ref-keystore keeps
`sign` on its pure API). The default `organelle()` has no signer and
`advertise` fails closed with a `denied` error.

## Honest state on the build host (2026-11-27)

This VM has no GPU: no `/dev/kfd`, no render nodes, no ROCm tools.
The advertisement therefore carries exactly one CPU device and an
empty accelerator list, with the five-probe log showing how that was
determined. The GPU half of the contract shape (kind, vendor,
runtime, `vram_bytes`) is exercised against a synthetic fixture in
unit tests — labelled as a fixture, not a discovery.

## Acceptance (recon §5.1 predicate)

- Advertises exactly one CPU device with correct core/RAM figures ✓
- Empty accelerator list on this VM, probe log included ✓
- Advertisement validates against `manifest-json-schema.json`
  (embedded manifest, checked in the consumer test) ✓
- GPU request against this host returns a typed refusal ✓
