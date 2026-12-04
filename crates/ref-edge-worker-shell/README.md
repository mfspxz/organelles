# ref-edge-worker-shell

The thin Workers shell as pure, replayable pieces: route matching over a  route table stated as data (literal, :param and trailing *wildcard  segments; honest matched / method-not-allowed / not-found outcomes),  timing-safe secret comparison, and the estate's ok / error JSON envelope  builders; the runtime itself (router + fail-closed gate + fetch/scheduled  dispatch + ref-cf-storage bindings) is the crate's Rust API

Part of the [lucidota-organelles](https://github.com/mfspxz/lucidota-organelles)
workspace — Lucidota's organelle capability library. The crate's contracts,
authority and transports are declared by its organelle manifest in source
(`src/lib.rs`); this README is a packaging projection of that manifest data,
not a second specification.

License: MIT
