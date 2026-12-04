# ref-breaker-quota

Circuit breaker + quota meter over caller-supplied configuration: failure  thresholds, counting windows, cooldown schedules, probe budgets, quota  limits and window shapes are all data stated in full by the caller;  every state transition emits a trace record carrying the counts and the  config fingerprint; ships no presets, groupings or defaults

Part of the [lucidota-organelles](https://github.com/mfspxz/lucidota-organelles)
workspace — Lucidota's organelle capability library. The crate's contracts,
authority and transports are declared by its organelle manifest in source
(`src/lib.rs`); this README is a packaging projection of that manifest data,
not a second specification.

License: MIT
