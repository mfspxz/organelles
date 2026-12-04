# ref-lease-queue

Job queue with leases: atomic single-winner claim, claim-resume, heartbeat,  complete/fail with caller-supplied backoff, lease-expiry reap, idempotency keys;  all policy (lease duration, attempt cap, backoff, exhausted action) is  configuration the caller states in full

Part of the [lucidota-organelles](https://github.com/mfspxz/lucidota-organelles)
workspace — Lucidota's organelle capability library. The crate's contracts,
authority and transports are declared by its organelle manifest in source
(`src/lib.rs`); this README is a packaging projection of that manifest data,
not a second specification.

License: MIT
