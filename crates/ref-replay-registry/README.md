# ref-replay-registry

Seen-seal registry: the first presentation of a sha256 seal registers it,  every later presentation is a replay verdict carrying the original  registration record; retention (TTL and/or capacity) is caller-supplied  data stated at construction; eviction happens only through an explicit  sweep that reports exactly what it evicted; at capacity a new seal is  refused (fail-closed saturation), never silently registered or dropped

Part of the [lucidota-organelles](https://github.com/mfspxz/lucidota-organelles)
workspace — Lucidota's organelle capability library. The crate's contracts,
authority and transports are declared by its organelle manifest in source
(`src/lib.rs`); this README is a packaging projection of that manifest data,
not a second specification.

License: MIT
