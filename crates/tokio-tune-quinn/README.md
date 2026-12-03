# `tokio-tune-quinn`

Version-pinned [`quinn`](https://crates.io/crates/quinn) `0.11` adapter for [`tokio-tune`](https://github.com/vicaya/tokio-tune).

Maps `[quinn.<name>]` sections in a `tokio-tune` profile into `quinn::TransportConfig`, `quinn::EndpointConfig`, `quinn::ServerConfig`, and `quinn::ClientConfig`, with startup guardrails for `endpoints > 1` (`SO_REUSEPORT` connection-migration caveat).
