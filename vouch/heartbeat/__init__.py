"""
The Heartbeat Protocol (Specification section 11).

- `session`: HeartbeatSession, HeartbeatRequest and the heartbeat errors
- `scheduler`: HeartbeatScheduler
- `validator`: HeartbeatValidator and its session stores
- `watcher`: Watcher (a validator with its own identity) and HeartbeatRefused
- `_beats`: what `Agent.heartbeat` and `Agent.start_heartbeats` run on
- `voucher`: SessionVoucher verification, one validator or a quorum
- `trust`: trust decay and thresholds
- `canary`, `quorum`, `behavioral`, `conformance`, `intent`, `lineage`
"""
