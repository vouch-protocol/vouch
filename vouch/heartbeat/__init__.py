"""
The Heartbeat Protocol (Specification section 11).

- `session`: HeartbeatSession, HeartbeatRequest and the heartbeat errors
- `scheduler`: HeartbeatScheduler
- `vitals`: HeartbeatVitals and its session stores
- `vitals`: Vitals service (a vitals service with its own identity) and HeartbeatRefused
- `_beats`: what `Agent.heartbeat` and `Agent.start_heartbeats` run on
- `live_pass`: LivePass verification, one vitals service or a quorum
- `trust`: trust decay and thresholds
- `canary`, `quorum`, `behavioral`, `conformance`, `intent`, `lineage`
"""
