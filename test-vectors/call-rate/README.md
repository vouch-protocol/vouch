# Call rate vectors

A grant can say how many calls it allows in a time window, for example
`{"limit": 30, "window": "PT1M"}`: at most 30 calls in any one minute. The
core counts them (`rate.take` in its limits rules), so every language gives
the same answer.

The host keeps the times of the calls that ran, in milliseconds, and passes
them in with the time now. The answer says whether this call may run and
which times to keep for the next call. A time later than now still counts,
so a clock that goes back never frees a call.

`cases` give a request and its exact answer. `errors` give requests the core
must refuse, and a refused request means the call does not run.

| Language | Test |
|---|---|
| Rust | `core/vouch-core/tests/interop_call_rate.rs` |
| Python | `tests/test_gemini_robotics_vectors.py` |
| TypeScript | `packages/sdk-ts/tests/gemini-robotics.test.ts` |
