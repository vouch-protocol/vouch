# AAT -02 JWS test vectors

`aat-jws-vectors.json.gz` is the official AAT `-02` JWS test vector suite,
gzipped. The file inside is byte for byte the same as
`tests/vectors/aat-jws-vectors.json` in the Tenuo repository
(https://github.com/tenuo-ai/tenuo, commit
81b2802e4c76aaa16c0bb8bd11f7223999340a69), with SHA-256
`b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`.

It is used here under the Apache License, Version 2.0, the licence of the
Tenuo repository. Its NOTICE reads:

    Copyright 2025-2026 Tenuo Contributors

The test `test_official_aat02_jws_229_vectors` in
`integrations/aat/tests/test_aat02_jws.py` runs every vector in it.
