# Stand-in OS vault tools, for tests only

`secret-tool` and `systemd-creds` here behave like the real tools as far as
the Vouch Protocol core uses them, and keep their secrets in a folder next to
themselves. A test copies them into a folder of its own, puts that folder on
`PATH`, and sets `VOUCH_VAULT=secret-service` (or `systemd-creds`), so it never
touches the real Secret Service, TPM, Keychain or Credential Manager.

- A file named `refuse` next to `secret-tool` makes every call fail, as a
  locked keyring does.
- A file named `no-tpm` next to `systemd-creds` makes `has-tpm2` say no.
