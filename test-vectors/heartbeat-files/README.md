# Heartbeat file vectors

The three files that heartbeats leave on disk, read and written byte for byte:

- the validator's journal, `lineage.jsonl`: chain heads, successions, freezes
  and authority records, one JSON entry for each line;
- the agent's lineage file: the openings it signed, and which ones a validator
  confirmed;
- the validator's revocation file, `revocations.json`.

The Python reference made `vector.json` with `scripts/gen_heartbeat_vectors.py`.
Python runs it with `pytest tests/test_heartbeat_vectors.py`. One data folder
works with every language, so each language must read what the others write,
and write the same bytes.

## The kinds of case

| `kind` | In | Out |
|---|---|---|
| `journalWritten` | `script`: the name of a case in `heartbeat-validator/vector.json` | `text`: the journal after the whole script |
| `journal` | `text` (or `textBase64` when it is not UTF-8) and `exempt`, the listed agents | `expect`: the records it gives, or the line that stops the start |
| `agentWritten` | `did`, `fileName` and a list of steps | `files`: the whole file after each step |
| `agentFile` | `did` and `text` (`null` when there is no file) | `expect`: the history it gives, or the error that stops the start |
| `revocationsWritten` | `records` | `text`: the whole file |
| `revocations` | `text` | `expect`: the records, or an error |

Each `journalWritten` case has a `journal_read_` case with the same text, so a
journal one language writes is also read back.

## What is compared

- Written text: every byte.
- Records read from a file: every member.
- A journal that stops the start: the line number. The `problem` text is
  Python's own and is there to help.
- An agent file that stops the start: the error, `damaged` or `anotherDid`.
- A revocation file that stops the start: that it stops. The `error` text is
  Python's own.

## Waiting cases

`waiting` lists cases that will be added after the change on branch
`fix/heartbeat-recovery` lands, by name, with what each one will show.
