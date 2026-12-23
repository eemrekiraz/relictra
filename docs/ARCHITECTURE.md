# Architecture

How RELICTRA 1.1 is built, and why.

## Overview

```
Browser (React)  ──HTTP, 127.0.0.1──>  FastAPI (one process)
                                         ├─ evidence store   data/evidence   (written once, then only read)
                                         ├─ SQLite or PostgreSQL
                                         ├─ background jobs (2 threads)
                                         ├─ parsers: images and archives, event logs, registry, file system, …
                                         ├─ Ollama, optional   127.0.0.1:11434
                                         └─ Edge or Chrome, only to print PDF files
```

## Decisions

| Decision | Why | Alternative |
|---|---|---|
| Python and FastAPI | Most forensic libraries have a Python interface (The Sleuth Kit, libewf, libregf, …) | Django: larger than needed |
| SQLite by default, PostgreSQL supported | One analyst needs no database server. The same tests run on both | PostgreSQL only: a server to install |
| React, TypeScript, Vite | The timeline and the graph need rich interaction | HTML from the server |
| Job queue inside the process | Large images take longer than one HTTP request | Celery and Redis: two more services |
| Forensic libraries instead of Plaso | The current Plaso has dependencies without ready-made Windows packages, so users would need Docker. The libraries underneath (pytsk3, libewf, libregf, …) install on Windows without it, and each record stays traceable to its bytes. Plaso's sample files and results served as a check | Plaso in Docker |
| No AGPL libraries | Whoever builds on RELICTRA should not take on duties they did not expect | dissect: capable, but AGPL |
| No Neo4j | Relations fit in a few tables. 300,000 generated records were correlated in 10 seconds with about 400 MB of memory | Only if a measured query is too slow |
| `d3-force` for the graph (ISC licence) | It only calculates positions; React draws. The nodes can be reached with the keyboard and the same graph always looks the same | Cytoscape.js: its own drawing layer, larger |
| No Rust of our own | SHA-256 already runs in C, and the event log and $MFT libraries are written in Rust | Only if a measured parser is too slow |
| Ollama, optional | The model runs on the computer, needs no account and can answer in a JSON schema | llama.cpp in the package: a build for each graphics card |
| No AI framework | One HTTP request is all that is needed. Selecting and checking records is RELICTRA's own work | LangChain and others |
| Jinja2 for reports | It escapes every text from evidence by itself. A hostile file name cannot put code into a report | HTML by hand: forgetting once is enough |
| PDF by the installed Edge or Chrome | Every Windows 10/11 has Edge. HTML and PDF come from the same page | WeasyPrint: extra Windows libraries. ReportLab: writing the report twice |
| Windows package: a ready Python folder | The Python Software Foundation's own files, unchanged. No setup, no administrator | PyInstaller: self-extracting programs often cause false virus alerts |

## Taking in evidence

1. The request and the state of the investigation are checked, and the free disk space.
2. SHA-256 is calculated while the bytes are written to `data/incoming`. The source is opened only for reading.
3. When importing from a path, the size and modification time of the source are compared before and after.
4. The copy is flushed to disk, **read from the beginning**, and its second SHA-256 compared with the first.
5. The format is recognised from the first 64 KB of content.
6. The file moves to its final place and becomes read-only. The evidence, its first integrity check and the log
   entry are written in one transaction. If the database refuses, the file is taken back.

An error, a cancellation or a lost connection creates no evidence and is logged. Partial files are deleted.

**Known gap:** if the power fails in step 6 after the file has moved and before the transaction ends, a file without
a record can stay in the store. No data is lost.

## Extracting events

1. The SHA-256 of the stored file is calculated again. If it differs, nothing is extracted.
2. The parser opens the file only for reading and produces one event per record in a common form.
3. What cannot be read is listed as "not read", what is damaged but readable as "warning", and what was left out on
   purpose as "note", each with its place and reason.
4. A run counts only when it is complete. An error or a cancellation leaves earlier events alone.
5. The parser and library versions, the settings and the SHA-256 of the input and the **output** are logged. The
   same input and version give the same output hash.

### Images and archives

`parsers/container.py` opens an image with The Sleuth Kit, through libewf for E01, or a ZIP. It looks for known paths
(`TARGETS`), copies each file out to `data/work`, hashes it and hands it to its own parser. The copy is then removed.
`source_files` keeps the path, size, times, SHA-256 and outcome of each file, and every event points to it.

- SYSTEM and SOFTWARE are read first: they give the computer name, the time zone and the profile folders, which the
  other parsers need.
- Changes that Windows had not yet written into a registry hive (`.LOG1`, `.LOG2`) are applied to the working copy, as
  Windows does at its next start. The report of the run says so. In an image of a running computer the logs can be older
  than the hive. Then they are left aside, because they would turn the hive back.
- FAT and exFAT keep local time. The zone of the computer is applied and the event says that it was assumed.
- Archives that are encrypted, or grow more than real files do, are refused file by file.
- `scope.py` decides which of the hundreds of thousands of files on a volume become events of their own. The others are
  counted. "Every file" turns this off.
- Events hold the path on the disk, never the name of the working copy.

### Parsers

| Module | Reads | With |
|---|---|---|
| `evtx.py`, `evtx_rules.py` | Event logs | `evtx` |
| `registry.py`, `hive_logs.py` | Registry hives and their logs | libregf |
| `ntfs.py` | $MFT; change journal V2 and V3 | `mft`; own code |
| `shell.py` | Shortcuts, jump lists, prefetch, recycle bin | liblnk, libolecf, libscca; own code |
| `usage.py` | SRUDB.dat; `setupapi.dev.log` | libesedb; own code |
| `webcache.py` | WebCacheV01.dat: Internet Explorer, Edge before 2020, files opened | libesedb |
| `browser.py` | Chromium and Firefox history | SQLite, opened read-only |
| `chromium.py` | Chromium tabs (SNSS) and cache (index and `data_N`) | own code |
| `textlogs.py` | Program log of Windows 11 (PCA), PowerShell history | own code |
| `tabular.py` | CSV, JSON, JSON Lines | Python |

Only what is documented becomes a typed event. Event log records without a rule stay `windows.event`. The `evtx` library
passes over empty blocks and wrong checksums silently, so RELICTRA checks those itself, and also gaps in the record
numbers and the last record that the file header promises.

### Times

- The text in the record (`time_raw`) is always kept. `time_basis` says where the UTC value came from, and
  `time_meaning` what the time stands for.
- If the zone is unknown, the event is kept but not placed in time. Nothing is guessed.
- For a local time that occurred twice when clocks changed, both possibilities are written down. One that never
  occurred is refused.
- For dates such as 05/01/2026 the analyst chooses the pattern.

## Finding connections

`correlation.py`, `traces.py` and `unusual.py` know neither database nor files: they take events and return results.
`analysis.py` runs them and stores what they find, again only when a run is complete. The extraction runs used, the
version of the rules and the SHA-256 of the result are logged. If events change later, the interface says that the
result is out of date.

Every result names the events it rests on, and how:

| Basis | Meaning |
|---|---|
| `recorded` | A single record states it |
| `matched` | The records carry the same identifier (logon ID, SID, handle, serial number, record number) or full path |
| `timing` | The records are only close in time. Never treated as cause and effect |
| `conflict` | Records that should agree differ |

Things and people:

- An account is its SID. An account known only by name is joined to a SID if the records tie that name to exactly
  one; otherwise it stays separate.
- Accounts such as SYSTEM have the same SID everywhere. They are kept per computer and hidden in the graph unless
  asked for. The number hidden is shown.
- Programs, files, services and tasks belong to one computer: the same path on two computers is two things. A USB
  device is recognised everywhere by its serial number, unless Windows made that number up.
- A record that is in two files counts once.

Rules that tie records together:

| Rule | Basis | Condition |
|---|---|---|
| `logon_session` | matched | The same logon ID on the same computer, until it restarts |
| `deleted_object_named` | matched | A 4660 record gets its name from the earlier record of the same process and handle |
| `new_account_activity` | matched | Later events of an account that a 4720 record created |
| `file_history` | matched | The same path was downloaded, opened, run, renamed or deleted |
| `removable_drive` | matched | Files that shortcuts place on a removable drive, by volume serial number |
| `same_records` | matched | The same record in two files, with the same content |

Rules for unusual activity:

| Rule | Basis | Condition |
|---|---|---|
| `failures_then_logon` | timing | At least 5 failed attempts for a name within 10 minutes, then a logon |
| `log_cleared` | recorded | A 1102 or 104 record |
| `clock_changed` | recorded | The clock moved by at least 1 minute |
| `conflicting_records` | conflict | The same record in two files, with different content |
| `malware_reported`, `protection_disabled` | recorded | Reports of Microsoft Defender |
| `download_run` | matched | A program ran from the path of an earlier download |
| `run_from_odd_place` | recorded | A program ran from a temporary folder, the recycle bin, the public folder and similar |
| `odd_startup` | recorded | An automatic start from such a place, or with an encoded command, a script or an internet address |
| `cleaner_run`, `remote_tool_run` | recorded | A known cleaning or remote access program, by its file name |
| `mass_deletion` | timing | At least 20 files deleted without a pause of more than 2 minutes |
| `backdated_file` | conflict | A creation time in whole seconds, more than an hour before the one NTFS kept with the name |
| `large_upload` | recorded | A program sent at least 100 MB in about an hour, and twice what it received |
| `odd_hours` | timing | Activity in hours in which the same person is active on fewer than 5% of at least 14 days |

These are fixed rules, not machine learning: the same evidence always gives the same result, and each result can be
checked by hand.

**Known limits:** events are ordered by the time in the record, so links across a clock that was set back can be missed.
All events of an investigation are held in memory while connections are looked for.

## Reports

1. The analyst marks events (`event_marks`) and accepts AI statements. Nothing else enters a report as a finding.
2. On request, the SHA-256 of every stored file is calculated again. A mismatch is stated in the report.
3. `report.html` is filled in. Under each finding are the file, for an image also the file inside with its SHA-256,
   the record number, the original time and the original record. A shortened record says so.
4. The browser prints the PDF without a window, with a temporary profile and without resolving network names. If that
   fails, the HTML stays and the reason is shown.
5. The files become read-only. Their SHA-256 values go into the database and the log. A report that was changed on disk is
   not opened.

The HTML has no scripts and loads nothing from the internet. Invisible characters and characters that change the writing
direction are shown as `[U+202E]`, so a file name cannot look like something it is not.

## Comparing investigations

`compare.py` reads two investigations and stores nothing. It also says what a match is worth:

| Basis | Meaning |
|---|---|
| `identifier` | The same SID or device serial number |
| `address` | The same public IP address |
| `different` | The same name with different SIDs: two accounts |
| `name` | Only the name is the same. A reason to look, not a link |
| `private_address` | The same private IP address. It shows nothing by itself |

Files with the same SHA-256 and Windows records that are in both are listed separately: they are one piece of evidence,
not two.

## Database

| Table | Content |
|---|---|
| `cases` | Investigations, numbered `RLX-YEAR-0001` |
| `evidence` | Original name, size, SHA-256, format, stated and observed origin, integrity |
| `integrity_checks` | The result of every check. Only added to |
| `audit_entries` | The log, chained by hashes. Only added to |
| `jobs` | Long work and its outcome |
| `parser_runs` | Every extraction: parser, version, settings, counts, hashes of input and output |
| `source_files` | Files read inside an image or archive: path, size, SHA-256, times, outcome |
| `parse_issues` | What could not be read, was damaged or left out (the first 1,000 per run; `parser_runs` has the full count) |
| `events` | Events in the common form. `event_key` stays the same when a record is read again |
| `analyses` | Every search for connections: rules version, inputs, counts, hash of the result |
| `entities`, `relations` | People and things, and what records say about them |
| `connections` | Events that a rule ties together, with its reason and basis |
| `citations` | The events behind every result in the three tables above |
| `inquiries` | Questions to the AI: model and its digest, settings, the full text given to it, its raw answer, what was refused, the counts over all events, the second look |
| `inquiry_events` | Every event given to the model, as it saw it, and why it was chosen |
| `claims`, `claim_evidence` | Statements that passed the checks, records for and against, the analyst's decision |
| `event_marks` | Events for the report, with the analyst's note |
| `reports` | Settings, state, sizes and SHA-256 values |
| `app_settings` | Analyst name, chosen model |

Database triggers refuse UPDATE and DELETE on `integrity_checks` and `audit_entries`. Times are stored in UTC. The time of
acquisition is also kept **as it was entered** (`acquired_at_original`), and not accepted without a UTC offset.

## API

The full schema is at `/api/openapi.json`. The main groups:

| Path | Work |
|---|---|
| `/api/health`, `/api/system`, `/api/dashboard`, `/api/settings` | State, programs found, overview, analyst name |
| `/api/cases`, `/api/cases/{id}` | Investigations |
| `/api/cases/{id}/evidence`, `.../evidence/import-path` | List, upload, import from a path (returns a job) |
| `/api/evidence/{id}`, `.../verify`, `.../checks`, `.../preview`, `.../fields` | Details, integrity, first 256 bytes, columns of a table |
| `/api/evidence/{id}/parse`, `.../runs`; `/api/runs/{id}/issues`, `.../files` | Extraction (returns a job), what was not read, files read inside |
| `/api/evidence/{id}/events`, `.../events/{seq}` | Events; one event with its original record |
| `/api/cases/{id}/timeline`, `.../histogram`, `.../facets` | Timeline and its filters |
| `/api/cases/{id}/analysis`, `.../graph`, `.../connections`, `.../citations/{owner}/{seq}` | Connections and the events behind them |
| `/api/cases/{id}/gaps` | What the evidence cannot show |
| `/api/ai`, `/api/cases/{id}/inquiries`, `/api/inquiries/{id}` | Model, questions, answers, decisions of the analyst |
| `/api/cases/{id}/marks`, `/api/reports`, `/api/cases/{id}/reports` | Marks and reports. The SHA-256 is checked before a report is opened |
| `/api/compare`, `/api/search`, `/api/audit`, `/api/jobs/{id}` | Comparison, search, log, jobs |

There is no way to delete evidence, on purpose. Investigations are archived.

A local server can be attacked too: a website that you open can send requests to `127.0.0.1`. Requests with a foreign
`Origin` or an unknown `Host` are therefore refused.

## Interface

```
frontend/src/lib         API client, times, names
frontend/src/components  what several pages share
frontend/src/pages       one file per page
```

The fingerprint strip is not decoration: it draws the 32 bytes of the SHA-256. When a check fails, the recorded value is
above the line, the current one below, and differing bytes are red.

## AI

The model never writes to the database, sees no files and has no tools. It gets selected events as text and has to answer
in a fixed JSON form. Code decides how much of the answer is shown.

```
question ─> model: which types and names matter? ─> code: selects events (inquiry.py)
                                                         counts what all of them say (tally.py)
         ─> model: reads numbered events, answers     ─> code: checks each statement (grounding.py)
         ─> model: reads each statement once more     ─> code: only lowers it (second.py) ─> analyst: accept or dismiss
```

**Selection.** A model reads only so much at once, so it gets a part of the events: those of the types and names that
fit the question, no type crowding out another, those that share the most words with it (rare words count for more,
and English words that the model adds for the same thing count for half), what came just before and after (typed
commands have no time, so there it is the line before and after), those behind the rules (unusual activity first), up
to five of each type with the rarest first, and some spread over the whole period. The answer says how many of how
many events were given. Nothing can be said about events that the model did not see.

**Counts.** A model that reads 80 of 70,000 events cannot give a complete list, so `tally.py` makes it. Of the types that
the model chose, it takes every event and lists each different content once, with how often and when. If a type says more
than 60 different things, only the events that hold a word of the question count, and the page says so. If that is still
too many, there is no list. The model gets a record of each content first and is told the counts. The page shows the list
under the answer, so that an analyst sees what the answer leaves out. The model only decides which types are counted.

**Second look.** The checks below find a name or a time that is not in the records. They cannot tell whether a sentence
follows from them. So `second.py` puts the answer, each observation and each interpretation to the model again, one at a
time, with nothing but the records it names. "Not confirmed" moves an observation to "not verified", lowers an
interpretation to "low", and leaves a note on an answer, which then counts as "partly" answered. The second look can be
wrong as well. That is why it never raises anything, and why every reply is kept and shown.

An answer with a fault that a better text would avoid is written once more: a detail or a plan that its records do not
state, something its own observations name and it leaves out, a question about "when" answered without a time, or a second
look that confirmed none of it. The model is told the faults. The new answer goes through all checks again and is taken
only if it has fewer faults. The first one stays in the record. An answer that is only partly confirmed is not written
again: what the second look misses, such as a warning about a changed clock, may still be true, so it gets a note.

**Checks:**

| Case | Result |
|---|---|
| A statement that names no record, or one that was not given | Refused, and listed separately with the reason |
| "Stated in the records", but a name, address, file, time, date or number is not in the records it names | Moved to "not verified by a record" |
| An answer with a detail that is not in the records it names, but in others that were given | Kept with a note that names those records, and counts as "partly" answered |
| An observation about one account that names the record of another | Moved to "not verified by a record" |
| A statement about an account that rests on a record without an account, such as USB or a deleted file. A user's folder in a path does not count as an account | A note says that the record does not show who did it. An observation is moved to "not verified", other statements are at most "medium" |
| "Copied", "intentionally" and similar words, when no record it names says so | An observation is moved to "not verified". An answer gets a note and counts as "partly" answered. Other statements are at most "medium" for copying and "low" for intent |
| "No other record", "the only file" and similar, although the model read only a part of the events | A note says how many it read. An observation is moved to "not verified", an answer counts as "partly" answered |
| An answer about an account that leaves out the record which names it | That record is added, with a note |
| An answer that names some addresses or files and leaves out others that its own observations name | A note names those it leaves out |
| A local time called UTC | Treated as a detail that is not in the records |
| An interpretation or hypothesis with a detail that is not in its records | Confidence "low", with the reason |
| A hypothesis with one record, or with records against it | Confidence at most "medium" |
| A statement that rests on a disputed record | Confidence "low" |
| Interpretations and hypotheses when the records do not answer the question | Confidence "low": mostly "no record, so it did not happen" |
| No answer with a source is left | "The events given do not answer this question" |
| An answer that was cut off or malformed | Nothing of it is kept |

**What the checks cannot do:** prove that a sentence follows from the records it names. A model can name the right record
and misread it. Statements are therefore not findings until the analyst accepts them.

**Instructions inside evidence.** A file name or log message may have been written to steer the model. The model has no
tools and is told that records are data, but there is no guarantee that it obeys. The real protection is that its answer has
to pass the checks above.

**Where the data goes.** "Cloud" models, which Ollama runs on other servers, are not offered. If the address is not this
computer, the interface warns and the address is logged. Ollama may keep a processed form of the text in its own folder for a
while, to be faster.

**Repeating an answer.** Temperature is 0 and the seed fixed; the model digest, the Ollama version and the text sent are
stored. Another graphics card or Ollama version can still answer differently. Results of the rules are always the same.

**What the evidence cannot show** (`gaps.py`) uses no model: files not read, damaged records, events without a time, cleared
logs, clock changes, parts of an image that were not searched, and topics that Windows does not record by default.
