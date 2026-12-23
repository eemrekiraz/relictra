# RELICTRA

**Intelligent Digital Forensics & Investigation Platform**
*Every Trace Tells a Story.*

RELICTRA is a digital forensics workbench that runs entirely on your own Windows computer. Give it a disk
image, a ZIP of collected files or single Windows files. It keeps the evidence unchanged, reads the traces
inside, puts them on one timeline, shows how accounts, files, programs and devices are related, points at
unusual activity, and writes a report in which every finding carries its original record.

If you like, an AI model on your own computer answers questions about the events and names the records behind
every statement. Everything else works without it. No account, no cloud and no paid tool is needed.

![A graph of the synthetic demo image, with a USB stick selected](docs/images/relationships.png)

*All screenshots show synthetic data.*

> Use RELICTRA only on evidence that you are allowed to examine.

## Install (Windows 10/11, 64-bit)

1. Download `RELICTRA-1.1.0-windows-x64.zip` from the [releases page](https://github.com/eemrekiraz/relictra/releases/latest).
2. Right-click the file and choose **Extract All**. Pick a folder that you can write to, not "Program Files".
3. Double-click `start.bat` in the extracted folder.

Your browser opens `http://127.0.0.1:8787`. RELICTRA runs as long as the black window stays open; press
`Ctrl+C` there to stop it. The package brings its own Python, so there is nothing else to install and no Windows
setting is changed. To remove RELICTRA, delete the folder. **Your investigations are in its `data` folder.**

The package is not signed, so Windows may show a warning the first time. Compare the SHA-256 of your download
with the value on the releases page before you go on: `certutil -hashfile RELICTRA-1.1.0-windows-x64.zip SHA256`

**Try it with the demo.** `demo/relictra-demo-SYNTHETIC.E01` in the folder is a small disk image with a made-up
story. The [user guide](docs/USER_GUIDE.md) goes through it step by step.

### Update to a new version

1. Stop RELICTRA and back up the `data` folder.
2. Extract the new package into a separate folder.
3. Move the `data` folder (and `.env`, if you have one) from the old folder to the new one, then run `start.bat`.

### Run from source

You need [Python 3.11 or newer](https://www.python.org/downloads/). `start.bat` (`start.sh` on Linux) installs
the packages into `.venv` in this folder. Only the first start needs the internet. If there is no `frontend/dist`
folder, build the interface first with [Node.js](https://nodejs.org): `cd frontend`, `npm ci`, `npm run build`.

## What it reads

Formats are recognised by content, not by file name.

| Evidence | What comes out |
|---|---|
| Disk images: E01, also split (E01, E02, …), and raw (`.dd`, `.raw`, `.img`, `.001` …), with NTFS, FAT or exFAT volumes | Every kind of trace below, found by itself, each with its path and SHA-256 inside the image |
| ZIP archives, for example from a triage collection | The same, from the files in the archive |
| Event logs (EVTX) | Logons, accounts, services, tasks, programs, PowerShell, remote desktop, Defender, Wi-Fi, clock changes, cleared logs. Other records are kept as they are |
| Registry (SYSTEM, SOFTWARE, SAM, NTUSER.DAT, UsrClass.dat, Amcache.hve) | USB devices, accounts, networks, installed programs, automatic starts, programs run, files and folders used, typed commands and paths |
| File system ($MFT and the change journal) | Files created, changed, renamed and deleted; where downloads came from; deleted entries that are still listed |
| Prefetch, shortcuts, jump lists, recycle bin | Programs run, files opened, the drive they were on, files thrown away |
| Program log of Windows 11 (PCA), PowerShell history | Programs run and how they ended; commands that were typed |
| Browser history | Visits and downloads from Chrome, Edge, Brave, Vivaldi, Opera and Firefox; from Internet Explorer and Edge before 2020 (WebCacheV01.dat), also files opened |
| Chromium tabs and cache | Pages in open and closed tabs; pages and web searches that are left in the cache |
| SRUDB.dat and `setupapi.dev.log` | How much each program sent and received; when devices were installed |
| CSV, JSON and JSON Lines | Any table with a time column. You say what each column means |

## What you can do

- **Keep evidence safe.** SHA-256 while receiving and again after writing, read-only storage, a check at any
  time, comparison with the value in an acquisition report, and an activity log chained by hashes.
- **Timeline.** Events from all evidence of an investigation in one order, with filters. Events without a known
  time are counted, never placed by guessing.
- **Relationship graph.** Accounts, computers, files, programs, devices, websites, networks and more. Every line
  opens the records that state it.
- **Unusual activity.** Fixed rules point at records worth a look: many files deleted at once, a download that
  was run, cleaning and remote access programs, odd automatic starts, creation times set by a program, activity
  at hours that are unusual for that person, large uploads, malware reports and more. Each result also names
  the ordinary explanations.
- **AI investigator (optional).** Facts, interpretations, competing explanations and unverified possibilities
  are kept apart. A statement without a source is refused, and the model has to compare each statement with its
  records a second time. Under the answer, RELICTRA lists what all events of the fitting kinds say, counted without
  the model. You decide what is accepted.
- **What the evidence cannot show.** Which silences do not mean "it did not happen".
- **Search** across investigations, evidence and original records.
- **Case comparison.** Files, records, accounts, devices and addresses that two investigations share, with a
  clear difference between the same identifier and merely the same name.
- **Reports** as HTML and PDF, with the source record under every finding
  ([a sample, made from the demo image](docs/sample-report-SYNTHETIC.pdf)).

![Unusual activity in the synthetic demo image](docs/images/unusual.png)

## AI (optional)

1. Install [Ollama](https://ollama.com/download). It is free and needs no account.
2. Run `ollama pull qwen3.5:9b` in a command prompt (6.6 GB; suits a graphics card with about 8 GB of memory).
   `qwen3.5:4b` fits a smaller computer, but is wrong more often.
3. Open **AI investigator** in RELICTRA. It finds the model by itself.

Your events do not leave the computer. Any other local model can be chosen too; each has its own licence. To give
the model more events at once, raise `RELICTRA_AI_CONTEXT` in `.env`.

## Limits you should know

**What is not read**

- Shadow copies, unallocated space (no file carving) and the contents of documents, e-mails and pictures.
- Volumes encrypted with BitLocker. Make an image of the unlocked volume instead.
- Windows versions before Windows 10. Some of their files are read, but this has not been tested.
- Disk images inside other images, and VHD, VMDK, AFF4 or encrypted ZIP files.
- Browser history in private windows, which browsers do not keep.

**What the results mean**

- **Closeness in time is not cause and effect.** Results marked "Timing only" rest on nothing else. When a rule
  finds nothing, that does not show that nothing happened.
- **Copying to a USB stick is hardly ever recorded by Windows.** RELICTRA shows the traces around it. The
  conclusion is yours.
- **AI can be wrong.** RELICTRA checks that every statement names real records and that its details stand in
  them. It cannot prove that the interpretation is right. Read the records before you accept a statement.
- RELICTRA has not been validated independently for use in court. Check important findings with a second tool.

**Security**

- **Use a write blocker for live disks.** RELICTRA opens sources only for reading, but cannot stop Windows from
  writing to a connected disk.
- **Read-only does not mean unchangeable.** An administrator can change a stored file. RELICTRA does not prevent
  that, it **detects** it.
- **The log chain** reveals changed or removed entries. To notice somebody rewriting the whole database, or
  cutting off its end, keep the latest hash from **Check the log** somewhere else.
- **There are no user accounts.** The analyst name is what somebody typed; the operating system account is recorded
  next to it. The server accepts connections only from this computer.
- **Reports are not signed.** Their SHA-256 shows that a file has not changed since, not who wrote it. A PDF needs
  Edge or Chrome on the computer; HTML always works.
- Search treats upper and lower case of letters outside English as different.

## Where is my data?

In the `data/` folder. To back it up, stop RELICTRA and copy the folder. Another place can be set in `.env`
(see `.env.example`).

```
data/relictra.db                                    records
data/evidence/<case>/<evidence>/original.bin        the unchanged copy, read-only
data/evidence/<case>/<evidence>/manifest.json       its origin, readable without the database
data/reports/<case>/<report>/report.html, .pdf      reports, read-only
data/work                                           short-lived working copies, emptied at every start
```

Before a new version changes the database, it saves a copy named `relictra-before-….db`.

## Development and tests

```
cd backend
python -m venv ..\.venv
..\.venv\Scripts\python -m pip install -e .[dev]
..\.venv\Scripts\python -m pytest

cd ..\frontend
npm ci
npm test             unit tests
npm run build
npm run e2e          end to end, with the real backend and Chrome
npm run dev          http://localhost:5173 (start the backend as well)
```

- Windows package, on Windows or Linux: `python tools/package_windows.py`. The same sources always give the same ZIP.
  `python tools/check_package.py FOLDER` tries the extracted package with the demo image.
- Questions to a real model, with synthetic data in a throwaway folder: `python tests/live_model.py`
- Tests on PostgreSQL: set `RELICTRA_TEST_DATABASE_URL` to an **empty test database**. The tests delete everything in it.

Test data is synthetic, apart from [published sample files](backend/tests/samples/README.md).

- [User guide](docs/USER_GUIDE.md)
- [Architecture and the reasons behind it](docs/ARCHITECTURE.md)
- [Status, how it was checked, and what may come next](docs/ROADMAP.md)

## Built with

[The Sleuth Kit](https://www.sleuthkit.org) through [pytsk3](https://github.com/py4n6/pytsk),
[libewf and the other libyal libraries](https://github.com/libyal) by Joachim Metz, the
[evtx](https://github.com/omerbenamram/evtx) and [mft](https://github.com/omerbenamram/mft) parsers by Omer
Ben-Amram, FastAPI, SQLAlchemy, React and D3. The Windows package holds the licence of every part in `licences/`.

## Licence

Copyright 2026 eemrekiraz. RELICTRA is free and open source under the [Apache License 2.0](LICENSE). It comes without any
warranty. The sample files in `backend/tests/samples` keep [their own licences](backend/tests/samples/README.md).
