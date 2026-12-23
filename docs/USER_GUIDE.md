# User guide

This guide takes one investigation from beginning to end, with the synthetic demo image that comes with RELICTRA.

> Use only evidence that you are allowed to examine. If you copy files from a live disk, use a write blocker.

## 1. Open an investigation

1. The first start asks for your name. Everything you do is recorded with it. You can change it later under **Settings**.
2. Go to **Investigations** and press **New investigation**.
3. **Display time zone** decides how times are shown. The records themselves never change. The story of the demo
   takes place in Istanbul, so choose `Europe/Istanbul` for it.

## 2. Add evidence

**Add evidence** offers two ways:

- **Drop a file or choose it.** Easiest for small files.
- **Enter the full path of the file.** Fast for large images. It shows progress and can be cancelled.

For the demo, choose `demo\relictra-demo-SYNTHETIC.E01` and tick that the data is synthetic. Events from it then
carry a "Synthetic" mark everywhere, also in reports.

RELICTRA stores a copy, calculates its SHA-256 twice and makes the copy read-only. It never writes to the original.

- If your acquisition report states a SHA-256, enter it and the two are compared.
- Leave empty what you do not know. It stays "Not stated".
- Fill in **Clock zone of the source device** only if you know it. Disk images usually say it themselves.
- **Split images** (E01, E02, … or .001, .002, …): add every part to the same investigation, then extract events
  from the first one.

## 3. Extract events

Open the file and press **Extract events**.

- **Disk images and ZIP files:** RELICTRA looks for the files that hold traces, reads each with its own parser
  and lists all of them with path and SHA-256. **Those that usually matter** leaves out the thousands of files and
  logs that belong to Windows itself, and counts them. **Every file** reads those too and takes longer.
- **Single Windows files** (event logs, registry hives, $MFT and so on) are read directly.
- **CSV and JSON:** you say which field holds the time, the user or the computer. Leave a field empty if you are
  not sure. If the zone of the times is unknown, events are kept but not placed on the timeline.

Always look at the list of records that could not be read, and at the notes on what was left out.

Which files should you collect if you have no image?

| File | Place |
|---|---|
| Event logs | `C:\Windows\System32\winevt\Logs`. Logons and accounts are in `Security.evtx` |
| Registry | `C:\Windows\System32\config\SYSTEM`, `SOFTWARE`, `SAM`, with `.LOG1` and `.LOG2` next to them |
| Per user | `NTUSER.DAT` in the profile folder, `AppData\Local\Microsoft\Windows\UsrClass.dat` |
| Programs run | `C:\Windows\Prefetch`, `C:\Windows\AppCompat\Programs\Amcache.hve`, `C:\Windows\AppCompat\pca` |

Windows locks most of these while it runs, so they come from a collection tool or an image. If you put them into a
ZIP, keep the folders: RELICTRA learns from them which user a file belongs to.

## 4. Examine the events

- **Timeline explorer** shows the events of all evidence in one order. Choose an event to see its original record,
  where it came from and what its time means. In the demo, look at the night of 19 March 2026.
  (Its events from December 2026 come from the moment the image was made.)
- Press **Look for connections** once. It fills the next two pages:
  - **Relationship graph:** every line opens the records that state it. In the demo, choose the USB stick.
  - **Unusual activity:** what the fixed rules point at. Read the explanation next to each result. It also says
    what harmless thing looks the same.
- **Global search** finds a name, address, path, event number or hash value.
- **Case comparison** shows what two investigations share. "Same name only" is not a link, but a reason to look.

How strongly a connection is supported is written on it:

| Label | Meaning |
|---|---|
| Stated in one record | One record says exactly this |
| Same identifier or path | Several records carry the same identifier that Windows gave, or the same full path |
| Timing only | The records are merely close in time. That is not cause and effect |
| Conflict | Records that should agree do not |

**Times need care.** "Last changed" in the registry can apply to a whole key instead of one value. A shortcut
holds only the first and the last time a file was opened. The details of each event say which kind of time it is.

## 5. Ask the AI (optional)

Setting it up is described in the [README](../README.md#ai-optional). Ask in your own language on the
**AI investigator** page. Under every statement are the records it rests on.

**Counted in all events**, under the answer, is a list that RELICTRA makes itself from every event of the kinds that fit
the question. Compare the answer with it: a model reads only a part of the events and often names some of several things.

Read them, then choose **Accept** or **Dismiss**. A model can name the right record and still misread it. Be careful
with statements about intent, such as "did it on purpose". Nothing that you have not accepted enters the report.

**What this evidence cannot show** on the same page needs no model. It says when a missing record does not mean that
something did not happen.

## 6. Make the report

1. Open an important event, press **Mark event** and write why it matters.
2. Go to **Reports**, enter a title and your own summary.
3. Press **Make report**.

A report holds only the events you marked and the statements you accepted, each with its file, record number,
original time and original record. When you send it to somebody, send the SHA-256 shown on the page another way, so
that they can check the file. A finished report never changes: make a new one for new marks.

Reports hold personal data. Read a report before you share it.

## 7. Close and back up

- Set the status to **Closed** when you are done. A closed investigation takes no new evidence or marks until you
  open it again.
- Go to **Activity log**, press **Check the log** and keep the latest hash value outside this computer.
- Stop RELICTRA and copy the `data` folder. It holds all investigations, evidence and reports.

## If something goes wrong

| What you see | What to do |
|---|---|
| "The other RELICTRA files are missing" | Extract the whole ZIP file into a folder and run `start.bat` from there |
| "Another program uses port 8787" | Copy `.env.example` to `.env`, remove the `#` in the line `RELICTRA_PORT` and enter another number |
| "This volume is encrypted with BitLocker" | Unlock the volume with its key and make an image of the unlocked volume |
| "If the image is split, add every part" | Add the missing parts (E02, E03, …) to the same investigation and extract again |
| The AI page does not find Ollama | Check that Ollama is running. The page refreshes by itself |
| "There is no PDF" | Open the HTML report in a browser and print it, or set `RELICTRA_PDF_BROWSER` in `.env` |
| "Hash mismatch" on a file | The stored copy was changed or damaged. Do not use results from it. Add the evidence again from its source |
