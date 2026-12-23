# Status and roadmap

## What 1.1 contains

| Part | State |
|---|---|
| Investigations, evidence storage, integrity checks, activity log | Done |
| Event logs, registry, file system, programs run, browser history, network use, CSV and JSON | Done |
| Disk images (E01, raw) and ZIP archives | Done |
| Timeline, relationship graph, search, unusual activity | Done |
| AI investigator with a local model, and what the evidence cannot show | Done |
| Reports (HTML, PDF), case comparison, Windows package | Done |

## How it was checked

- The test suite runs on SQLite and PostgreSQL, and against the real interface in Chrome.
- **Event logs:** in Plaso's sample `System.evtx`, RELICTRA and Plaso 20261027 found the same 5,009 records, with the
  same event numbers, computer names and times.
- **Registry logs:** hives completed from their `.LOG1` and `.LOG2` files were compared with the results of regipy.
- **Images:** an E01, a split E01, a split raw image and a ZIP with the published samples of Plaso and regipy, and the synthetic
  demo image, whose story is known.
- **Real computers:** see "Tried on real computers" below.
- **Speed**, on a Linux computer with 4 cores: 62,031 events from a 31 MB event log were stored in 12 seconds and took about
  130 MB. Connections among 300,000 generated records were found in 10 seconds.

**Not checked:** no independent laboratory has validated RELICTRA. Windows Server and versions before Windows 10 have not been
tested.

### Tried on real computers

Two public training images hold whole disks of laptops that people used:

- *2018 Lone Wolf* (Digital Corpora): Windows 10, 512 GB disk, nine E01 files of 13.5 GB together. RELICTRA read it in about a
  minute on a Linux computer with 4 cores.
- *PC-MUS-001* (Magnet Virtual Summit 2023 CTF): Windows 11 Home 22H2, 256 GB disk, one E01 file of 49 GB. It was read piece by
  piece over the network, so copying it into an investigation and checking its SHA-256 were not tried at this size.

The results were compared with dissect, an independent open-source tool.

| Same in both | Windows 10 | Windows 11 |
|---|---|---|
| Event log records, in the logs that both read | 14,684 of 14,684 | 50,965 of 50,965 |
| Browser visits | 2,293 of 2,293 | 1,107 of 1,107 |
| Browser downloads | 17 of 17 | 19 of 19 |
| Program runs from prefetch | 695 of 695 | 2,092 of 2,092 |
| Last starts of programs (background activity moderator) | 23 of 31 | 53 of 53 |
| Programs in the log of Windows 11 (PCA) | | 147 of 147 |
| Network use per program | 2,471 of 2,471 | 2,242 of 2,242 |
| Changes in the change journal, by time and name | 35,103 of 35,103 | 4,871 of 4,871 |
| File times from the $MFT, for the files kept as events | 6,035 of 6,035 | 5,172 of 5,172 |

- The 8 last starts that differ are later in RELICTRA, because it adds the registry's log files. regipy, which adds them too,
  gives the same time for 30 of 31 programs. The last one differs because the newest log entry lies behind the length that
  NTFS marks as valid. Windows reads zeros there, and so does RELICTRA.
- **Magnet AXIOM** published lists for the Windows 10 image. RELICTRA finds 95 of its 98 files with the same times. Missing are a
  mark on a download, the content of a file in the recycle bin, and a cached copy of the wallpaper. It finds all 85 searches: 68
  with the same time, 15 for which AXIOM gives no time either, and 2 with a time that differs by 4 and 11 seconds.
- **Published answers** exist for the Windows 11 image. RELICTRA's records hold those that are in what it reads: the remote computers,
  the cloned repository, the emulators and their downloads, the exit code of a program, the model of the disk. It does not
  show the contents of files, such as a password in a text file, and does not look anything up on the internet.
- The answer key of the Windows 10 image is only given to teachers, so it was not used.

The images showed errors that the test suite had not. 1.0.1 corrects an empty jump list that stopped the whole reading, a missed
start through a policy, a missed history of the old Edge, and waking from sleep that looked like a changed clock. 1.0.2 corrects
a registry that was turned back by older log files, over 500,000 events from the leftovers of a Windows upgrade, numbers in place of
names in jump lists and folders, a sum of all network use that was taken for a program, and about 1,900 events
that were wrongly marked as copies of others, such as a second visit to the same page.

**The AI on the same images** (qwen3.5:9b, on a PC with a graphics card with 8 GB; 23 to 81 seconds per question). The answers
were compared with the records by hand.

| | Right | Incomplete | Wrong or overstated |
|---|---|---|---|
| First round, 11 questions | 8 | 2 | 1 |
| Second round, the same 11 and 6 new ones | 12 | 2 | 3 |
| Third round, the same 17 and 6 new ones | 18 | 1 | 4 |
| Fourth round, the same 23 and 5 new ones | 21 | 5 | 2 |
| Fifth round, the same 28, with counts and a second look (1.1.0) | 24 | 3 | 1 |
| Sixth round, the same 28, faulty answers written once more | 25 | 3 | 0 |
| Seventh round, the same 28, final 1.1.0 | 26 | 1 | 1 |

- After the first round, records that share words with the question are also given to the model, and a model that concludes from
  silence gets a note that it read only a part of the records.
- In the second round it named one of two addresses in its answer (its observations had both), and three of six cloud storage
  programs. It counted a disk and the USB adapter around it as two devices, did not find English searches that a Turkish question
  asked for, and took searches for countries without extradition as a sign of a plan to flee.
- Since then, the record of such a disk names its adapter, the model adds English words and names of well-known programs to the
  search, and a common type of record no longer crowds out a rare one.
- The third round showed the events that were wrongly marked as copies: the last wrong password was hidden from the model because
  of it. One answer came back empty and is now asked for once more. The checks also refused correct statements about folders and
  programs with everyday names, such as Documents.
- In the fourth round five Turkish questions were answered in English, although with the right content. The code now recognises
  the language of the question itself. Twice the model did not get the record that holds the answer: when the recycle bin was
  emptied, and which folder a typed command was used in. The incomplete answers name some of several programs, files or times;
  the records given to the model, and often its observations, hold the others. **Read the observations, not only the answer.**
- Eight of these questions were asked again after the corrections. The five Turkish ones were answered in Turkish, and the time
  at which the recycle bin was emptied was found. The folder was found after its record was given first.
- The answer about Remote Desktop named one of two addresses in every round, although its observations had both. Such an answer
  now has a note with the addresses or files it leaves out. In the last answer about the recycle bin, some interpretations took
  files deleted from a temporary folder for further emptyings. No check catches that.
- Version 1.1.0 therefore no longer leaves lists to the model: the program counts what all events of the types in question
  say and shows that beside the answer. The model also compares each of its statements with the records it named. In the
  fifth round this lowered three wrong interpretations about the recycle bin, and it noted the one overstated answer,
  that searches show a plan to flee. The same look called some correct answers only partly confirmed.
- In the sixth round, faulty answers were written once more. The answer about the plan to flee then said that the records
  show searches and no plan. But two answers lost a true remark about a changed clock, so an answer that is only partly
  confirmed now keeps its text and gets a note. One answer to "when" gave no times. That is now treated as a fault.
- In the seventh round both addresses of the Remote Desktop question and the times of the errors were in the answers. One of
  five programs for cloud storage is still missing in an answer; the counted list beside it shows all. One answer again
  counted the disk inside a USB adapter as a device of its own, although the round before had it right. The second look
  noted that. The same question can turn out differently the next time.
- The corrections were made with these same questions, so the last rows show that the errors found were corrected. They do
  not show how many answers to new questions about another computer will be right.
- One wrong explanation of an error code in the first round was not caught by any check. **An answer is a lead, not a finding:
  open the records it names.**

Two images are two computers. Others can hold traces that these do not.

## Risks and how RELICTRA deals with them

| Risk | Answer |
|---|---|
| "Opened" and "copied" are not recorded directly on most Windows systems. File access records (4663) need auditing | "What the evidence cannot show" tells "this log was off" from "this did not happen" |
| Copying to a USB drive leaves only indirect traces | They are shown as what they are. The conclusion stays with the analyst |
| Times can be wrong: a changed clock, local time, coarse resolution | The raw value, its meaning and its uncertainty are kept |
| Closeness in time is not cause and effect | Every connection shows its rule and its basis |
| Local models invent things and are limited by the memory of the computer | Code checks the sources. RELICTRA is complete without AI |
| An image can hold millions of files | Files of Windows itself are counted, not stored, unless asked for |

## What may come next

None of this is in 1.1, and the interface does not pretend that it is.

- Shadow copies and deleted files whose content is still on the disk (carving)
- Unlocking BitLocker volumes with a recovery key
- VHD, VMDK and AFF4 images, and Ex01 images checked with real samples
- The compatibility cache of Windows before 8.1, and other traces not yet read
- E-mail stores and chat programs
- macOS and Linux evidence
