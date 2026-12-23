import type { AuditEntry, Confidence, Connection, EntityKind, SharedBasis } from './api'
import { plural } from './format'

export const formatNames: Record<string, string> = {
  evtx: 'Windows event log',
  ewf: 'EnCase disk image',
  raw_disk: 'Raw disk image',
  zip: 'ZIP archive',
  registry: 'Registry hive',
  prefetch: 'Prefetch',
  lnk: 'Windows shortcut',
  jumplist: 'Jump list',
  recycle_bin: 'Recycle bin record',
  mft: 'NTFS file table',
  usn_journal: 'NTFS change journal',
  sqlite: 'SQLite database',
  esedb: 'ESE database',
  chromium_session: 'Browser tabs',
  chromium_cache: 'Browser cache',
  pca: 'Program compatibility log',
  powershell_history: 'PowerShell history',
  setupapi: 'Device installation log',
  json: 'JSON',
  jsonl: 'JSON Lines',
  csv: 'Delimited text',
  empty: 'Empty file',
  unknown: 'Not recognised',
}

export const confidenceText = {
  signature: 'Recognised by its file signature.',
  parsed: 'The whole file was read as this format.',
  heuristic: 'Looks like this format. The match is not certain.',
  none: 'No known format matches the content.',
}

/** "file.access_attempt" becomes "File access attempt". */
export const eventTypeName = (type: string) =>
  type === 'windows.event'
    ? 'Other Windows event'
    : (type.charAt(0).toUpperCase() + type.slice(1)).replace(/[._]/g, ' ')

export const basisText: Record<string, string> = {
  utc_in_record: 'The record states this time in UTC.',
  offset_in_record: 'The record states its own UTC offset.',
  epoch_utc: 'The record counts time from 1970 in UTC.',
  assumed_zone: 'The record has no zone. The zone you chose was applied.',
  unknown_zone: 'The record has no zone and none was chosen, so its place in time is unknown.',
}

export const kindNames: Record<EntityKind, string> = {
  account: 'Account',
  computer: 'Computer',
  address: 'Network address',
  group: 'Group',
  program: 'Program',
  file: 'File',
  service: 'Service',
  task: 'Scheduled task',
  device: 'Device',
  website: 'Website',
  network: 'Network',
}

export const ruleNames: Record<string, string> = {
  logon_session: 'Logon sessions',
  failures_then_logon: 'Failed logons, then a logon',
  deleted_object_named: 'Deleted objects with a name',
  new_account_activity: 'New accounts',
  clock_changed: 'Clock changes',
  log_cleared: 'Cleared logs',
  same_records: 'Same records in two files',
  conflicting_records: 'Records that disagree',
  file_history: 'What happened to a file',
  removable_drive: 'Files on a removable drive',
  malware_reported: 'Malware reports',
  protection_disabled: 'Protection switched off',
  download_run: 'Downloaded, then run',
  run_from_odd_place: 'Programs in unusual places',
  odd_startup: 'Unusual automatic starts',
  cleaner_run: 'Cleaning programs',
  remote_tool_run: 'Remote access programs',
  mass_deletion: 'Many files deleted',
  backdated_file: 'Creation times set by a program',
  large_upload: 'Large uploads',
  odd_hours: 'Unusual hours',
}

/** How strong a link is. The words matter: only the first two are more than closeness in time. */
export const basisNames: Record<Connection['basis'], string> = {
  recorded: 'Stated in one record',
  matched: 'Same identifier or path',
  timing: 'Timing only',
  conflict: 'Conflict',
}

/** What it means that two investigations share something. */
export const sharedNames: Record<SharedBasis, { name: string; meaning: string }> = {
  identifier: {
    name: 'Same identifier',
    meaning:
      'Accounts and groups: Windows made this security identifier for one computer or domain, though copied systems can share it. Devices: the maker gave this serial number, though cheap devices can share one.',
  },
  address: {
    name: 'Same public address',
    meaning: 'One internet address. Many people can use it, at once or one after the other.',
  },
  different: {
    name: 'Same name, other identifier',
    meaning: 'The names match but the identifiers do not, so these are two different accounts or groups.',
  },
  name: { name: 'Same name only', meaning: 'Many computers can have this name. It is a reason to look, not a link.' },
  private_address: {
    name: 'Same private address',
    meaning: 'Private addresses are used again in almost every network. On its own this links nothing.',
  },
}

export const confidenceNames: Record<Confidence, string> = {
  low: 'Low confidence',
  medium: 'Medium confidence',
  high: 'High confidence',
}

/** Why an event was among those given to the model. */
export const givenReasons: Record<string, string> = {
  question: 'Fits the question',
  words: 'Shares the most words with the question',
  name: 'Holds a name from the question',
  type: 'Of a type that fits the question',
  near: 'Recorded just before or after an event that fits',
  rule: 'Part of a result of the fixed rules',
  overview: 'Example of its type',
  period: 'Spread over the whole period',
}

const cut = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text)

/**
 * A name for the graph: the part that tells entities apart, and where it belongs.
 * "CORP\\alice" is alice in CORP, "Builtin\\Users (PC1)" is Users on PC1, a path is its file name.
 */
export function shortName(name: string, max = 20): { name: string; context: string } {
  const isPath = /^[A-Za-z]:\\|^\\/.test(name)
  const [, main = name, where = ''] = (!isPath && /^(.*?) \((.+)\)$/.exec(name)) || []
  const parts = main.split('\\').filter(Boolean)
  const last = parts.pop() ?? main
  return { name: cut(last, max), context: isPath ? '' : cut(where || parts.join('\\'), max + 4) }
}

/** One plain sentence for each kind of log entry. */
export function describeEntry({ action, details: d }: AuditEntry): string {
  const text = (key: string) => String(d[key] ?? '')
  switch (action) {
    case 'settings.analyst_changed':
      return d.from ? `Changed the analyst name from ${text('from')} to ${text('to')}` : `Set the analyst name to ${text('to')}`
    case 'case.created':
      return `Created ${text('number')}, ${text('title')}`
    case 'case.updated': {
      const changes = d.changes as Record<string, { from: string; to: string }>
      return `Changed ${Object.entries(changes)
        .map(([field, c]) =>
          field === 'description'
            ? 'the description'
            : `${field.replaceAll('_', ' ')} from ${c.from || 'empty'} to ${c.to || 'empty'}`,
        )
        .join(', ')}`
    }
    case 'evidence.ingested':
      return `Added ${text('label')}, ${text('filename')}`
    case 'evidence.ingest_failed':
      return `Could not add ${text('filename')}: ${text('reason')}`
    case 'evidence.verified': {
      const outcome = {
        match: 'the hash matches',
        mismatch: 'the hash does NOT match',
        missing: 'the stored file is missing',
        error: 'the stored file could not be read',
      }[text('result')]
      return `${d.kind === 'before_parsing' ? 'Checked' : 'Verified'} ${text('label')}${
        d.kind === 'before_parsing' ? ' before reading it' : ''
      }: ${outcome}`
    }
    case 'evidence.parsed':
      return `Extracted ${plural(Number(d.event_count), 'event')} from ${text('label')}${
        d.skipped_count ? `, ${plural(Number(d.skipped_count), 'record')} could not be read` : ''
      }`
    case 'case.analysed':
      return `Looked for connections in ${plural(Number(d.event_count), 'event')} and found ${plural(Number(d.relation_count), 'relation')} and ${plural(Number(d.connection_count), 'group of linked events', 'groups of linked events')}`
    case 'case.ai_asked':
      return `Asked the local model ${text('model')}: ${text('question')}`
    case 'settings.model_changed':
      return d.from ? `Changed the AI model from ${text('from')} to ${text('to')}` : `Chose the AI model ${text('to')}`
    case 'claim.reviewed':
      return d.to
        ? `${d.to === 'accepted' ? 'Accepted' : 'Dismissed'} a statement of the AI: ${text('text')}`
        : `Took back the decision on a statement of the AI: ${text('text')}`
    case 'event.marked':
      return `Marked an event for the report: ${text('summary')}`
    case 'event.unmarked':
      return `Took back the mark on an event: ${text('summary')}`
    case 'report.created':
      return `Made report ${text('number')}, ${text('title')}`
    case 'job.cancelled':
      return (
        {
          parse: 'Cancelled event extraction',
          correlate: 'Cancelled the search for connections',
          ask: 'Cancelled a question to the AI',
          report: 'Cancelled a report',
        }[text('kind')] ?? 'Cancelled an import'
      )
    case 'job.failed':
      return `An operation failed: ${text('reason')}`
    case 'job.interrupted':
      return 'RELICTRA stopped before an operation finished'
    default:
      return action
  }
}

export const isAlarming = (e: AuditEntry) =>
  e.action.endsWith('failed') ||
  e.action === 'job.interrupted' ||
  (e.action === 'evidence.verified' && e.details.result !== 'match')

/** What a second look at a statement made of it. */
export const verdictNames = {
  all: 'Confirmed',
  part: 'Confirmed in part',
  none: 'Not confirmed',
  missing: 'No usable reply',
}
