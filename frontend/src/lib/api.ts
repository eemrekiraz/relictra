import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

export type Priority = 'low' | 'medium' | 'high' | 'critical'
export type CaseStatus = 'open' | 'in_review' | 'closed' | 'archived'

export interface CaseFields {
  title: string
  description: string
  investigation_type: string
  evidence_source: string
  operating_system: string
  priority: Priority
  timezone: string
}
export interface Case extends CaseFields {
  id: string
  number: string
  status: CaseStatus
  created_by: string
  created_at: string
  updated_at: string
  evidence_count: number
}
export interface Provenance {
  source_description?: string
  source_timezone?: string
  acquired_at?: string
  acquired_by?: string
  acquisition_tool?: string
  expected_sha256?: string
  notes?: string
  synthetic?: boolean
}
export interface Evidence {
  id: string
  case_id: string
  label: string
  synthetic: boolean
  original_filename: string
  size: number
  sha256: string
  duplicate_of: string | null
  format: string
  format_confidence: 'signature' | 'parsed' | 'heuristic' | 'none'
  format_note: string
  parsing_status: 'available' | 'not_implemented' | 'unsupported'
  source_description: string | null
  source_timezone: string | null
  acquired_at: string | null
  acquired_at_original: string | null
  acquired_by: string | null
  acquisition_tool: string | null
  expected_sha256: string | null
  acquisition_hash_match: boolean | null
  notes: string | null
  source_path: string | null
  source_modified_at: string | null
  ingest_method: 'upload' | 'path'
  ingest_tool: string
  ingested_by: string
  ingested_at: string
  integrity_status: 'verified' | 'mismatch' | 'missing' | 'error'
  last_verified_at: string
  event_count: number | null
}
export interface Check {
  id: string
  kind: 'ingest' | 'manual' | 'before_parsing'
  result: 'match' | 'mismatch' | 'missing' | 'error'
  expected_sha256: string
  actual_sha256: string | null
  error: string | null
  performed_by: string
  performed_at: string
}
export interface Job {
  id: string
  kind: string
  status: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'interrupted'
  evidence_id: string | null
  bytes_total: number
  bytes_done: number
  error: string | null
}
export type ReadAs = 'csv' | 'json' | 'jsonl'
export interface Mapping {
  read_as?: ReadAs
  encoding?: string
  time_column?: string
  time_format?: string
  time_zone?: string
  type_column?: string
  summary_column?: string
  user_column?: string
  computer_column?: string
}
export interface FieldSample {
  columns: string[]
  rows: string[][]
  suggestion: Partial<Record<keyof Mapping, string | null>>
}
export interface Run {
  id: string
  parser: string
  parser_version: string
  engine: string
  config: Mapping & { files?: Scope; segments?: { evidence_id: string; label: string }[] }
  status: 'queued' | 'running' | 'succeeded' | 'partial' | 'failed' | 'cancelled' | 'interrupted'
  is_current: boolean
  output_sha256: string | null
  event_count: number
  skipped_count: number
  warning_count: number
  file_count: number
  error: string | null
  started_by: string
  started_at: string
}
/** For disk images, archives and file tables: every file, or only those that matter. */
export type Scope = 'selected' | 'all'
/** A file that was read from inside an image or archive. */
export interface SourceFile {
  seq: number
  path: string
  size: number
  sha256: string
  parser: string
  modified: string | null
  note: string
  event_count: number
}
export interface Issue {
  seq: number
  kind: 'skipped' | 'warning' | 'note'
  locator: string
  message: string
}
export interface EventItem {
  seq: number
  event_key: string
  locator: string
  record_id: string | null
  duplicate_of: number | null
  event_type: string
  event_code: string | null
  provider: string | null
  channel: string | null
  computer: string | null
  user_name: string | null
  user_sid: string | null
  summary: string
  time_raw: string | null
  time_utc: string | null
  time_precision: string | null
  time_basis: string | null
  time_meaning: string
  time_note: string
}
export interface EventPage {
  items: EventItem[]
  total: number
  types: Record<string, number>
}
export interface EvidenceRef {
  label: string
  original_filename: string
  synthetic: boolean
  integrity_status: Evidence['integrity_status']
}
export interface PlacedEvent extends EventItem {
  case_id: string
  evidence_id: string
}
export interface Timeline {
  items: PlacedEvent[]
  total: number
  unplaced: number
  evidence: Record<string, EvidenceRef>
}
export interface Histogram {
  seconds: number
  buckets: { start: string; count: number }[]
}
export interface Facets {
  types: Record<string, number>
  computers: Record<string, number>
  evidence: Record<string, number>
}
export interface Analysis {
  id: string
  status: Run['status']
  event_count: number
  entity_count: number
  relation_count: number
  connection_count: number
  error: string | null
  started_by: string
  started_at: string
}
export interface AnalysisState {
  current: Analysis | null
  latest: Analysis | null
  stale: boolean
  event_count: number
}
export type EntityKind =
  | 'account'
  | 'computer'
  | 'address'
  | 'group'
  | 'program'
  | 'file'
  | 'service'
  | 'task'
  | 'device'
  | 'website'
  | 'network'
interface Span {
  seq: number
  event_count: number
  first_at: string | null
  last_at: string | null
}
export interface Entity extends Span {
  kind: EntityKind
  name: string
  identifier: string | null
  built_in: boolean
  names: string[]
}
export interface Relation extends Span {
  source: number
  verb: string
  target: number
}
export interface Graph {
  nodes: Entity[]
  relations: Relation[]
  total: number
  hidden_built_in: number
}
export interface Connection extends Span {
  rule: string
  basis: 'recorded' | 'matched' | 'timing' | 'conflict'
  title: string
  explanation: string
}
export interface Citations {
  items: (PlacedEvent & { role: string })[]
  total: number
  evidence: Record<string, EvidenceRef>
}
export interface SearchResult {
  cases: Case[]
  evidence: Evidence[]
  events: { items: PlacedEvent[]; total: number; evidence: Record<string, EvidenceRef> }
}
export interface AiState {
  reachable: boolean
  detail: string
  url: string
  local: boolean
  models: { name: string; size: number; parameters: string; quantization: string }[]
  selected: string | null
}
export interface Gap {
  id: string
  title: string
  explanation: string
  connection: number | null
}
export interface InquirySummary {
  id: string
  question: string
  status: Exclude<Run['status'], 'partial'>
  error: string | null
  answerable: 'yes' | 'partly' | 'no' | null
  model: string
  started_by: string
  started_at: string
  finished_at: string | null
}
export type ClaimKind =
  | 'answer'
  | 'observation'
  | 'interpretation'
  | 'hypothesis'
  | 'unverified'
  | 'missing'
  | 'follow_up'
export type Confidence = 'low' | 'medium' | 'high'
export interface ClaimRecord {
  label: string
  stance: 'supports' | 'against'
  event_key: string
}
export interface Claim {
  seq: number
  kind: ClaimKind
  title: string
  text: string
  confidence: Confidence | null
  stated_confidence: Confidence | null
  notes: string[]
  review: 'accepted' | 'dismissed' | null
  review_note: string
  reviewed_by: string | null
  reviewed_at: string | null
  records: ClaimRecord[]
}
export interface Inquiry extends InquirySummary {
  case_id: string
  model_digest: string
  engine: string
  address: string
  prompt: string | null
  output: string | null
  refused: { kind: ClaimKind; text: string; reason: string }[]
  counted: {
    kind: string
    words: string[]
    total: number
    different: number
    items: {
      text: string
      user: string | null
      count: number
      first: string | null
      last: string | null
      times: string[]
      key: string
      last_key: string
    }[]
  }[]
  second_look: { kind: ClaimKind; text: string; verdict: 'all' | 'part' | 'none' | null; why: string; instead_of?: string }[]
  event_count: number
  given_count: number
  claims: Claim[]
  given: { event_key: string; reason: string; text: string }[]
  events: Record<string, PlacedEvent>
  evidence: Record<string, EvidenceRef>
}
export interface Mark {
  event_key: string
  summary: string
  note: string
  marked_by: string
  marked_at: string
  event: PlacedEvent | null
}
export interface ReportOptions {
  title: string
  summary: string
  connections: boolean
  activity: boolean
  verify: boolean
  pdf: boolean
}
export interface Report {
  id: string
  case_id: string
  number: string
  title: string
  options: ReportOptions
  status: Exclude<Run['status'], 'partial'>
  error: string | null
  finding_count: number
  html_sha256: string | null
  html_size: number | null
  pdf_sha256: string | null
  pdf_size: number | null
  pdf_note: string
  created_by: string
  created_at: string
}
export interface ComparedCase {
  id: string
  number: string
  title: string
  timezone: string
  analysis: 'current' | 'stale' | 'none'
  event_count: number
  first_at: string | null
  last_at: string | null
  types: Record<string, number>
}
interface ComparedEntity extends Span {
  name: string
  identifier: string | null
}
export type SharedBasis = 'identifier' | 'address' | 'different' | 'name' | 'private_address'
export interface SharedEntity {
  kind: EntityKind
  basis: SharedBasis
  a: ComparedEntity
  b: ComparedEntity
}
export interface Comparison {
  a: ComparedCase
  b: ComparedCase
  overlap_start: string | null
  overlap_end: string | null
  same_files: { sha256: string; filename: string; a: string; b: string }[]
  same_records: { items: { a: PlacedEvent; b: PlacedEvent }[]; total: number }
  shared: SharedEntity[]
  shared_total: number
}
export interface AuditEntry {
  seq: number
  at: string
  actor: string
  os_account: string
  action: string
  case_id: string | null
  evidence_id: string | null
  details: Record<string, unknown>
  entry_hash: string
}
export interface SystemInfo {
  version: string
  python: string
  platform: string
  database: string
  data_dir: string
  tools: {
    id: string
    name: string
    purpose: string
    available: boolean
    detail: string
  }[]
  formats: { id: string; label: string; parsing: string; engine: string }[]
}
export interface Dashboard {
  cases_by_status: Partial<Record<CaseStatus, number>>
  evidence_count: number
  evidence_bytes: number
  integrity: Partial<Record<Evidence['integrity_status'], number>>
  acquisition_hash_mismatches: number
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly code: string,
  ) {
    super(message)
  }
}

const OFFLINE = 'RELICTRA is not answering. Check that its window is still open, then try again.'

function toError(body: string, status: number): ApiError {
  try {
    const parsed = JSON.parse(body) as { message: string; code: string }
    return new ApiError(parsed.message, parsed.code)
  } catch {
    return new ApiError(`The server answered with an unexpected error (${status}).`, 'unknown')
  }
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(OFFLINE, 'offline')
  }
  const text = await response.text()
  if (!response.ok) throw toError(text, response.status)
  return JSON.parse(text) as T
}

/** Sends the file as the raw request body. XMLHttpRequest, because fetch cannot report progress. */
export function uploadFile(
  caseId: string,
  file: File,
  provenance: Provenance,
  onProgress: (fraction: number) => void,
): Promise<Evidence> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', `/api/cases/${caseId}/evidence`)
    xhr.setRequestHeader('Content-Type', 'application/octet-stream')
    const metadata = {
      ...provenance,
      filename: file.name,
      declared_size: file.size,
      source_modified_at: new Date(file.lastModified).toISOString(),
    }
    xhr.setRequestHeader('X-Evidence-Metadata', encodeURIComponent(JSON.stringify(metadata)))
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total)
    xhr.onload = () =>
      xhr.status === 201
        ? resolve(JSON.parse(xhr.responseText) as Evidence)
        : reject(toError(xhr.responseText, xhr.status))
    xhr.onerror = () => reject(new ApiError(OFFLINE, 'offline'))
    xhr.send(file)
  })
}

const get = <T,>(path: string) => () => request<T>('GET', path)

export const useSettings = () =>
  useQuery({ queryKey: ['settings'], queryFn: get<{ analyst_name: string | null }>('/settings') })
export const useSystem = () => useQuery({ queryKey: ['system'], queryFn: get<SystemInfo>('/system') })
export const useDashboard = () =>
  useQuery({ queryKey: ['dashboard'], queryFn: get<Dashboard>('/dashboard') })
export const useCases = (status = '', q = '') =>
  useQuery({
    queryKey: ['cases', status, q],
    queryFn: get<Case[]>(`/cases?${new URLSearchParams({ q, ...(status && { status }) })}`),
    placeholderData: (previous) => previous,
  })
export const useCase = (id: string, enabled = true) =>
  useQuery({ queryKey: ['case', id], queryFn: get<Case>(`/cases/${id}`), enabled })
export const useCaseEvidence = (id: string) =>
  useQuery({ queryKey: ['evidence', 'case', id], queryFn: get<Evidence[]>(`/cases/${id}/evidence`) })
export const useLibrary = (params: Record<string, string>) =>
  useQuery({
    queryKey: ['evidence', 'library', params],
    queryFn: get<{ items: Evidence[]; total: number }>(`/evidence?${new URLSearchParams(params)}`),
    placeholderData: (previous) => previous,
  })
export const useChecks = (id: string) =>
  useQuery({ queryKey: ['evidence', 'checks', id], queryFn: get<Check[]>(`/evidence/${id}/checks`) })
export const usePreview = (id: string) =>
  useQuery({
    queryKey: ['evidence', 'preview', id],
    queryFn: get<{ hex: string }>(`/evidence/${id}/preview`),
  })
export const useEvidence = (id: string) =>
  useQuery({ queryKey: ['evidence', 'one', id], queryFn: get<Evidence>(`/evidence/${id}`) })
export const useRuns = (id: string) =>
  useQuery({
    queryKey: ['evidence', 'runs', id],
    queryFn: get<Run[]>(`/evidence/${id}/runs`),
    refetchInterval: (query) =>
      ['queued', 'running'].includes(query.state.data?.[0]?.status ?? '') ? 600 : false,
  })
export const useIssues = (runId: string) =>
  useQuery({ queryKey: ['issues', runId], queryFn: get<Issue[]>(`/runs/${runId}/issues`) })
export const useFiles = (runId: string) =>
  useQuery({ queryKey: ['files', runId], queryFn: get<SourceFile[]>(`/runs/${runId}/files`) })
export const useFields = (id: string, readAs: ReadAs | undefined, encoding: string) =>
  useQuery({
    queryKey: ['evidence', 'fields', id, readAs, encoding],
    queryFn: get<FieldSample>(
      `/evidence/${id}/fields?${new URLSearchParams({ encoding, ...(readAs && { read_as: readAs }) })}`,
    ),
  })
export const useEvents = (id: string, params: Record<string, string>) =>
  useQuery({
    queryKey: ['evidence', 'events', id, params],
    queryFn: get<EventPage>(`/evidence/${id}/events?${new URLSearchParams(params)}`),
    placeholderData: (previous) => previous,
  })
export const useEvent = (id: string, seq: string) =>
  useQuery({
    queryKey: ['evidence', 'event', id, seq],
    queryFn: get<EventItem & { payload: unknown; file: SourceFile | null }>(`/evidence/${id}/events/${seq}`),
  })
export const useTimeline = (caseId: string, params: URLSearchParams) =>
  useQuery({
    queryKey: ['timeline', caseId, params.toString()],
    queryFn: get<Timeline>(`/cases/${caseId}/timeline?${params}`),
    placeholderData: (previous) => previous,
  })
export const useHistogram = (caseId: string, params: URLSearchParams) =>
  useQuery({
    queryKey: ['histogram', caseId, params.toString()],
    queryFn: get<Histogram>(`/cases/${caseId}/histogram?${params}`),
    placeholderData: (previous) => previous,
  })
export const useFacets = (caseId: string) =>
  useQuery({ queryKey: ['facets', caseId], queryFn: get<Facets>(`/cases/${caseId}/facets`) })
export const useAnalysis = (caseId: string) =>
  useQuery({
    queryKey: ['analysis', caseId],
    queryFn: get<AnalysisState>(`/cases/${caseId}/analysis`),
    refetchInterval: (query) =>
      ['queued', 'running'].includes(query.state.data?.latest?.status ?? '') ? 600 : false,
  })
export const useGraph = (caseId: string, params: URLSearchParams, enabled: boolean) =>
  useQuery({
    queryKey: ['graph', caseId, params.toString()],
    queryFn: get<Graph>(`/cases/${caseId}/graph?${params}`),
    placeholderData: (previous) => previous,
    enabled,
  })
export const useConnections = (caseId: string, params: Record<string, string>, enabled: boolean) =>
  useQuery({
    queryKey: ['connections', caseId, params],
    queryFn: get<{ items: Connection[]; total: number; rules: Record<string, number> }>(
      `/cases/${caseId}/connections?${new URLSearchParams(params)}`,
    ),
    placeholderData: (previous) => previous,
    enabled,
  })
export const useCitations = (caseId: string, owner: 'relation' | 'connection', seq: number) =>
  useQuery({
    queryKey: ['citations', caseId, owner, seq],
    queryFn: get<Citations>(`/cases/${caseId}/citations/${owner}/${seq}`),
  })
/** Asked again now and then, because the analyst may start Ollama while the page is open. */
export const useAi = () =>
  useQuery({
    queryKey: ['ai'],
    queryFn: get<AiState>('/ai'),
    refetchInterval: (query) => (query.state.data?.selected ? false : 4000),
  })
export const useGaps = (caseId: string) =>
  useQuery({ queryKey: ['gaps', caseId], queryFn: get<Gap[]>(`/cases/${caseId}/gaps`) })
const running = (status?: string) => status === 'queued' || status === 'running'
export const useInquiries = (caseId: string) =>
  useQuery({
    queryKey: ['inquiries', caseId],
    queryFn: get<InquirySummary[]>(`/cases/${caseId}/inquiries`),
    refetchInterval: (query) => (running(query.state.data?.[0]?.status) ? 1000 : false),
  })
export const useInquiry = (id: string) =>
  useQuery({
    queryKey: ['inquiry', id],
    queryFn: get<Inquiry>(`/inquiries/${id}`),
    enabled: !!id,
    refetchInterval: (query) => (running(query.state.data?.status) ? 1000 : false),
  })
export const useMarks = (caseId: string) =>
  useQuery({ queryKey: ['marks', caseId], queryFn: get<Mark[]>(`/cases/${caseId}/marks`), enabled: !!caseId })
export const useReports = (caseId: string) =>
  useQuery({
    queryKey: ['reports', caseId],
    queryFn: get<Report[]>(`/reports?case_id=${caseId}`),
    refetchInterval: (query) => (running(query.state.data?.[0]?.status) ? 700 : false),
  })
export const useComparison = (a: string, b: string) =>
  useQuery({
    queryKey: ['compare', a, b],
    queryFn: get<Comparison>(`/compare?${new URLSearchParams({ a, b })}`),
    enabled: !!a && !!b && a !== b,
  })
export const useSearch = (params: Record<string, string>) =>
  useQuery({
    queryKey: ['search', params],
    queryFn: get<SearchResult>(`/search?${new URLSearchParams(params)}`),
    placeholderData: (previous) => previous,
    enabled: !!params.q,
  })
export const useAudit = (params: Record<string, string>) =>
  useQuery({
    queryKey: ['audit', params],
    queryFn: get<{ items: AuditEntry[]; total: number }>(`/audit?${new URLSearchParams(params)}`),
    placeholderData: (previous) => previous,
  })

export const isActive = (job?: Job) => job?.status === 'queued' || job?.status === 'running'

export const useJob = (id: string | null) =>
  useQuery({
    queryKey: ['job', id],
    queryFn: get<Job>(`/jobs/${id}`),
    enabled: id !== null,
    refetchInterval: (query) => (!query.state.data || isActive(query.state.data) ? 400 : false),
  })

/** Every change also writes an audit entry, so all cached reads are refreshed after one. */
export function useChange<TInput, TOutput>(change: (input: TInput) => Promise<TOutput>) {
  const client = useQueryClient()
  return useMutation({ mutationFn: change, onSettled: () => client.invalidateQueries() })
}
