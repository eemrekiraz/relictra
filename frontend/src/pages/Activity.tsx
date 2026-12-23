import { Link2 } from 'lucide-react'
import { useState } from 'react'
import { ActivityList } from '../components/ActivityList'
import { Pager } from '../components/Pager'
import { CopyButton, ErrorNotice, Notice } from '../components/ui'
import { request, useAudit } from '../lib/api'
import { plural } from '../lib/format'
import { useMutation } from '@tanstack/react-query'

const PAGE = 50

interface Chain {
  valid: boolean
  entries: number
  head: string | null
  first_bad_seq: number | null
}

export function ActivityPage() {
  const [offset, setOffset] = useState(0)
  const { data, error } = useAudit({ limit: String(PAGE), offset: String(offset) })
  const check = useMutation({ mutationFn: () => request<Chain>('GET', '/audit/verify') })
  return (
    <div className="page">
      <div className="page-head">
        <h1>Activity log</h1>
        <button type="button" disabled={check.isPending} onClick={() => check.mutate()}>
          <Link2 size={16} aria-hidden /> Check the log
        </button>
      </div>
      <p className="lede">
        Entries cannot be edited here. Each one carries the hash of the entry before it, so a changed or
        removed entry breaks the chain.
      </p>
      <ErrorNotice error={error ?? check.error} />
      {check.data?.valid === false && (
        <Notice tone="bad">
          The chain breaks at entry {check.data.first_bad_seq}. That entry, or one just before it, was
          changed or removed outside RELICTRA.
        </Notice>
      )}
      {check.data?.valid && (
        <Notice tone="info">
          <p>The chain is intact across {plural(check.data.entries, 'entry', 'entries')}.</p>
          {check.data.head && (
            <>
              <p>
                Keep this value somewhere outside this computer. It lets you prove later that the log up
                to this point was not rewritten.
              </p>
              <div className="hash">
                <code>{check.data.head}</code>
                <CopyButton text={check.data.head} label="Copy the latest hash" />
              </div>
            </>
          )}
        </Notice>
      )}
      {data && <ActivityList items={data.items} hashes links />}
      {data && <Pager total={data.total} offset={offset} size={PAGE} onChange={setOffset} />}
    </div>
  )
}
