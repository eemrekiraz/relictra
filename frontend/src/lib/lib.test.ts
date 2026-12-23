import type { Entity, Relation } from './api'
import { lines, place, zoom } from './layout'
import { shortName } from './names'
import { describe, expect, test } from 'vitest'
import { formatBytes, hashBytes, hexRows, spanText } from './format'
import { formatTime, withOffset } from './time'

describe('withOffset', () => {
  test('uses the offset the zone had on that date', () => {
    expect(withOffset('2026-01-05T12:30', 'Europe/Istanbul')).toBe('2026-01-05T12:30:00+03:00')
    // Türkiye was on UTC+2 in winter before 2016
    expect(withOffset('2015-01-05T12:30', 'Europe/Istanbul')).toBe('2015-01-05T12:30:00+02:00')
    expect(withOffset('2026-07-01T08:00', 'America/New_York')).toBe('2026-07-01T08:00:00-04:00')
    expect(withOffset('2026-01-05T12:30', 'Asia/Kolkata')).toBe('2026-01-05T12:30:00+05:30')
  })
  test('refuses a time that a clock change skipped', () => {
    expect(withOffset('2026-03-29T02:30', 'Europe/Berlin')).toBeNull()
  })
  test('uses the first occurrence of a repeated time', () => {
    expect(withOffset('2026-10-25T02:30', 'Europe/Berlin')).toBe('2026-10-25T02:30:00+02:00')
  })
  test('is right on both sides of a clock change', () => {
    expect(withOffset('2026-03-29T01:59', 'Europe/Berlin')).toBe('2026-03-29T01:59:00+01:00')
    expect(withOffset('2026-03-29T03:00', 'Europe/Berlin')).toBe('2026-03-29T03:00:00+02:00')
  })
})

test('formatTime shows zone time with its offset', () => {
  expect(formatTime('2026-01-04T21:30:00Z', 'Europe/Istanbul')).toBe('2026-01-05 00:30:00 UTC+03:00')
  expect(formatTime('2026-01-04T21:30:00.999Z')).toBe('2026-01-04 21:30:00 UTC')
})

test('formatBytes', () => {
  expect([0, 1023, 1024, 1536, 5 * 1024 ** 3].map(formatBytes)).toEqual([
    '0 B', '1023 B', '1.0 KB', '1.5 KB', '5.0 GB',
  ])
})

test('hashBytes reads the 32 bytes of a digest', () => {
  expect(hashBytes('00ff' + '10'.repeat(30))).toEqual([0, 255, ...Array(30).fill(16)])
})

test('hexRows shows offset, bytes and printable text', () => {
  expect(hexRows('456c6646696c6500' + '41'.repeat(9))).toEqual([
    { offset: '0000', bytes: '45 6c 66 46 69 6c 65 00 41 41 41 41 41 41 41 41', text: 'ElfFile.AAAAAAAA' },
    { offset: '0010', bytes: '41', text: 'A' },
  ])
})

describe('investigation helpers', () => {
  test('says when a bar length is rounded', () => {
    expect(spanText(7200)).toBe('2 hours')
    expect(spanText(1)).toBe('1 second')
    expect(spanText(5000)).toBe('about 1.4 hours')
  })

  test('graph names show what tells entities apart', () => {
    expect(shortName('C:\\Windows\\System32\\cmd.exe')).toEqual({ name: 'cmd.exe', context: '' })
    expect(shortName('C:\\Program Files (x86)\\a (1)')).toEqual({ name: 'a (1)', context: '' })
    expect(shortName('CORP\\alice')).toEqual({ name: 'alice', context: 'CORP' })
    expect(shortName('Builtin\\Users (PC1)')).toEqual({ name: 'Users', context: 'PC1' })
    expect(shortName('SYSTEM (PC1)')).toEqual({ name: 'SYSTEM', context: 'PC1' })
    expect(shortName('x'.repeat(40)).name).toHaveLength(20)
  })

  const entity = (seq: number) => ({ seq }) as Entity
  const relation = (seq: number, source: number, target: number) => ({ seq, source, target }) as Relation

  test('draws one line for all relations between two entities', () => {
    const pairs = lines([relation(1, 1, 2), relation(2, 2, 1), relation(3, 1, 3)])
    expect(pairs.map((p) => p.relations.length)).toEqual([2, 1])
  })

  test('gives the same graph the same picture and never stacks entities', () => {
    const nodes = Array.from({ length: 30 }, (_, i) => entity(i + 1))
    const pairs = lines(nodes.slice(1).map((n) => relation(n.seq, 1, n.seq)))
    const first = [...place(nodes, pairs).values()]
    expect([...place(nodes, pairs).values()]).toEqual(first)
    for (const a of first)
      for (const b of first) if (a !== b) expect(Math.hypot(a.x - b.x, a.y - b.y)).toBeGreaterThan(40)
  })

  test('zooms around the pointer', () => {
    const box = zoom({ x: 0, y: 0, w: 1000, h: 500 }, 0.5, { x: 100, y: 100 })
    expect(box).toEqual({ x: 50, y: 50, w: 500, h: 250 })
  })
})
