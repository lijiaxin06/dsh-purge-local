/**
 * 仅推理响应不算交付（上游 #347 的移植）。
 *
 * 这条闸的价值在"不误伤"：只有**彻底没有输出**的 stop 才改写，任何正文 /
 * 工具调用 / 图片 / 文件 / 用户中断都必须原样透传，否则会把正常回合也判成失败。
 */

import assert from 'node:assert/strict'
import test from 'node:test'

import { requireResponseOutput } from '../lib/continue-retry.js'

function streamOf(chunks) {
  return (async function* () {
    for (const chunk of chunks) yield chunk
  })()
}

async function collect(chunks, signal) {
  const out = []
  for await (const chunk of requireResponseOutput(streamOf(chunks), signal)) out.push(chunk)
  return out
}

test('仅推理 + stop → 改写成 EMPTY_RESPONSE（交给宿主重试）', async () => {
  const out = await collect([
    { type: 'reasoning-delta', text: 'think...' },
    { type: 'finish', reason: { kind: 'stop' } },
  ])
  assert.equal(out.length, 2)
  assert.equal(out[1].reason.kind, 'error')
  assert.equal(out[1].reason.failure.code, 'EMPTY_RESPONSE')
  assert.equal(out[0].type, 'reasoning-delta', '推理块本身要原样保留')
})

test('有正文 → 不改写', async () => {
  const out = await collect([
    { type: 'text-delta', text: '结果如下' },
    { type: 'finish', reason: { kind: 'stop' } },
  ])
  assert.equal(out[1].reason.kind, 'stop')
})

test('只有空白正文 → 仍算没有输出', async () => {
  const out = await collect([
    { type: 'text-delta', text: '   \n' },
    { type: 'finish', reason: { kind: 'stop' } },
  ])
  assert.equal(out[1].reason.kind, 'error')
})

test('工具调用 / 图片 / 文件块都算输出', async () => {
  for (const block of [{ type: 'tool-call' }, { type: 'image' }, { type: 'file' }]) {
    const out = await collect([
      { type: 'block-end', block },
      { type: 'finish', reason: { kind: 'stop' } },
    ])
    assert.equal(out[1].reason.kind, 'stop', `${block.type} 应当算输出`)
  }
  const direct = await collect([
    { type: 'tool-call', name: 'bash' },
    { type: 'finish', reason: { kind: 'stop' } },
  ])
  assert.equal(direct[1].reason.kind, 'stop')
})

test('用户中断 / 非 stop 结束 → 不改写', async () => {
  const aborted = await collect([{ type: 'finish', reason: { kind: 'stop' } }], { aborted: true })
  assert.equal(aborted[0].reason.kind, 'stop')
  const maxTokens = await collect([
    { type: 'reasoning-delta', text: 'x' },
    { type: 'finish', reason: { kind: 'length' } },
  ])
  assert.equal(maxTokens[1].reason.kind, 'length')
})
