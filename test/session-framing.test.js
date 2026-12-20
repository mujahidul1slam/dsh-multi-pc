import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { importSessionFromPortableJsonl, rewriteSessionHeaderCwd } from '../lib/session-codec.js';

const ZSTD_MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);

/** Split a concatenated Zstandard stream into frames and return its plaintext. */
function decodeConcatenated(buf) {
  const starts = [];
  let from = 0;
  for (;;) {
    const at = buf.indexOf(ZSTD_MAGIC, from);
    if (at < 0) break;
    starts.push(at);
    from = at + ZSTD_MAGIC.length;
  }
  assert.ok(starts.length >= 2, 'writer must emit multiple zstd frames');
  const text = Buffer.concat(starts.map((start, index) =>
    zlib.zstdDecompressSync(buf.subarray(start, starts[index + 1] ?? buf.length)))).toString('utf8');
  return { starts, text };
}

const header = {
  type: 'session', version: 4, id: 'session-framing-test', createdAt: 1,
  cwd: 'C:\\Users\\alice\\项目', isSeeded: false, delegationDepth: 0, agentPreset: 'standard',
};
const events = [
  { type: 'permission/preset', seq: 0, time: 1, data: { preset: 'workspace-write' } },
  { type: 'turn/start', seq: 1, time: 2, data: { turn: 1 } },
  { type: 'turn/end', seq: 2, time: 3, data: { turn: 1, reason: { kind: 'completed' } } },
];
const portable = Buffer.from(
  `${[JSON.stringify(header), ...events.map((event) => JSON.stringify(event))].join('\n')}\n`,
  'utf8',
);

describe('v4 session zstd framing', () => {
  it('imports header in its own first frame and keeps every event readable', () => {
    const imported = importSessionFromPortableJsonl(portable, { targetCwd: 'C:\\Users\\bob\\项目' });
    assert.ok(imported);
    assert.equal(imported.fileName, 'session.v4.jsonl.zstd');

    const { starts, text } = decodeConcatenated(imported.buffer);
    // DSH's JSONL lister calls assertZstdHeaderFrame: first frame must be exactly one line.
    const firstFrame = zlib.zstdDecompressSync(imported.buffer.subarray(starts[0], starts[1])).toString('utf8');
    assert.equal(firstFrame, `${JSON.stringify({ ...header, cwd: 'C:\\Users\\bob\\项目' })}\n`);
    assert.equal(firstFrame.split('\n').length, 2);
    assert.equal(text.trimEnd().split('\n').length, 1 + events.length);
    assert.equal(JSON.parse(text.split('\n')[0]).cwd, 'C:\\Users\\bob\\项目');
  });

  it('keeps header-frame isolation when rewriting header.cwd', () => {
    const imported = importSessionFromPortableJsonl(portable, { targetCwd: 'C:\\Users\\bob\\项目' });
    const rewritten = rewriteSessionHeaderCwd(imported.buffer, imported.fileName, 'C:\\Users\\carol\\项目');
    assert.ok(rewritten.changed);
    const { starts, text } = decodeConcatenated(rewritten.buffer);
    const firstFrame = zlib.zstdDecompressSync(rewritten.buffer.subarray(starts[0], starts[1])).toString('utf8');
    assert.equal(firstFrame, `${JSON.stringify({ ...header, cwd: 'C:\\Users\\carol\\项目' })}\n`);
    assert.equal(text.trimEnd().split('\n').length, 1 + events.length);
  });
});
