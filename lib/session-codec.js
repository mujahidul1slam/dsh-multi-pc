/**
 * DSH v4 session log codec & session_projcache record builder.
 * Handles `.v4.jsonl.zstd` and `.jsonl` logs, canonical CWD-independent hashing,
 * non-destructive Line-0 `header.cwd` rewriting, and DSH v7 projection cache synthesis.
 */
import zlib from 'node:zlib';
import { sha256Buffer } from './crypto.js';
import { toPosixRel } from './paths.js';

/**
 * Return true when Node provides synchronous Zstandard compression/decompression.
 * @returns {boolean}
 */
export function hasZstdSupport() {
  return typeof zlib.zstdDecompressSync === 'function' && typeof zlib.zstdCompressSync === 'function';
}

/**
 * Parse a session sync relative path (`<slug>/<sessionId>/<fileName>`).
 * Returns null for legacy 2-segment files (e.g. `--p1--/s.jsonl`).
 * @param {string} rel
 * @returns {{ slug: string, sessionId: string, fileName: string, matchKey: string } | null}
 */
export function parseSessionSyncRelPath(rel) {
  let clean = toPosixRel(rel);
  if (clean.startsWith('sessions/')) {
    clean = clean.slice('sessions/'.length);
  }
  const parts = clean.split('/').filter(Boolean);
  if (parts.length !== 3) return null;
  const [slug, sessionId, fileName] = parts;
  if (!/^--.+--$/.test(slug) || !sessionId || !fileName) return null;
  return {
    slug,
    sessionId,
    fileName,
    matchKey: `session:${sessionId}/${fileName}`,
  };
}

/**
 * Parse a DSH session log buffer (`.v4.jsonl.zstd` or plain `.jsonl`).
 * Returns null if the buffer is not a valid DSH session log or zstd is unsupported.
 * @param {Buffer} buffer
 * @param {string} [fileName]
 */
export function parseSessionLogBuffer(buffer, fileName = '') {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) return null;
  const isZstd = String(fileName || '').toLowerCase().endsWith('.zstd');

  let text;
  if (isZstd) {
    if (!hasZstdSupport()) return null;
    try {
      text = zlib.zstdDecompressSync(buffer).toString('utf8');
    } catch {
      return null;
    }
  } else {
    text = buffer.toString('utf8');
  }

  const lines = text.split('\n').map(l => l.replace(/\r$/, ''));
  while (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  if (lines.length === 0) return null;

  let header;
  try {
    header = JSON.parse(lines[0]);
  } catch {
    return null;
  }
  if (!header || header.type !== 'session' || typeof header.id !== 'string' || !header.id) {
    return null;
  }

  const rawEventLines = lines.slice(1).filter(l => l.length > 0);
  let lastSeq = -1;
  let lastTitleEvent = null;
  let hasTurn = false;
  let lastPromptAt = null;

  for (const line of rawEventLines) {
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      // Ignore torn tail line gracefully
      continue;
    }
    if (!ev || typeof ev !== 'object') continue;
    if (typeof ev.seq === 'number' && Number.isFinite(ev.seq) && ev.seq > lastSeq) {
      lastSeq = ev.seq;
    }
    if (ev.type === 'turn/start') {
      hasTurn = true;
    } else if (ev.type === 'session/title' && typeof ev.data?.title === 'string') {
      lastTitleEvent = ev;
    } else if (
      ev.type === 'user/message'
      && ev.data?.source?.kind === 'user'
      && typeof ev.time === 'number'
      && Number.isFinite(ev.time)
    ) {
      lastPromptAt = ev.time;
    }
  }

  const canonicalHeader = {
    version: header.version,
    id: header.id,
    createdAt: header.createdAt,
    parentSession: header.parentSession,
    isSeeded: header.isSeeded,
    origin: header.origin,
    delegationDepth: header.delegationDepth,
    agentPreset: header.agentPreset,
  };
  const canonicalText = `${JSON.stringify(canonicalHeader)}\n${rawEventLines.join('\n')}`;
  const contentSha256 = sha256Buffer(Buffer.from(canonicalText, 'utf8'));

  return {
    isZstd,
    header,
    rawHeaderLine: lines[0],
    rawEventLines,
    eventCount: rawEventLines.length,
    lastSeq,
    lastTitleEvent,
    blank: !hasTurn,
    lastPromptAt,
    contentSha256,
  };
}

/**
 * Rewrite only Line 0 (`header.cwd`) of a DSH session log, leaving event lines 1..N untouched.
 * @param {Buffer} buffer
 * @param {string} fileName
 * @param {string} nextCwd
 * @returns {{ buffer: Buffer, changed: boolean, parsed: ReturnType<typeof parseSessionLogBuffer> }}
 */
export function rewriteSessionHeaderCwd(buffer, fileName, nextCwd) {
  const parsed = parseSessionLogBuffer(buffer, fileName);
  if (!parsed) {
    return { buffer, changed: false, parsed: null };
  }
  if (parsed.header.cwd === nextCwd) {
    return { buffer, changed: false, parsed };
  }
  if (parsed.isZstd && !hasZstdSupport()) {
    return { buffer, changed: false, parsed };
  }

  const nextHeader = { ...parsed.header, cwd: nextCwd };
  const allLines = [JSON.stringify(nextHeader), ...parsed.rawEventLines];
  const nextText = `${allLines.join('\n')}\n`;
  const nextBuf = parsed.isZstd
    ? encodeZstdSessionFrames(nextText)
    : Buffer.from(nextText, 'utf8');

  return {
    buffer: nextBuf,
    changed: true,
    parsed: {
      ...parsed,
      header: nextHeader,
      rawHeaderLine: allLines[0],
    },
  };
}

/**
 * Return true iff `longerLines` is a strict append-only extension of `shorterLines`.
 * @param {string[]} shorterLines
 * @param {string[]} longerLines
 * @returns {boolean}
 */
export function isEventPrefix(shorterLines, longerLines) {
  if (!Array.isArray(shorterLines) || !Array.isArray(longerLines)) return false;
  if (longerLines.length <= shorterLines.length) return false;
  for (let i = 0; i < shorterLines.length; i++) {
    if (shorterLines[i] !== longerLines[i]) return false;
  }
  return true;
}

/**
 * Build a DSH v7 `session_projcache` record matching DSH's cold-read title/workspace schema.
 * @param {NonNullable<ReturnType<typeof parseSessionLogBuffer>>} parsed
 * @param {string} targetCwd
 */
export function buildSessionProjCacheRecord(parsed, targetCwd) {
  const seq = Math.max(0, Number.isFinite(parsed.lastSeq) ? parsed.lastSeq : 0);
  const titleEv = parsed.lastTitleEvent;
  const titleVal = titleEv && typeof titleEv.data?.title === 'string' ? titleEv.data.title : null;
  const titleSnapshotVal = titleEv
    ? {
        title: titleEv.data.title,
        messageSeqs: Array.isArray(titleEv.data.messageSeqs) ? titleEv.data.messageSeqs : [],
        source: titleEv.data.source || { kind: 'fallback' },
        eventSeq: titleEv.seq,
        updatedAt: titleEv.time,
      }
    : null;

  const record = {
    identity: {
      formatVersion: parsed.header.version ?? 4,
      createdAt: parsed.header.createdAt,
      cwd: targetCwd,
      isSeeded: Boolean(parsed.header.isSeeded),
      inheritedEventCount: 0,
    },
    rows: {
      title: { ver: 1, seq, val: titleVal },
      titleSnapshot: { ver: 1, seq, val: titleSnapshotVal },
      sessionListMetadata: {
        ver: 1,
        seq,
        val: {
          blank: Boolean(parsed.blank),
          lastPromptAt: parsed.lastPromptAt ?? null,
        },
      },
      workingDirectory: { ver: 3, seq, val: targetCwd },
      workingDirectoryHost: { ver: 1, seq, val: null },
    },
  };

  return { version: 7, record };
}

export const PORTABLE_DEFAULT_WORKSPACE_TOKEN = 'workspace:default';

/**
 * Convert a workspace ID into a portable CWD token (`workspace:<id>` or `workspace:default`).
 * @param {string} workspaceId
 * @param {boolean} [isDefault]
 * @returns {string}
 */
export function toPortableWorkspaceCwd(workspaceId, isDefault = false) {
  if (isDefault || !workspaceId || !String(workspaceId).trim()) {
    return PORTABLE_DEFAULT_WORKSPACE_TOKEN;
  }
  return `workspace:${String(workspaceId).trim()}`;
}

/**
 * Parse a portable CWD token (`workspace:<id>` or `workspace:default`).
 * @param {string} cwd
 * @returns {{ isPortable: boolean, isDefault: boolean, workspaceId: string }}
 */
export function parsePortableWorkspaceCwd(cwd) {
  const raw = String(cwd || '').trim();
  if (raw === PORTABLE_DEFAULT_WORKSPACE_TOKEN) {
    return { isPortable: true, isDefault: true, workspaceId: '' };
  }
  if (raw.startsWith('workspace:')) {
    const id = raw.slice('workspace:'.length).trim();
    return { isPortable: true, isDefault: id === '' || id === 'default', workspaceId: id === 'default' ? '' : id };
  }
  return { isPortable: false, isDefault: false, workspaceId: '' };
}

/**
 * Compress a v4 JSONL text as a concatenated-frame Zstandard log. DSH's
 * metadata-only listing reads the first frame as the header record, so the
 * header must stay in its own frame; event rows follow as separate frames.
 */
function encodeZstdSessionFrames(text) {
  const opts = { params: { [zlib.constants.ZSTD_c_checksumFlag]: 1 } };
  const allLines = String(text).split('\n');
  if (allLines.length && allLines[allLines.length - 1] === '') allLines.pop();
  if (allLines.length === 0) return Buffer.alloc(0);
  const frames = [zlib.zstdCompressSync(Buffer.from(allLines[0] + '\n', 'utf8'), opts)];
  let batch = [];
  let chars = 0;
  for (let i = 1; i < allLines.length; i++) {
    const line = allLines[i] + '\n';
    batch.push(line);
    chars += line.length;
    if (chars > 4 * 1024 * 1024) {
      frames.push(zlib.zstdCompressSync(Buffer.from(batch.join(''), 'utf8'), opts));
      batch = [];
      chars = 0;
    }
  }
  if (batch.length) frames.push(zlib.zstdCompressSync(Buffer.from(batch.join(''), 'utf8'), opts));
  return Buffer.concat(frames);
}

/**
 * Decompress (if `.zstd`) and normalize Line-0 `header.cwd` to a portable token in UTF-8 `.v4.jsonl`.
 * @param {Buffer} buffer
 * @param {string} fileName
 * @param {{ portableCwd?: string }} [opts]
 */
export function exportSessionToPortableJsonl(buffer, fileName = 'session.v4.jsonl.zstd', opts = {}) {
  const parsed = parseSessionLogBuffer(buffer, fileName);
  if (!parsed) return null;
  const portableCwd = opts.portableCwd || PORTABLE_DEFAULT_WORKSPACE_TOKEN;
  const nextHeader = { ...parsed.header, cwd: portableCwd };
  const allLines = [JSON.stringify(nextHeader), ...parsed.rawEventLines];
  const text = `${allLines.join('\n')}\n`;
  return {
    text,
    buffer: Buffer.from(text, 'utf8'),
    parsed: {
      ...parsed,
      isZstd: false,
      header: nextHeader,
      rawHeaderLine: allLines[0],
    },
    sessionId: parsed.header.id,
    contentSha256: parsed.contentSha256,
  };
}

/**
 * Hydrate a portable plain-text `.v4.jsonl` session to a local workspace `targetCwd`
 * and recompress to `.v4.jsonl.zstd` when supported.
 * @param {Buffer|string} jsonlInput
 * @param {{ targetCwd: string, compressZstd?: boolean, sourceFileName?: string }} opts
 */
export function importSessionFromPortableJsonl(jsonlInput, opts) {
  const rawBuf = Buffer.isBuffer(jsonlInput) ? jsonlInput : Buffer.from(String(jsonlInput || ''), 'utf8');
  const sourceFileName = opts?.sourceFileName || 'session.v4.jsonl';
  const parsed = parseSessionLogBuffer(rawBuf, sourceFileName);
  if (!parsed) return null;

  const targetCwd = String(opts?.targetCwd || '').trim() || parsed.header.cwd;
  const nextHeader = { ...parsed.header, cwd: targetCwd };
  const allLines = [JSON.stringify(nextHeader), ...parsed.rawEventLines];
  const text = `${allLines.join('\n')}\n`;
  const useZstd = (opts?.compressZstd ?? hasZstdSupport()) && hasZstdSupport();
  const outBuf = useZstd
    ? encodeZstdSessionFrames(text)
    : Buffer.from(text, 'utf8');
  const fileName = useZstd ? 'session.v4.jsonl.zstd' : 'session.v4.jsonl';
  const nextParsed = {
    ...parsed,
    isZstd: useZstd,
    header: nextHeader,
    rawHeaderLine: allLines[0],
  };

  return {
    buffer: outBuf,
    fileName,
    parsed: nextParsed,
    projCacheRecord: buildSessionProjCacheRecord(nextParsed, targetCwd),
  };
}

/**
 * Create a forked sibling session when two PCs appended divergent turns offline.
 * @param {Buffer|string} jsonlInput
 * @param {{ deviceTag?: string, timestamp?: string, targetCwd: string, compressZstd?: boolean, sourceFileName?: string }} opts
 */
export function createConflictForkSession(jsonlInput, opts) {
  const rawBuf = Buffer.isBuffer(jsonlInput) ? jsonlInput : Buffer.from(String(jsonlInput || ''), 'utf8');
  const sourceFileName = opts?.sourceFileName || 'session.v4.jsonl';
  const parsed = parseSessionLogBuffer(rawBuf, sourceFileName);
  if (!parsed) return null;

  const originalSessionId = parsed.header.id;
  const cleanTag = String(opts?.deviceTag || 'remote')
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 24) || 'remote';
  const stamp = String(opts?.timestamp || new Date().toISOString())
    .replace(/[:.]/g, '-')
    .replace(/[^0-9A-Za-zT-]+/g, '')
    .slice(0, 19);
  const forkedSessionId = `${originalSessionId}-conflict-${cleanTag}-${stamp}`;
  const targetCwd = String(opts?.targetCwd || '').trim() || parsed.header.cwd;

  const nextHeader = {
    ...parsed.header,
    id: forkedSessionId,
    cwd: targetCwd,
  };
  const allLines = [JSON.stringify(nextHeader), ...parsed.rawEventLines];
  const text = `${allLines.join('\n')}\n`;
  const useZstd = (opts?.compressZstd ?? hasZstdSupport()) && hasZstdSupport();
  const outBuf = useZstd
    ? encodeZstdSessionFrames(text)
    : Buffer.from(text, 'utf8');
  const fileName = useZstd ? 'session.v4.jsonl.zstd' : 'session.v4.jsonl';
  const nextParsed = {
    ...parsed,
    isZstd: useZstd,
    header: nextHeader,
    rawHeaderLine: allLines[0],
  };

  return {
    forkedSessionId,
    originalSessionId,
    buffer: outBuf,
    fileName,
    parsed: nextParsed,
    projCacheRecord: buildSessionProjCacheRecord(nextParsed, targetCwd),
  };
}

/**
 * Compare local and remote parsed session logs to decide fast-forward vs conflict fork.
 * @param {NonNullable<ReturnType<typeof parseSessionLogBuffer>>} localParsed
 * @param {NonNullable<ReturnType<typeof parseSessionLogBuffer>>} remoteParsed
 * @returns {'identical' | 'remote-ahead' | 'local-ahead' | 'diverged'}
 */
export function compareSessionLogs(localParsed, remoteParsed) {
  const localLines = localParsed?.rawEventLines || [];
  const remoteLines = remoteParsed?.rawEventLines || [];
  if (
    localLines.length === remoteLines.length
    && localLines.every((line, idx) => line === remoteLines[idx])
  ) {
    return 'identical';
  }
  if (isEventPrefix(localLines, remoteLines)) {
    return 'remote-ahead';
  }
  if (isEventPrefix(remoteLines, localLines)) {
    return 'local-ahead';
  }
  return 'diverged';
}
