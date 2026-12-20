/**
 * Cross-platform path resolution, DSH directory helpers, and strict root containment.
 */
import os from 'node:os';
import path from 'node:path';
import { promises as fs } from 'node:fs';

export class PathContainmentError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   */
  constructor(message, code = 'E_PATH_ESCAPE') {
    super(message);
    this.name = 'PathContainmentError';
    this.code = code;
  }
}

/**
 * Resolve the DSH home directory.
 * @param {string} [explicitHome]
 * @returns {string}
 */
export function resolveDshHome(explicitHome) {
  if (typeof explicitHome === 'string' && explicitHome.trim() !== '') {
    return path.resolve(explicitHome.trim());
  }
  if (typeof process.env.DSH_HOME === 'string' && process.env.DSH_HOME.trim() !== '') {
    return path.resolve(process.env.DSH_HOME.trim());
  }
  return path.join(os.homedir(), '.dsh');
}

/**
 * Resolve the active DSH profile name (defaults to 'desktop').
 * @param {string} [explicitProfile]
 * @returns {string}
 */
export function resolveProfileName(explicitProfile) {
  if (typeof explicitProfile === 'string' && explicitProfile.trim() !== '') {
    return explicitProfile.trim();
  }
  if (typeof process.env.DSH_PROFILE === 'string' && process.env.DSH_PROFILE.trim() !== '') {
    return process.env.DSH_PROFILE.trim();
  }
  const idx = process.argv.indexOf('--profile');
  if (idx !== -1 && typeof process.argv[idx + 1] === 'string' && process.argv[idx + 1].trim() !== '') {
    return process.argv[idx + 1].trim();
  }
  return 'desktop';
}

/**
 * @param {string} dshHome
 * @param {string} [profileName]
 * @returns {string}
 */
export function resolveProfileDir(dshHome, profileName = 'desktop') {
  return path.join(resolveDshHome(dshHome), 'profiles', profileName);
}

/**
 * @param {string} dshHome
 * @returns {string}
 */
export function resolveMultiPcDir(dshHome) {
  return path.join(resolveDshHome(dshHome), 'multi-pc');
}

/**
 * @param {string} dshHome
 * @returns {string}
 */
export function resolveCloudSyncDir(dshHome) {
  return path.join(resolveDshHome(dshHome), 'cloud-sync');
}

/**
 * Convert any path into clean POSIX forward-slash format without leading/trailing slashes.
 * @param {string} input
 * @returns {string}
 */
export function toPosixRel(input) {
  if (!input || input === '.') return '';
  const replaced = String(input).replace(/\\/g, '/').replace(/\/+/g, '/');
  return replaced.replace(/^\/+/, '').replace(/\/+$/, '');
}

/**
 * Validate and normalize a wire-level relative path (always POSIX separators).
 * Rejects traversal ('..'), NUL bytes, Windows drive letters, UNC paths, and absolute paths.
 * @param {string} relPath
 * @param {{ allowEmpty?: boolean }} [opts]
 * @returns {string}
 */
export function assertSafeRelativePath(relPath, { allowEmpty = true } = {}) {
  if (typeof relPath !== 'string') {
    throw new PathContainmentError('Relative path must be a string', 'E_INVALID_PATH');
  }
  if (relPath.includes('\0')) {
    throw new PathContainmentError('Path contains NUL byte', 'E_INVALID_PATH');
  }
  const raw = relPath.trim();
  if (raw === '' || raw === '.') {
    if (!allowEmpty) throw new PathContainmentError('Relative path must not be empty', 'E_INVALID_PATH');
    return '';
  }
  if (raw.startsWith('/') || raw.startsWith('\\') || /^[a-zA-Z]:/.test(raw)) {
    throw new PathContainmentError(`Absolute or drive-prefixed path rejected: ${raw}`, 'E_PATH_ESCAPE');
  }
  const parts = raw.replace(/\\/g, '/').split('/');
  const clean = [];
  for (const part of parts) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      throw new PathContainmentError(`Parent traversal '..' rejected: ${raw}`, 'E_PATH_ESCAPE');
    }
    clean.push(part);
  }
  if (clean.length === 0 && !allowEmpty) {
    throw new PathContainmentError('Relative path must not be empty', 'E_INVALID_PATH');
  }
  return clean.join('/');
}

/**
 * Compare whether candidatePath is strictly inside or equal to rootPath.
 * Case-insensitive on Windows/macOS where appropriate via realpath canonicalization.
 * @param {string} rootReal
 * @param {string} targetReal
 * @returns {boolean}
 */
function isPathInside(rootReal, targetReal) {
  const normRoot = process.platform === 'win32' ? rootReal.toLowerCase() : rootReal;
  const normTarget = process.platform === 'win32' ? targetReal.toLowerCase() : targetReal;
  if (normTarget === normRoot) return true;
  const prefix = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep;
  return normTarget.startsWith(prefix);
}

/**
 * Resolve the deepest existing ancestor through fs.realpath, restoring missing suffix segments.
 * Prevents symlinks from escaping the root even when the leaf does not exist yet.
 * @param {string} targetPath
 * @returns {Promise<string>}
 */
export async function canonicalizeWithMissingSuffix(targetPath) {
  let current = path.resolve(targetPath);
  const missing = [];
  while (true) {
    try {
      const real = await fs.realpath(current);
      if (missing.length > 0) {
        const st = await fs.stat(real);
        if (!st.isDirectory()) {
          throw new PathContainmentError(`Ancestor is not a directory: ${real}`, 'E_NOT_DIR');
        }
      }
      return missing.length > 0 ? path.join(real, ...missing.reverse()) : real;
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        const parent = path.dirname(current);
        if (parent === current) {
          throw new PathContainmentError(`Cannot resolve root ancestor for: ${targetPath}`, 'E_PATH_ESCAPE');
        }
        missing.push(path.basename(current));
        current = parent;
        continue;
      }
      throw err;
    }
  }
}

/**
 * Resolve a relative path strictly inside a project root directory.
 * Checks traversal, absolute paths, and symlink escapes.
 * @param {string} rootDir
 * @param {string} relPath
 * @param {{ allowRoot?: boolean }} [opts]
 * @returns {Promise<{ absPath: string, relPosix: string, rootReal: string }>}
 */
export async function resolveInsideRoot(rootDir, relPath = '', { allowRoot = true } = {}) {
  const relPosix = assertSafeRelativePath(relPath, { allowEmpty: allowRoot });
  const rootReal = await fs.realpath(path.resolve(rootDir));
  if (relPosix === '') {
    return { absPath: rootReal, relPosix: '', rootReal };
  }
  const candidate = path.resolve(rootReal, ...relPosix.split('/'));
  const resolved = await canonicalizeWithMissingSuffix(candidate);
  if (!isPathInside(rootReal, resolved)) {
    throw new PathContainmentError(`Path escapes project root via symlink or traversal: ${relPath}`, 'E_PATH_ESCAPE');
  }
  return { absPath: resolved, relPosix, rootReal };
}

/**
 * Encode a filesystem project path into DSH's `--<segment>--` session directory name.
 * Matches observed DSH format (spaces as `~0020`, separators as `-`, drive colon stripped).
 * @param {string} projectPath
 * @returns {string}
 */
export function encodeSessionSlug(projectPath) {
  const normalized = String(projectPath).trim().replace(/[\\/]+$/, '');
  const withoutDriveColon = normalized.replace(/^([a-zA-Z]):/, '$1');
  const encoded = withoutDriveColon
    .replace(/~/g, '~007e')
    .replace(/ /g, '~0020')
    .replace(/[^\x00-\x7F]/g, ch => '~' + ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0'))
    .replace(/[\\/]+/g, '-')
    .replace(/^-+/, '');
  return `--${encoded}--`;
}

/**
 * Write a file atomically using a unique temporary sibling and rename.
 * @param {string} targetPath
 * @param {string|Buffer} data
 * @param {{ mode?: number }} [opts]
 */
export async function writeFileAtomic(targetPath, data, opts = {}) {
  await fs.mkdir(path.dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  await fs.writeFile(tmpPath, data, opts.mode !== undefined ? { mode: opts.mode } : undefined);
  await fs.rename(tmpPath, targetPath);
}

/**
 * Make a URL-safe slug identifier from a display label.
 * @param {string} name
 * @returns {string}
 */
export function slugifyId(name) {
  const base = String(name || 'project')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return base || 'project';
}

/**
 * Normalize a local or remote filesystem path into a canonical key for cross-OS matching.
 * Converts backslashes to forward slashes, trims trailing slashes (preserving `/` and `c:/`),
 * and lowercases Windows drive-letter paths (`^[a-z]:/`).
 * @param {string} input
 * @returns {string}
 */
export function normalizeRemotePathKey(input) {
  const raw = String(input || '').trim();
  if (!raw) return '';
  const isUnc = raw.startsWith('\\\\') || raw.startsWith('//');
  let s = raw.replace(/\\/g, '/').replace(/\/+/g, '/');
  if (isUnc && !s.startsWith('//')) {
    s = '/' + s;
  }
  if (/^[a-zA-Z]:$/.test(s)) {
    s = `${s}/`;
  }
  if (s.length > 1 && !/^[a-zA-Z]:\/$/.test(s)) {
    s = s.replace(/\/+$/, '');
  }
  if (/^[a-zA-Z]:(?:\/|$)/.test(s)) {
    return s.toLowerCase();
  }
  return s;
}

/**
 * Extract the final path segment from either a Windows or POSIX path on any OS.
 * @param {string} input
 * @returns {string}
 */
export function remotePathBasename(input) {
  const parts = String(input || '').trim().split(/[\\/]+/).filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : '';
}

/**
 * Return true if a path refers to DSH's standard default-workspace folder.
 * @param {string} input
 * @returns {boolean}
 */
export function isDefaultWorkspacePath(input) {
  return normalizeRemotePathKey(input).toLowerCase().endsWith('/deepseek-harness/default-workspace');
}

/**
 * Return true if `input` is a valid absolute path for `platform`.
 * Prevents foreign-OS paths (like `/Users/x` on Windows or `E:\x` on POSIX) from
 * being treated as native local filesystem paths.
 * @param {string} input
 * @param {string} [platform]
 * @returns {boolean}
 */
export function isCompatibleLocalAbsPath(input, platform = process.platform) {
  const s = String(input || '').trim();
  if (!s) return false;
  if (platform === 'win32') {
    return /^[a-zA-Z]:[\\/]/.test(s) || /^\\\\[^\\]+\\[^\\]+/.test(s);
  }
  return s.startsWith('/') && !/^[a-zA-Z]:/.test(s);
}

/**
 * Check whether `candidatePath` is located inside (or equal to) `parentDir` without requiring realpath.
 * @param {string} parentDir
 * @param {string} candidatePath
 * @param {string} [platform]
 * @returns {boolean}
 */
export function isPathUnderDir(parentDir, candidatePath, platform = process.platform) {
  if (!parentDir || !candidatePath) return false;
  if (platform !== 'win32' && /^[a-zA-Z]:/.test(String(candidatePath).trim())) return false;
  if (platform === 'win32' && !isCompatibleLocalAbsPath(candidatePath, platform)) return false;
  const resolvedParent = path.resolve(String(parentDir));
  const resolvedCandidate = path.resolve(String(candidatePath));
  const normParent = platform === 'win32' ? resolvedParent.toLowerCase() : resolvedParent;
  const normCandidate = platform === 'win32' ? resolvedCandidate.toLowerCase() : resolvedCandidate;
  if (normCandidate === normParent) return true;
  const prefix = normParent.endsWith(path.sep) ? normParent : normParent + path.sep;
  return normCandidate.startsWith(prefix);
}

/**
 * Sanitize a string into a safe single directory name segment across Windows, macOS, and Linux.
 * @param {string} name
 * @param {string} [fallback]
 * @returns {string}
 */
export function sanitizeDirSegment(name, fallback = 'workspace') {
  let clean = String(name || '')
    .replace(/[<>:"/\\|?*\x00-\x1f]+/g, '-')
    .replace(/\s+/g, ' ')
    .replace(/^[.\s-]+|[.\s-]+$/g, '')
    .slice(0, 64)
    .replace(/^[.\s-]+|[.\s-]+$/g, '');
  if (!clean || clean === '.' || clean === '..' || /^(con|prn|aux|nul|com\d|lpt\d)$/i.test(clean)) {
    return fallback;
  }
  return clean;
}
