import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import {
  assertSafeRelativePath,
  encodeSessionSlug,
  PathContainmentError,
  resolveInsideRoot,
} from '../lib/paths.js';

describe('paths & root containment', () => {
  it('normalizes safe relative paths and rejects escapes', () => {
    assert.equal(assertSafeRelativePath('src\\lib\\index.js'), 'src/lib/index.js');
    assert.equal(assertSafeRelativePath(''), '');
    assert.throws(() => assertSafeRelativePath('../etc/passwd'), PathContainmentError);
    assert.throws(() => assertSafeRelativePath('a/../../b'), PathContainmentError);
    assert.throws(() => assertSafeRelativePath('/abs/path'), PathContainmentError);
    assert.throws(() => assertSafeRelativePath('C:\\Windows\\System32'), PathContainmentError);
    assert.throws(() => assertSafeRelativePath('\\\\server\\share\\x'), PathContainmentError);
    assert.throws(() => assertSafeRelativePath('foo\0bar'), PathContainmentError);
  });

  it('resolves existing and non-existing nested targets inside root', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-mpc-paths-'));
    try {
      const root = path.join(tmp, 'proj');
      await fs.mkdir(path.join(root, 'src'), { recursive: true });
      const res = await resolveInsideRoot(root, 'src/nested/new-file.js', { allowRoot: false });
      assert.equal(res.relPosix, 'src/nested/new-file.js');
      assert.ok(res.absPath.startsWith(res.rootReal));
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('blocks symlinks escaping outside the project root when symlinks are supported', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-mpc-sym-'));
    try {
      const root = path.join(tmp, 'proj');
      const outside = path.join(tmp, 'outside-secret');
      await fs.mkdir(root, { recursive: true });
      await fs.mkdir(outside, { recursive: true });
      await fs.writeFile(path.join(outside, 'secret.txt'), 'nope');
      const linkPath = path.join(root, 'escape-link');
      let linked = false;
      try {
        await fs.symlink(outside, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
        linked = true;
      } catch {
        // Symlink privileges may be restricted on some Windows environments
      }
      if (linked) {
        await assert.rejects(
          () => resolveInsideRoot(root, 'escape-link/secret.txt', { allowRoot: false }),
          PathContainmentError,
        );
      }
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('encodes session directory slugs matching DSH format', () => {
    assert.equal(
      encodeSessionSlug('E:\\Work\\Web Development\\DSH'),
      '--E-Work-Web~0020Development-DSH--',
    );
  });

  it('escapes non-ASCII path characters the same way DSH does', () => {
    assert.equal(
      encodeSessionSlug('C:\\Users\\admin\\DSH-Projects\\鸡兔同框'),
      '--C-Users-admin-DSH-Projects-~9E21~5154~540C~6846--',
    );
  });
});
