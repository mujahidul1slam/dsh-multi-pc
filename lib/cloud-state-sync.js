/**
 * DSH Client State Cloud Sync ("Chrome Sync" Engine).
 *
 * Syncs DSH client state via a private GitHub repo (`dsh-sync-state`, branch `main`)
 * using a local shadow Git repo at `<DSH_HOME>/cloud-sync/state-repo/`:
 * - Models, providers & plugin settings (`cordis.patch.yml`, `desktop-*.json`, `storages/*`)
 * - Plugins & portable `.tgz` tarballs (<= 25 MB, never `node_modules/` or `pnpm-lock.yaml`)
 * - Decompressed UTF-8 `.v4.jsonl` sessions with `workspace:<id>` CWD tokens, append fast-forward & conflict forks
 * - Canonical workspaces (`workspaces/workspaces.json`)
 * - Skills (`~/.dsh/skills/**`)
 * - Declarative toolchain & opt-in dotfiles (`environment/`)
 * - Zero-Knowledge AES-256-GCM Encrypted Vault (`vault/`)
 */
import crypto from 'node:crypto';
import fsSync from 'node:fs';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256Buffer, sha256File } from './crypto.js';
import {
  checkoutOrCreateBranch,
  commitAndPush,
  ensureShadowRepo,
  fetchBranch,
  inspectGitWorkspace,
  runGit,
  runGitOrThrow,
} from './git-runner.js';
import {
  assertSafeRelativePath,
  encodeSessionSlug,
  isCompatibleLocalAbsPath,
  isDefaultWorkspacePath,
  normalizeRemotePathKey,
  resolveCloudSyncDir,
  resolveProfileDir,
  toPosixRel,
  writeFileAtomic,
} from './paths.js';
import {
  PORTABLE_DEFAULT_WORKSPACE_TOKEN,
  buildSessionProjCacheRecord,
  compareSessionLogs,
  createConflictForkSession,
  exportSessionToPortableJsonl,
  importSessionFromPortableJsonl,
  parsePortableWorkspaceCwd,
  parseSessionLogBuffer,
  toPortableWorkspaceCwd,
} from './session-codec.js';
import {
  CLOUD_SETTINGS_ROOT_FILES,
  backupFileToDir,
  exportPortableCredentialsYaml,
  exportPortableProfilePackageJson,
  formatConflictRelPath,
  installProfilePlugins as installProfilePluginsHelper,
  isCloudExcludedName,
  isCloudExcludedStorageRel,
  isExcludedAgyAccountFile,
  isRegularFile,
  listBackupsInDir,
  mergeCordisPatchText,
  mergeCredentialsYaml,
  mergePnpmWorkspaceYaml,
  mergePortablePackageJson,
  restoreBackupFromDir,
  walkCategoryFiles,
} from './sync-helpers.js';

export const CLOUD_STATE_CATEGORIES = [
  'settings',
  'plugins',
  'sessions',
  'workspaces',
  'skills',
  'toolchain',
  'vault',
];

function stripConflictSuffix(relPosix) {
  return /\.conflict-[^/]+$/i.test(relPosix);
}

async function listShadowRepoFiles(repoDir) {
  const map = new Map(); // relPosix -> { absPath, size, sha256 }
  const walk = async (dir) => {
    let dirents;
    try {
      dirents = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const d of dirents) {
      if (d.name === '.git') continue;
      const abs = path.join(dir, d.name);
      if (d.isSymbolicLink()) continue;
      if (d.isDirectory()) {
        await walk(abs);
      } else if (d.isFile()) {
        const rel = toPosixRel(path.relative(repoDir, abs));
        const st = await fs.stat(abs);
        map.set(rel, {
          rel,
          absPath: abs,
          size: st.size,
          sha256: await sha256File(abs),
        });
      }
    }
  };
  await walk(repoDir);
  return map;
}

export class CloudStateSync {
  /**
   * @param {{
   *   configStore: import('./config-store.js').ConfigStore,
   *   identity: { deviceId: string, fingerprint?: string },
   *   githubAuth: import('./github-auth.js').GitHubAuthManager,
   *   githubApi: import('./github-api.js').GitHubApiClient,
   *   vaultManager: import('./vault-crypto.js').VaultManager,
   *   envBootstrap?: any,
   *   remoteUrlOverride?: string,
   *   logger?: any,
   * }} opts
   */
  constructor(opts) {
    this.configStore = opts.configStore;
    this.identity = opts.identity;
    this.githubAuth = opts.githubAuth;
    this.githubApi = opts.githubApi;
    this.vaultManager = opts.vaultManager;
    this.envBootstrap = opts.envBootstrap || null;
    this.remoteUrlOverride = opts.remoteUrlOverride || '';
    this.logger = opts.logger;

    this.dshHome = this.configStore.dshHome;
    this.profile = this.configStore.profile;
    this.cloudSyncDir = resolveCloudSyncDir(this.dshHome);
    this.stateRepoDir = path.join(this.cloudSyncDir, 'state-repo');
    this.metaPath = path.join(this.cloudSyncDir, 'state-sync-meta.json');
    this.backupsRoot = path.join(this.cloudSyncDir, 'backups');
    this.syncedPluginsDir = path.join(this.cloudSyncDir, 'synced-plugins');
    this.pendingBundlesPath = path.join(this.cloudSyncDir, 'pending-bundles.json');
    this.remoteToolchainPath = path.join(this.cloudSyncDir, 'remote-toolchain.json');
    this.localToolchainPath = path.join(this.cloudSyncDir, 'local-toolchain.json');

    this.hostServices = {
      workspaceRegistry: null,
      storageDomain: null,
      workingDirectory: null,
      sessions: null,
      configEditor: null,
      credentials: null,
    };

    this.meta = {
      version: 1,
      lastSyncAt: null,
      lastSyncSha: null,
      baseHashes: {},
      cloudWorkspaces: {},
      oauthReauthWarnings: [],
      conflicts: [],
      restartRequired: false,
      restartReasons: [],
    };

    this.status = {
      state: 'idle',
      lastSyncAt: null,
      lastSyncSha: null,
      lastError: null,
      restartRequired: false,
      restartReasons: [],
      vaultNeedsUnlock: false,
      oauthReauthWarnings: [],
      conflicts: [],
      cloudWorkspaces: {},
      lastReport: null,
    };

    this.statusListeners = new Set();
    this.progressListeners = new Set();
    this.syncQueue = Promise.resolve();
    this.debounceTimer = null;
    this.pollTimer = null;
    this.settingsWatchers = [];
    this.pendingCategories = new Set();
    this.ensuredRepoOwner = '';
    this.disposed = false;
  }

  attachHostServices(services = {}) {
    for (const k of Object.keys(this.hostServices)) {
      if (services[k] !== undefined && services[k] !== null) {
        this.hostServices[k] = services[k];
      }
    }
  }

  onStatus(fn) {
    this.statusListeners.add(fn);
    return () => this.statusListeners.delete(fn);
  }

  onProgress(fn) {
    this.progressListeners.add(fn);
    return () => this.progressListeners.delete(fn);
  }

  #emitStatus() {
    const snap = this.getStatus();
    for (const fn of this.statusListeners) {
      try {
        fn(snap);
      } catch {
        // ignore listener error
      }
    }
  }

  #emitProgress(evt) {
    for (const fn of this.progressListeners) {
      try {
        fn(evt);
      } catch {
        // ignore
      }
    }
  }

  getStatus() {
    return {
      ...this.status,
      restartReasons: [...this.status.restartReasons],
      oauthReauthWarnings: [...this.status.oauthReauthWarnings],
      conflicts: [...this.status.conflicts],
      cloudWorkspaces: { ...this.status.cloudWorkspaces },
    };
  }

  async load() {
    await fs.mkdir(this.cloudSyncDir, { recursive: true });
    try {
      const raw = await fs.readFile(this.metaPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        this.meta = {
          version: 1,
          lastSyncAt: parsed.lastSyncAt || null,
          lastSyncSha: parsed.lastSyncSha || null,
          baseHashes: parsed.baseHashes && typeof parsed.baseHashes === 'object' ? parsed.baseHashes : {},
          cloudWorkspaces: parsed.cloudWorkspaces && typeof parsed.cloudWorkspaces === 'object' ? parsed.cloudWorkspaces : {},
          oauthReauthWarnings: Array.isArray(parsed.oauthReauthWarnings) ? parsed.oauthReauthWarnings : [],
          conflicts: Array.isArray(parsed.conflicts) ? parsed.conflicts : [],
          restartRequired: Boolean(parsed.restartRequired),
          restartReasons: Array.isArray(parsed.restartReasons) ? parsed.restartReasons : [],
        };
      }
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        this.logger?.warn?.(`[dsh-multi-pc] Failed to read state-sync-meta.json: ${err?.message || err}`);
      }
    }
    this.status.lastSyncAt = this.meta.lastSyncAt;
    this.status.lastSyncSha = this.meta.lastSyncSha;
    this.status.cloudWorkspaces = { ...this.meta.cloudWorkspaces };
    this.status.oauthReauthWarnings = [...this.meta.oauthReauthWarnings];
    this.status.conflicts = [...this.meta.conflicts];
    this.status.restartRequired = this.meta.restartRequired;
    this.status.restartReasons = [...this.meta.restartReasons];
    return this.getStatus();
  }

  async #saveMeta() {
    await writeFileAtomic(this.metaPath, JSON.stringify(this.meta, null, 2) + '\n');
  }

  async acknowledgeRestart() {
    this.meta.restartRequired = false;
    this.meta.restartReasons = [];
    this.status.restartRequired = false;
    this.status.restartReasons = [];
    await this.#saveMeta();
    this.#emitStatus();
    return this.getStatus();
  }

  async #resolveRemoteAndEnv() {
    if (this.remoteUrlOverride) {
      return {
        owner: 'local-test',
        repoName: 'dsh-sync-state',
        remoteUrl: this.remoteUrlOverride,
        runWithEnv: fn => fn({}),
      };
    }
    const authStatus = this.githubAuth?.getStatus?.();
    if (!authStatus?.authenticated || !authStatus.login) {
      throw new Error('GitHub authentication required for Cloud State Sync');
    }
    const cloudCfg = this.configStore.getState().cloud || {};
    const repoName = cloudCfg.stateRepoName || 'dsh-sync-state';
    const owner = authStatus.login;
    if (this.ensuredRepoOwner !== `${owner}/${repoName}`) {
      await this.githubApi.ensurePrivateRepo(owner, repoName, {
        description: 'DSH Cloud Sync private client state, sessions, settings & encrypted vault',
      });
      this.ensuredRepoOwner = `${owner}/${repoName}`;
    }
    return {
      owner,
      repoName,
      remoteUrl: `https://github.com/${owner}/${repoName}.git`,
      runWithEnv: fn => this.githubAuth.withAskPass(fn),
    };
  }

  async #findDefaultWorkspaceInfo() {
    const wsPath = path.join(this.dshHome, 'storages', 'workspace.json');
    try {
      const parsed = JSON.parse(await fs.readFile(wsPath, 'utf8'));
      const workspaces = parsed?.tables?.workspaces || {};
      const defaultId = parsed?.global?.defaultWorkspaceId;
      if (defaultId && workspaces[defaultId]?.path && isCompatibleLocalAbsPath(workspaces[defaultId].path)) {
        return { workspaceId: defaultId, path: workspaces[defaultId].path, title: workspaces[defaultId].title || 'Main' };
      }
      for (const [id, rec] of Object.entries(workspaces)) {
        if (rec?.path && isCompatibleLocalAbsPath(rec.path) && isDefaultWorkspacePath(rec.path)) {
          return { workspaceId: id, path: rec.path, title: rec.title || 'Main' };
        }
      }
    } catch {
      // ignore
    }
    const list = this.hostServices?.workspaceRegistry?.list?.() || [];
    const found = list.find(w => w?.path && isCompatibleLocalAbsPath(w.path) && isDefaultWorkspacePath(w.path));
    if (found) {
      return { workspaceId: found.id || '', path: found.path, title: found.title || 'Main' };
    }
    const wdDefault = this.hostServices?.workingDirectory?.defaultDirectory;
    if (wdDefault && isCompatibleLocalAbsPath(wdDefault)) {
      return { workspaceId: '', path: wdDefault, title: 'Main' };
    }
    const fallback = path.join(os.homedir(), 'Documents', 'deepseek-harness', 'default-workspace');
    return { workspaceId: '', path: fallback, title: 'Main' };
  }

  async #readLocalWorkspaceDoc() {
    const wsPath = path.join(this.dshHome, 'storages', 'workspace.json');
    try {
      return JSON.parse(await fs.readFile(wsPath, 'utf8'));
    } catch {
      return {
        unit: { name: 'workspace', version: 2 },
        global: { initialized: true, workspaceIds: [], archivedSessionIds: [], pinnedSessionIds: [] },
        tables: { workspaces: {} },
      };
    }
  }

  async #writeLocalWorkspaceDoc(doc, backupId) {
    const wsPath = path.join(this.dshHome, 'storages', 'workspace.json');
    const nextRaw = JSON.stringify(doc, null, 2) + '\n';
    let prevRaw = '';
    try {
      prevRaw = await fs.readFile(wsPath, 'utf8');
    } catch {
      prevRaw = '';
    }
    if (prevRaw === nextRaw) return false;
    if (prevRaw) {
      await backupFileToDir({
        backupsRoot: this.backupsRoot,
        backupId,
        relKey: 'settings/storages/workspace.json',
        sourceAbsPath: wsPath,
      });
    }
    await writeFileAtomic(wsPath, nextRaw);
    return true;
  }

  async #writeSessionProjCache(parsed, targetCwd) {
    if (!parsed?.header?.id || !targetCwd) return false;
    const payload = buildSessionProjCacheRecord(parsed, targetCwd);
    const sessionId = parsed.header.id;
    const cachePath = path.join(this.dshHome, 'storages', 'session_projcache', 'sessions', `${sessionId}.json`);

    let wroteLive = false;
    try {
      const liveDomain = this.hostServices?.storageDomain?.get?.('session_projcache');
      const liveTable = liveDomain?.table?.('sessions');
      if (liveTable && typeof liveTable.put === 'function') {
        await liveTable.put(sessionId, payload.record);
        wroteLive = true;
      }
    } catch {
      wroteLive = false;
    }
    if (!wroteLive) {
      await writeFileAtomic(cachePath, JSON.stringify(payload) + '\n');
    }
    return true;
  }

  async #findExistingSessionFile(sessionId) {
    const sessionsRoot = path.join(this.dshHome, 'sessions');
    let slugDirs;
    try {
      slugDirs = await fs.readdir(sessionsRoot, { withFileTypes: true });
    } catch {
      return null;
    }
    for (const d of slugDirs) {
      if (!d.isDirectory()) continue;
      for (const name of ['session.v4.jsonl.zstd', 'session.v4.jsonl']) {
        const candidate = path.join(sessionsRoot, d.name, sessionId, name);
        if (await isRegularFile(candidate)) {
          return { absPath: candidate, fileName: name };
        }
      }
    }
    return null;
  }

  async #attachSessionLocally(targetPath, targetWorkspaceId, sessionId, title = '') {
    if (!targetPath || !sessionId) return;
    const reg = this.hostServices?.workspaceRegistry;
    if (reg && typeof reg.list === 'function') {
      let ws = (targetWorkspaceId && reg.get?.(targetWorkspaceId))
        || reg.list().find(w => w?.path && normalizeRemotePathKey(w.path) === normalizeRemotePathKey(targetPath));
      if (!ws) {
        try {
          ws = await reg.create(targetPath, title || path.basename(targetPath));
        } catch {
          ws = null;
        }
      }
      if (ws) {
        if (!Array.isArray(ws.sessionIds) || !ws.sessionIds.includes(sessionId)) {
          try {
            await ws.attachSession(sessionId);
          } catch {
            // fallback below via workspace.json
          }
        }
      }
    }

    const doc = await this.#readLocalWorkspaceDoc();
    doc.global = doc.global || { initialized: true, workspaceIds: [], archivedSessionIds: [], pinnedSessionIds: [] };
    doc.global.workspaceIds = Array.isArray(doc.global.workspaceIds) ? doc.global.workspaceIds : [];
    doc.tables = doc.tables || {};
    doc.tables.workspaces = doc.tables.workspaces || {};

    const wantKey = normalizeRemotePathKey(targetPath);
    let entryId = (targetWorkspaceId && doc.tables.workspaces[targetWorkspaceId])
      ? targetWorkspaceId
      : Object.keys(doc.tables.workspaces).find(
          id => doc.tables.workspaces[id]?.path && normalizeRemotePathKey(doc.tables.workspaces[id].path) === wantKey,
        );

    const now = new Date().toISOString();
    if (!entryId) {
      entryId = targetWorkspaceId || crypto.randomUUID();
      if (doc.tables.workspaces[entryId]) entryId = crypto.randomUUID();
      doc.tables.workspaces[entryId] = {
        path: targetPath,
        title: title || path.basename(targetPath) || 'workspace',
        sessionIds: [sessionId],
        createdAt: now,
        updatedAt: now,
      };
      if (!doc.global.workspaceIds.includes(entryId)) doc.global.workspaceIds.push(entryId);
    } else {
      const rec = doc.tables.workspaces[entryId];
      rec.sessionIds = Array.isArray(rec.sessionIds) ? rec.sessionIds : [];
      if (!rec.sessionIds.includes(sessionId)) rec.sessionIds.push(sessionId);
      if (!doc.global.workspaceIds.includes(entryId)) doc.global.workspaceIds.push(entryId);
    }

    await writeFileAtomic(path.join(this.dshHome, 'storages', 'workspace.json'), JSON.stringify(doc, null, 2) + '\n');
  }

  /**
   * Build local workspace map `{ byId, byPathKey, defaultWs }` combining DSH workspace.json,
   * host workspaceRegistry, and CloudSync workspaceMappings.
   */
  async #buildLocalWorkspaceIndex() {
    const doc = await this.#readLocalWorkspaceDoc();
    const mappings = this.configStore.getState().cloud?.workspaceMappings || {};
    const defaultInfo = await this.#findDefaultWorkspaceInfo();
    const byId = new Map();
    const byPathKey = new Map();

    const addEntry = (id, rawPath, title, sessionIds = []) => {
      if (!id || !rawPath || !isCompatibleLocalAbsPath(rawPath)) return;
      const isDef = Boolean(
        id === doc.global?.defaultWorkspaceId || isDefaultWorkspacePath(rawPath)
        || (defaultInfo.path && normalizeRemotePathKey(rawPath) === normalizeRemotePathKey(defaultInfo.path)),
      );
      const entry = {
        workspaceId: id,
        localPath: rawPath,
        title: title || path.basename(rawPath) || 'workspace',
        isDefault: isDef,
        sessionIds: Array.isArray(sessionIds) ? [...sessionIds] : [],
      };
      byId.set(id, entry);
      byPathKey.set(normalizeRemotePathKey(rawPath), entry);
    };

    for (const [id, rec] of Object.entries(doc.tables?.workspaces || {})) {
      if (rec?.path) addEntry(id, rec.path, rec.title, rec.sessionIds);
    }
    for (const w of this.hostServices?.workspaceRegistry?.list?.() || []) {
      if (w?.id && w?.path && !byId.has(w.id)) {
        addEntry(w.id, w.path, w.title, w.sessionIds);
      }
    }
    for (const [wsId, localPath] of Object.entries(mappings)) {
      if (localPath && isCompatibleLocalAbsPath(localPath) && !byId.has(wsId)) {
        addEntry(wsId, localPath, path.basename(localPath));
      }
    }

    return { doc, defaultInfo, byId, byPathKey };
  }

  async #applyThreeWayTextOrBinaryFile({
    repoRel,
    remoteBuf,
    localAbsPath,
    backupKey,
    backupId,
    mode = undefined,
    isFirstSync = false,
  }) {
    const remoteSha = sha256Buffer(remoteBuf);
    const baseSha = this.meta.baseHashes[repoRel] || null;
    let localExists = false;
    let localSha = null;
    try {
      const localBuf = await fs.readFile(localAbsPath);
      localExists = true;
      localSha = sha256Buffer(localBuf);
    } catch {
      localExists = false;
    }

    if (localExists && localSha === remoteSha) {
      return { action: 'unchanged' };
    }

    if (!localExists) {
      await writeFileAtomic(localAbsPath, remoteBuf, { mode });
      if (mode && process.platform !== 'win32') await fs.chmod(localAbsPath, mode).catch(() => {});
      return { action: 'written' };
    }

    // Remote unchanged since common base -> keep local changes
    if (baseSha && remoteSha === baseSha) {
      return { action: 'kept-local' };
    }

    // Local unchanged since common base OR first join onto this PC -> safe to apply remote after backup
    if ((baseSha && localSha === baseSha) || isFirstSync) {
      await backupFileToDir({
        backupsRoot: this.backupsRoot,
        backupId,
        relKey: backupKey,
        sourceAbsPath: localAbsPath,
        mode,
      });
      await writeFileAtomic(localAbsPath, remoteBuf, { mode });
      if (mode && process.platform !== 'win32') await fs.chmod(localAbsPath, mode).catch(() => {});
      return { action: 'updated' };
    }

    // True offline conflict: keep local untouched and save conflict copy beside it
    const conflictRel = formatConflictRelPath(backupKey, 'cloud');
    const dir = path.dirname(localAbsPath);
    const conflictName = path.posix.basename(conflictRel);
    const conflictAbs = path.join(dir, conflictName);
    await writeFileAtomic(conflictAbs, remoteBuf, { mode });
    return { action: 'conflict', conflictPath: conflictAbs, key: backupKey };
  }

  async #pullAndReconcile({ categories, dryRun, backupId }) {
    const isFirstSync = !this.meta.lastSyncSha;
    const remoteFiles = await listShadowRepoFiles(this.stateRepoDir);
    const report = {
      pulled: [],
      conflicts: [],
      forkedSessions: [],
      restartReasons: [],
      vaultNeedsUnlock: false,
      oauthReauthWarnings: [],
      skipped: [],
    };
    const catSet = new Set(categories);

    let remoteDeviceTag = 'cloud';
    const manifestEntry = remoteFiles.get('manifest.json');
    if (manifestEntry) {
      try {
        const man = JSON.parse(await fs.readFile(manifestEntry.absPath, 'utf8'));
        const devs = Object.values(man.devices || {}).sort((a, b) => String(b.lastSyncAt || '').localeCompare(String(a.lastSyncAt || '')));
        const other = devs.find(d => d?.deviceId && d.deviceId !== this.identity.deviceId);
        if (other?.deviceName) remoteDeviceTag = other.deviceName;
      } catch {
        // ignore
      }
    }

    // 1. Workspaces (must run before sessions so workspaceId -> localPath resolves!)
    if (catSet.has('workspaces') && remoteFiles.has('workspaces/workspaces.json')) {
      try {
        const remoteWsDoc = JSON.parse(await fs.readFile(remoteFiles.get('workspaces/workspaces.json').absPath, 'utf8'));
        const remoteWorkspaces = remoteWsDoc.workspaces || {};
        this.meta.cloudWorkspaces = remoteWorkspaces;
        if (!dryRun) {
          const { doc, defaultInfo, byId, byPathKey } = await this.#buildLocalWorkspaceIndex();
          let docChanged = false;

          // Build local git-remote index for unambiguous single-checkout matching
          const localByGitUrl = new Map();
          for (const entry of byId.values()) {
            if (entry.isDefault || !existsSyncSafe(entry.localPath)) continue;
            const g = await inspectGitWorkspace(entry.localPath).catch(() => ({ isGitRepo: false }));
            if (g.isGitRepo && g.originUrl) {
              const arr = localByGitUrl.get(g.originUrl) || [];
              arr.push({ ...entry, isWorktree: g.isWorktree });
              localByGitUrl.set(g.originUrl, arr);
            }
          }

          for (const [wsId, rws] of Object.entries(remoteWorkspaces)) {
            if (!rws || typeof rws !== 'object') continue;
            let localEntry = byId.get(wsId) || null;
            if (!localEntry && rws.isDefault) {
              localEntry = byPathKey.get(normalizeRemotePathKey(defaultInfo.path)) || {
                workspaceId: defaultInfo.workspaceId || wsId,
                localPath: defaultInfo.path,
                title: defaultInfo.title,
                isDefault: true,
              };
            }
            if (!localEntry && rws.knownPaths?.[this.identity.deviceId]) {
              const kp = rws.knownPaths[this.identity.deviceId];
              if (isCompatibleLocalAbsPath(kp) && existsSyncSafe(kp)) {
                localEntry = byPathKey.get(normalizeRemotePathKey(kp)) || {
                  workspaceId: wsId,
                  localPath: kp,
                  title: rws.title || path.basename(kp),
                };
              }
            }
            if (!localEntry && rws.gitRemoteUrl && !rws.isWorktree) {
              const matches = (localByGitUrl.get(rws.gitRemoteUrl) || []).filter(m => !m.isWorktree);
              if (matches.length === 1) {
                localEntry = matches[0];
              }
            }

            if (localEntry?.localPath) {
              await this.configStore.setWorkspaceMapping(wsId, localEntry.localPath);
              doc.tables = doc.tables || {};
              doc.tables.workspaces = doc.tables.workspaces || {};
              doc.global = doc.global || { initialized: true, workspaceIds: [], archivedSessionIds: [], pinnedSessionIds: [] };
              doc.global.workspaceIds = Array.isArray(doc.global.workspaceIds) ? doc.global.workspaceIds : [];

              const targetKey = normalizeRemotePathKey(localEntry.localPath);
              let targetId = Object.keys(doc.tables.workspaces).find(
                id => doc.tables.workspaces[id]?.path && normalizeRemotePathKey(doc.tables.workspaces[id].path) === targetKey,
              );
              if (!targetId) {
                targetId = doc.tables.workspaces[wsId] ? crypto.randomUUID() : wsId;
                doc.tables.workspaces[targetId] = {
                  path: localEntry.localPath,
                  title: rws.title || localEntry.title || path.basename(localEntry.localPath),
                  sessionIds: [],
                  createdAt: rws.createdAt || new Date().toISOString(),
                  updatedAt: new Date().toISOString(),
                };
                doc.global.workspaceIds.push(targetId);
                docChanged = true;
              }
              if (localEntry.isDefault && !doc.global.defaultWorkspaceId) {
                doc.global.defaultWorkspaceId = targetId;
                docChanged = true;
              }
            }
          }

          // Merge archivedSessionIds & pinnedSessionIds
          doc.global = doc.global || { initialized: true, workspaceIds: [], archivedSessionIds: [], pinnedSessionIds: [] };
          const prevArch = new Set(doc.global.archivedSessionIds || []);
          for (const sid of (remoteWsDoc.archivedSessionIds || [])) {
            if (!prevArch.has(sid)) {
              prevArch.add(sid);
              docChanged = true;
            }
          }
          doc.global.archivedSessionIds = Array.from(prevArch);

          const prevPin = new Set(doc.global.pinnedSessionIds || []);
          for (const sid of (remoteWsDoc.pinnedSessionIds || [])) {
            if (!prevPin.has(sid)) {
              prevPin.add(sid);
              docChanged = true;
            }
          }
          doc.global.pinnedSessionIds = Array.from(prevPin);

          if (docChanged) {
            await this.#writeLocalWorkspaceDoc(doc, backupId);
            report.pulled.push('workspaces/workspaces.json');
          }
        }
      } catch (err) {
        this.logger?.warn?.(`[dsh-multi-pc] Failed to reconcile workspaces: ${err?.message || err}`);
      }
    }

    // 2. Plugins
    if (catSet.has('plugins')) {
      const profileDir = resolveProfileDir(this.dshHome, this.profile);
      let pluginsChanged = false;
      let packageJsonChanged = false;

      // 2a. local-tarballs
      for (const [rel, info] of remoteFiles.entries()) {
        if (!rel.startsWith('profile/local-tarballs/')) continue;
        const base = path.posix.basename(rel);
        if (!base.endsWith('.tgz')) continue;
        if (dryRun) {
          report.pulled.push(rel);
          continue;
        }
        const dest = path.join(this.syncedPluginsDir, base);
        const buf = await fs.readFile(info.absPath);
        let same = false;
        try {
          same = (await sha256File(dest)) === info.sha256;
        } catch {
          same = false;
        }
        if (!same) {
          await writeFileAtomic(dest, buf);
          pluginsChanged = true;
          report.pulled.push(rel);
        }
      }

      // 2b. pnpm-workspace.yaml
      if (remoteFiles.has('profile/pnpm-workspace.yaml') && !dryRun) {
        const dest = path.join(profileDir, 'pnpm-workspace.yaml');
        const remoteText = await fs.readFile(remoteFiles.get('profile/pnpm-workspace.yaml').absPath, 'utf8');
        let localText = '';
        try {
          localText = await fs.readFile(dest, 'utf8');
        } catch {
          localText = '';
        }
        const merged = mergePnpmWorkspaceYaml(localText, remoteText);
        if (localText.replace(/\r\n/g, '\n') !== merged) {
          if (localText) {
            await backupFileToDir({ backupsRoot: this.backupsRoot, backupId, relKey: 'plugins/pnpm-workspace.yaml', sourceAbsPath: dest });
          }
          await writeFileAtomic(dest, merged);
          pluginsChanged = true;
          report.pulled.push('profile/pnpm-workspace.yaml');
        }
      }

      // 2c. package.json
      if (remoteFiles.has('profile/package.json') && !dryRun) {
        const dest = path.join(profileDir, 'package.json');
        const remoteText = await fs.readFile(remoteFiles.get('profile/package.json').absPath, 'utf8');
        let localText = '';
        try {
          localText = await fs.readFile(dest, 'utf8');
        } catch {
          localText = '';
        }
        const merged = await mergePortablePackageJson({
          localPkgPath: dest,
          existingRaw: localText,
          remoteText,
          tarballsDir: this.syncedPluginsDir,
          pendingFilePath: this.pendingBundlesPath,
          logger: this.logger,
        });
        if (localText !== merged) {
          if (localText) {
            await backupFileToDir({ backupsRoot: this.backupsRoot, backupId, relKey: 'plugins/package.json', sourceAbsPath: dest });
          }
          await writeFileAtomic(dest, merged);
          pluginsChanged = true;
          packageJsonChanged = true;
          report.pulled.push('profile/package.json');
        }
      }

      // 2d. cordis.patch.yml
      if (remoteFiles.has('profile/cordis.patch.yml') && !dryRun) {
        const dest = path.join(profileDir, 'cordis.patch.yml');
        const remoteText = await fs.readFile(remoteFiles.get('profile/cordis.patch.yml').absPath, 'utf8');
        let localText = '';
        try {
          localText = await fs.readFile(dest, 'utf8');
        } catch {
          localText = '';
        }
        const merged = mergeCordisPatchText(localText, remoteText);
        if (localText !== merged) {
          if (localText) {
            await backupFileToDir({ backupsRoot: this.backupsRoot, backupId, relKey: 'plugins/cordis.patch.yml', sourceAbsPath: dest });
          }
          await writeFileAtomic(dest, merged);
          if (typeof this.hostServices?.configEditor?.reload === 'function') {
            await this.hostServices.configEditor.reload().catch(() => {});
          }
          pluginsChanged = true;
          report.pulled.push('profile/cordis.patch.yml');
        }
      }

      if (packageJsonChanged && this.configStore.getState().cloud?.installPluginsOnPull !== false) {
        await installProfilePluginsHelper({
          dshHome: this.dshHome,
          profile: this.profile,
          pendingFilePath: this.pendingBundlesPath,
        }).catch((err) => {
          this.logger?.warn?.(`[dsh-multi-pc] Cloud pull plugin install failed: ${err?.message || err}`);
        });
      }
      if (pluginsChanged) {
        report.restartReasons.push('plugins');
      }
    }

    // 3. Settings (Electron shell prefs + storages)
    if (catSet.has('settings') && !dryRun) {
      let electronPrefChanged = false;
      for (const [rel, info] of remoteFiles.entries()) {
        if (!rel.startsWith('settings/')) continue;
        const sub = rel.slice('settings/'.length);
        if (!sub || sub.split('/').some(seg => isCloudExcludedName(seg))) continue;

        let localAbs = null;
        let isElectronShellPref = false;
        if (CLOUD_SETTINGS_ROOT_FILES.has(sub)) {
          localAbs = path.join(this.dshHome, sub);
          isElectronShellPref = true;
        } else if (sub.startsWith('storages/')) {
          const storageRel = sub.slice('storages/'.length);
          if (isCloudExcludedStorageRel(storageRel)) continue;
          localAbs = path.join(this.dshHome, 'storages', ...storageRel.split('/'));
        } else {
          continue;
        }

        const buf = await fs.readFile(info.absPath);
        const res = await this.#applyThreeWayTextOrBinaryFile({
          repoRel: rel,
          remoteBuf: buf,
          localAbsPath: localAbs,
          backupKey: rel,
          backupId,
          isFirstSync,
        });
        if (res.action === 'written' || res.action === 'updated') {
          report.pulled.push(rel);
          if (isElectronShellPref) electronPrefChanged = true;
        } else if (res.action === 'conflict') {
          report.conflicts.push({ category: 'settings', key: rel, conflictPath: res.conflictPath });
        }
      }
      if (electronPrefChanged) {
        report.restartReasons.push('electron-preferences');
      }
    }

    // 4. Skills
    if (catSet.has('skills') && !dryRun) {
      for (const [rel, info] of remoteFiles.entries()) {
        if (!rel.startsWith('skills/')) continue;
        const skillRel = rel.slice('skills/'.length);
        if (!skillRel || stripConflictSuffix(skillRel)) continue;
        assertSafeRelativePath(skillRel, { allowEmpty: false });
        if (skillRel.split('/').some(seg => isCloudExcludedName(seg))) continue;

        const localAbs = path.join(this.dshHome, 'skills', ...skillRel.split('/'));
        const buf = await fs.readFile(info.absPath);
        const res = await this.#applyThreeWayTextOrBinaryFile({
          repoRel: rel,
          remoteBuf: buf,
          localAbsPath: localAbs,
          backupKey: rel,
          backupId,
          isFirstSync,
        });
        if (res.action === 'written' || res.action === 'updated') {
          report.pulled.push(rel);
        } else if (res.action === 'conflict') {
          report.conflicts.push({ category: 'skills', key: rel, conflictPath: res.conflictPath });
        }
      }
    }

    // 5. Sessions
    if (catSet.has('sessions') && !dryRun) {
      const wsIndex = await this.#buildLocalWorkspaceIndex();
      await fs.mkdir(wsIndex.defaultInfo.path, { recursive: true });

      for (const [rel, info] of remoteFiles.entries()) {
        const m = rel.match(/^sessions\/([^/]+)\/(session\.v4\.jsonl)$/);
        if (!m) continue;
        const sessionId = m[1];
        const remoteBuf = await fs.readFile(info.absPath);
        const remoteParsed = parseSessionLogBuffer(remoteBuf, 'session.v4.jsonl');
        if (!remoteParsed) continue;

        const cwdInfo = parsePortableWorkspaceCwd(remoteParsed.header.cwd);
        let targetWs = (!cwdInfo.isDefault && cwdInfo.workspaceId)
          ? wsIndex.byId.get(cwdInfo.workspaceId)
          : null;
        if (!targetWs) {
          targetWs = {
            workspaceId: wsIndex.defaultInfo.workspaceId || '',
            localPath: wsIndex.defaultInfo.path,
            title: wsIndex.defaultInfo.title || 'Main',
          };
        }
        await fs.mkdir(targetWs.localPath, { recursive: true });

        const existing = await this.#findExistingSessionFile(sessionId);
        const slug = encodeSessionSlug(targetWs.localPath);

        if (!existing) {
          const imported = importSessionFromPortableJsonl(remoteBuf, { targetCwd: targetWs.localPath });
          if (!imported) continue;
          const destAbs = path.join(this.dshHome, 'sessions', slug, sessionId, imported.fileName);
          await writeFileAtomic(destAbs, imported.buffer);
          await this.#writeSessionProjCache(imported.parsed, targetWs.localPath);
          await this.#attachSessionLocally(targetWs.localPath, targetWs.workspaceId, sessionId, targetWs.title);
          report.pulled.push(rel);
          continue;
        }

        const existingBuf = await fs.readFile(existing.absPath);
        const localParsed = parseSessionLogBuffer(existingBuf, existing.fileName);
        if (!localParsed) continue;

        const cmp = compareSessionLogs(localParsed, remoteParsed);
        if (cmp === 'identical') {
          await this.#writeSessionProjCache(localParsed, targetWs.localPath);
          await this.#attachSessionLocally(targetWs.localPath, targetWs.workspaceId, sessionId, targetWs.title);
          continue;
        }
        if (cmp === 'local-ahead') {
          continue;
        }
        if (cmp === 'remote-ahead') {
          const imported = importSessionFromPortableJsonl(remoteBuf, { targetCwd: targetWs.localPath });
          if (!imported) continue;
          const destAbs = path.join(this.dshHome, 'sessions', slug, sessionId, imported.fileName);
          await backupFileToDir({
            backupsRoot: this.backupsRoot,
            backupId,
            relKey: toPosixRel(path.join('sessions', slug, sessionId, existing.fileName)),
            sourceAbsPath: existing.absPath,
          });
          await writeFileAtomic(destAbs, imported.buffer);
          if (path.resolve(existing.absPath).toLowerCase() !== path.resolve(destAbs).toLowerCase()) {
            await fs.rm(path.dirname(existing.absPath), { recursive: true, force: true }).catch(() => {});
          }
          await this.#writeSessionProjCache(imported.parsed, targetWs.localPath);
          await this.#attachSessionLocally(targetWs.localPath, targetWs.workspaceId, sessionId, targetWs.title);
          report.pulled.push(rel);
          continue;
        }

        // cmp === 'diverged': keep local intact and create sibling conflict fork
        const fork = createConflictForkSession(remoteBuf, {
          deviceTag: remoteDeviceTag,
          targetCwd: targetWs.localPath,
        });
        if (fork) {
          const forkAbs = path.join(this.dshHome, 'sessions', slug, fork.forkedSessionId, fork.fileName);
          await writeFileAtomic(forkAbs, fork.buffer);
          await this.#writeSessionProjCache(fork.parsed, targetWs.localPath);
          await this.#attachSessionLocally(targetWs.localPath, targetWs.workspaceId, fork.forkedSessionId, targetWs.title);
          report.forkedSessions.push({
            originalSessionId: sessionId,
            forkedSessionId: fork.forkedSessionId,
            path: forkAbs,
          });
          report.conflicts.push({
            category: 'sessions',
            key: rel,
            originalSessionId: sessionId,
            forkedSessionId: fork.forkedSessionId,
          });
        }
      }
    }

    // 6. Vault
    if (catSet.has('vault') && remoteFiles.has('vault/vault.meta.json') && !dryRun) {
      try {
        const remoteMeta = JSON.parse(await fs.readFile(remoteFiles.get('vault/vault.meta.json').absPath, 'utf8'));
        await this.vaultManager.saveMeta(remoteMeta);
        const vaultStatus = this.vaultManager.getStatus(remoteMeta);

        if (!vaultStatus.unlocked || vaultStatus.keyMatchesRemote === false) {
          report.vaultNeedsUnlock = true;
        } else {
          const profileDir = resolveProfileDir(this.dshHome, this.profile);
          const warnings = [];
          const checkOAuthWarning = (fileRel, buf) => {
            const txt = buf.toString('utf8');
            if (/invalid_grant|token_revoked|"reauthRequired"\s*:\s*true/i.test(txt)) {
              warnings.push({ file: fileRel, reason: 'OAuth refresh token invalidated — re-authenticate account' });
            }
          };

          for (const [rel, info] of remoteFiles.entries()) {
            if (!rel.startsWith('vault/') || rel === 'vault/vault.meta.json' || !rel.endsWith('.enc.json')) continue;
            const inner = rel.slice('vault/'.length, -'.enc.json'.length);
            const envObj = JSON.parse(await fs.readFile(info.absPath, 'utf8'));
            const plainBuf = this.vaultManager.decryptBuffer(envObj, inner);
            checkOAuthWarning(inner, plainBuf);

            if (inner === 'credentials.yaml') {
              const credAbs = path.join(this.dshHome, '.credentials.yaml');
              let localText = '';
              try {
                localText = await fs.readFile(credAbs, 'utf8');
              } catch {
                localText = '';
              }
              const merged = mergeCredentialsYaml(localText, plainBuf.toString('utf8'));
              if (localText.replace(/\r\n/g, '\n') !== merged) {
                if (localText) {
                  await backupFileToDir({
                    backupsRoot: this.backupsRoot,
                    backupId,
                    relKey: 'credentials/.credentials.yaml',
                    sourceAbsPath: credAbs,
                    mode: 0o600,
                  });
                }
                await writeFileAtomic(credAbs, merged, { mode: 0o600 });
                if (process.platform !== 'win32') await fs.chmod(credAbs, 0o600).catch(() => {});
                if (typeof this.hostServices?.credentials?.reload === 'function') {
                  await this.hostServices.credentials.reload().catch(() => {});
                }
                report.pulled.push(rel);
              }
              continue;
            }

            let targetAbs = null;
            let backupKey = '';
            if (inner === 'agy-next-oauth.json') {
              targetAbs = path.join(this.dshHome, 'storages', 'agy-next-oauth.json');
              backupKey = 'credentials/storages/agy-next-oauth.json';
            } else if (inner.startsWith('agy-accounts/')) {
              const sub = inner.slice('agy-accounts/'.length);
              if (isExcludedAgyAccountFile(path.posix.basename(sub))) continue;
              assertSafeRelativePath(sub, { allowEmpty: false });
              targetAbs = path.join(this.dshHome, 'agy-accounts', ...sub.split('/'));
              backupKey = `credentials/agy-accounts/${sub}`;
            } else if (inner.startsWith('workbuddy-vault/')) {
              const sub = inner.slice('workbuddy-vault/'.length);
              assertSafeRelativePath(sub, { allowEmpty: false });
              targetAbs = path.join(this.dshHome, 'workbuddy-vault', ...sub.split('/'));
              backupKey = `credentials/workbuddy-vault/${sub}`;
            } else if (inner === 'workbuddy-auth.json') {
              targetAbs = path.join(profileDir, '.dsh-workbuddy-connect', '.workbuddy-ai-auth.json');
              backupKey = 'credentials/workbuddy-connect/.workbuddy-ai-auth.json';
            } else if (inner.startsWith('cli-auth/')) {
              const sub = inner.slice('cli-auth/'.length);
              assertSafeRelativePath(sub, { allowEmpty: false });
              targetAbs = path.join(this.cloudSyncDir, 'cli-auth', ...sub.split('/'));
              backupKey = `credentials/cli-auth/${sub}`;
            } else {
              continue;
            }

            const applyRes = await this.#applyThreeWayTextOrBinaryFile({
              repoRel: rel,
              remoteBuf: plainBuf,
              localAbsPath: targetAbs,
              backupKey,
              backupId,
              mode: 0o600,
              isFirstSync,
            });
            if (applyRes.action === 'written' || applyRes.action === 'updated') {
              report.pulled.push(rel);
            } else if (applyRes.action === 'conflict') {
              report.conflicts.push({ category: 'vault', key: rel, conflictPath: applyRes.conflictPath });
            }
          }
          report.oauthReauthWarnings.push(...warnings);
        }
      } catch (err) {
        this.logger?.warn?.(`[dsh-multi-pc] Vault pull failed: ${err?.message || err}`);
        report.vaultNeedsUnlock = true;
      }
    }

    // 7. Toolchain & optional dotfiles
    if (catSet.has('toolchain') && !dryRun) {
      if (remoteFiles.has('environment/toolchain.json')) {
        const tcBuf = await fs.readFile(remoteFiles.get('environment/toolchain.json').absPath);
        await writeFileAtomic(this.remoteToolchainPath, tcBuf);
        report.pulled.push('environment/toolchain.json');
      }
      if (this.configStore.getState().cloud?.syncDotfiles && this.envBootstrap?.applyPortableDotfiles) {
        const dotMap = {};
        for (const [rel, info] of remoteFiles.entries()) {
          if (!rel.startsWith('environment/dotfiles/')) continue;
          const dotRel = rel.slice('environment/dotfiles/'.length);
          dotMap[dotRel] = await fs.readFile(info.absPath, 'utf8');
        }
        if (Object.keys(dotMap).length > 0) {
          await this.envBootstrap.applyPortableDotfiles(os.homedir(), dotMap);
          report.pulled.push('environment/dotfiles');
        }
      }
    }

    return report;
  }

  async #exportLocalToShadow({ categories }) {
    const catSet = new Set(categories);
    const exported = [];
    const profileDir = resolveProfileDir(this.dshHome, this.profile);
    const now = new Date().toISOString();

    // Manifest
    let manifest = { schemaVersion: 1, updatedAt: now, devices: {} };
    const manifestAbs = path.join(this.stateRepoDir, 'manifest.json');
    try {
      const existing = JSON.parse(await fs.readFile(manifestAbs, 'utf8'));
      if (existing && typeof existing === 'object') manifest = existing;
    } catch {
      // new manifest
    }
    manifest.schemaVersion = 1;
    manifest.updatedAt = now;
    manifest.devices = manifest.devices || {};
    manifest.devices[this.identity.deviceId] = {
      deviceId: this.identity.deviceId,
      deviceName: this.configStore.getState().deviceName || os.hostname(),
      platform: process.platform,
      lastSyncAt: now,
    };
    await writeFileAtomic(manifestAbs, JSON.stringify(manifest, null, 2) + '\n');

    // 1. Workspaces
    let localWsIndex = null;
    if (catSet.has('workspaces') || catSet.has('sessions')) {
      localWsIndex = await this.#buildLocalWorkspaceIndex();
    }

    if (catSet.has('workspaces') && localWsIndex) {
      const wsOutPath = path.join(this.stateRepoDir, 'workspaces', 'workspaces.json');
      let remoteWsDoc = { schemaVersion: 1, defaultWorkspaceId: '', archivedSessionIds: [], pinnedSessionIds: [], workspaces: {} };
      try {
        remoteWsDoc = JSON.parse(await fs.readFile(wsOutPath, 'utf8'));
      } catch {
        // new
      }
      remoteWsDoc.workspaces = remoteWsDoc.workspaces || {};

      for (const [wsId, entry] of localWsIndex.byId.entries()) {
        if (this.configStore.findRemoteWorkspaceByLocalPath(entry.localPath)?.isStub) continue;
        const gitInfo = existsSyncSafe(entry.localPath)
          ? await inspectGitWorkspace(entry.localPath).catch(() => ({ isGitRepo: false }))
          : { isGitRepo: false };
        const prev = remoteWsDoc.workspaces[wsId] || {};
        remoteWsDoc.workspaces[wsId] = {
          workspaceId: wsId,
          title: entry.title || prev.title || 'workspace',
          isDefault: Boolean(entry.isDefault || prev.isDefault),
          gitRemoteUrl: gitInfo.isGitRepo ? (gitInfo.originUrl || prev.gitRemoteUrl || null) : (prev.gitRemoteUrl || null),
          isWorktree: gitInfo.isGitRepo ? Boolean(gitInfo.isWorktree) : Boolean(prev.isWorktree),
          branch: gitInfo.isGitRepo ? (gitInfo.branch || prev.branch || null) : (prev.branch || null),
          sessionIds: Array.from(new Set([...(prev.sessionIds || []), ...(entry.sessionIds || [])])),
          knownPaths: {
            ...(prev.knownPaths || {}),
            [this.identity.deviceId]: entry.localPath,
          },
          updatedAt: now,
        };
        if (entry.isDefault && !remoteWsDoc.defaultWorkspaceId) {
          remoteWsDoc.defaultWorkspaceId = wsId;
        }
      }
      remoteWsDoc.archivedSessionIds = Array.from(new Set([
        ...(remoteWsDoc.archivedSessionIds || []),
        ...(localWsIndex.doc.global?.archivedSessionIds || []),
      ]));
      remoteWsDoc.pinnedSessionIds = Array.from(new Set([
        ...(remoteWsDoc.pinnedSessionIds || []),
        ...(localWsIndex.doc.global?.pinnedSessionIds || []),
      ]));
      await writeFileAtomic(wsOutPath, JSON.stringify(remoteWsDoc, null, 2) + '\n');
      this.meta.cloudWorkspaces = remoteWsDoc.workspaces;
      exported.push('workspaces/workspaces.json');
    }

    // 2. Plugins
    if (catSet.has('plugins')) {
      const pkgPath = path.join(profileDir, 'package.json');
      try {
        const pkgRaw = await fs.readFile(pkgPath, 'utf8');
        const portable = await exportPortableProfilePackageJson(pkgRaw, profileDir);
        await writeFileAtomic(path.join(this.stateRepoDir, 'profile', 'package.json'), portable.jsonText);
        exported.push('profile/package.json');

        const activeTarballNames = new Set(portable.tarballs.map(t => t.fileName));
        const tarballsOutDir = path.join(this.stateRepoDir, 'profile', 'local-tarballs');
        await fs.mkdir(tarballsOutDir, { recursive: true });
        for (const tb of portable.tarballs) {
          const data = await fs.readFile(tb.absPath);
          await writeFileAtomic(path.join(tarballsOutDir, tb.fileName), data);
          exported.push(`profile/local-tarballs/${tb.fileName}`);
        }
        for (const ent of await fs.readdir(tarballsOutDir, { withFileTypes: true }).catch(() => [])) {
          if (ent.isFile() && !activeTarballNames.has(ent.name)) {
            await fs.rm(path.join(tarballsOutDir, ent.name), { force: true });
          }
        }
      } catch {
        // profile package.json absent
      }

      for (const fname of ['cordis.patch.yml', 'pnpm-workspace.yaml']) {
        const src = path.join(profileDir, fname);
        if (await isRegularFile(src)) {
          await writeFileAtomic(path.join(this.stateRepoDir, 'profile', fname), await fs.readFile(src));
          exported.push(`profile/${fname}`);
        }
      }
    }

    // 3. Settings
    if (catSet.has('settings')) {
      for (const file of CLOUD_SETTINGS_ROOT_FILES) {
        const src = path.join(this.dshHome, file);
        if (await isRegularFile(src)) {
          const data = await fs.readFile(src);
          await writeFileAtomic(path.join(this.stateRepoDir, 'settings', file), data);
          exported.push(`settings/${file}`);
        }
      }
      const storagesDir = path.join(this.dshHome, 'storages');
      const storageFiles = await walkCategoryFiles(
        storagesDir,
        'settings/storages',
        rel => !isCloudExcludedStorageRel(rel) && !stripConflictSuffix(rel),
        isCloudExcludedName,
      );
      for (const f of storageFiles) {
        const rel = f.key.slice('settings/storages/'.length);
        await writeFileAtomic(path.join(this.stateRepoDir, 'settings', 'storages', ...rel.split('/')), await fs.readFile(f.absPath));
        exported.push(f.key);
      }
    }

    // 4. Skills
    if (catSet.has('skills')) {
      const skillsDir = path.join(this.dshHome, 'skills');
      const skillFiles = await walkCategoryFiles(
        skillsDir,
        'skills',
        rel => !stripConflictSuffix(rel),
        isCloudExcludedName,
      );
      for (const f of skillFiles) {
        const rel = f.key.slice('skills/'.length);
        await writeFileAtomic(path.join(this.stateRepoDir, 'skills', ...rel.split('/')), await fs.readFile(f.absPath));
        exported.push(f.key);
      }
    }

    // 5. Sessions (plain-text UTF-8 .v4.jsonl with canonical workspace:<id> header.cwd)
    if (catSet.has('sessions') && localWsIndex) {
      const sessionsDir = path.join(this.dshHome, 'sessions');
      const sessionFiles = await walkCategoryFiles(
        sessionsDir,
        'sessions',
        (_rel, name) => name === 'session.v4.jsonl.zstd' || name === 'session.v4.jsonl',
        isCloudExcludedName,
      );

      for (const f of sessionFiles) {
        const rel = f.key.slice('sessions/'.length);
        const parts = rel.split('/');
        if (parts.length !== 3) continue;
        const [, sessionId, fileName] = parts;
        const buf = await fs.readFile(f.absPath);
        const parsed = parseSessionLogBuffer(buf, fileName);
        if (!parsed) continue;

        let matchedWs = null;
        if (parsed.header.cwd) {
          matchedWs = localWsIndex.byPathKey.get(normalizeRemotePathKey(parsed.header.cwd)) || null;
        }
        if (!matchedWs) {
          for (const ws of localWsIndex.byId.values()) {
            if (ws.sessionIds.includes(sessionId)) {
              matchedWs = ws;
              break;
            }
          }
        }
        const portableCwd = matchedWs
          ? toPortableWorkspaceCwd(matchedWs.workspaceId, matchedWs.isDefault)
          : PORTABLE_DEFAULT_WORKSPACE_TOKEN;

        const exportedSess = exportSessionToPortableJsonl(buf, fileName, { portableCwd });
        if (!exportedSess) continue;

        const outAbs = path.join(this.stateRepoDir, 'sessions', sessionId, 'session.v4.jsonl');
        let shouldWrite = true;
        if (await isRegularFile(outAbs)) {
          const remoteExisting = parseSessionLogBuffer(await fs.readFile(outAbs), 'session.v4.jsonl');
          if (remoteExisting) {
            const cmp = compareSessionLogs(parsed, remoteExisting);
            if (cmp === 'identical' || cmp === 'remote-ahead') {
              shouldWrite = false;
            }
          }
        }
        if (shouldWrite) {
          await writeFileAtomic(outAbs, exportedSess.buffer);
          exported.push(`sessions/${sessionId}/session.v4.jsonl`);
        }
      }
    }

    // 6. Vault (AES-256-GCM encrypted only — never plaintext)
    if (catSet.has('vault') && this.vaultManager.isUnlocked()) {
      const vaultMeta = this.vaultManager.getMeta();
      if (vaultMeta) {
        await writeFileAtomic(path.join(this.stateRepoDir, 'vault', 'vault.meta.json'), JSON.stringify(vaultMeta, null, 2) + '\n');
      }

      const writeEncrypted = async (vaultRel, plainBuf) => {
        const envelope = this.vaultManager.encryptBuffer(plainBuf, vaultRel);
        const outAbs = path.join(this.stateRepoDir, 'vault', ...`${vaultRel}.enc.json`.split('/'));
        await writeFileAtomic(outAbs, JSON.stringify(envelope, null, 2) + '\n');
        exported.push(`vault/${vaultRel}.enc.json`);
      };

      const credAbs = path.join(this.dshHome, '.credentials.yaml');
      if (await isRegularFile(credAbs)) {
        const portableYaml = exportPortableCredentialsYaml(await fs.readFile(credAbs, 'utf8'));
        if (portableYaml.trim()) {
          await writeEncrypted('credentials.yaml', Buffer.from(portableYaml, 'utf8'));
        }
      }

      const oauthAbs = path.join(this.dshHome, 'storages', 'agy-next-oauth.json');
      if (await isRegularFile(oauthAbs)) {
        await writeEncrypted('agy-next-oauth.json', await fs.readFile(oauthAbs));
      }

      const agyFiles = await walkCategoryFiles(
        path.join(this.dshHome, 'agy-accounts'),
        'agy-accounts',
        (_rel, name) => !isExcludedAgyAccountFile(name) && !stripConflictSuffix(name),
      );
      for (const f of agyFiles) {
        await writeEncrypted(f.key, await fs.readFile(f.absPath));
      }

      const wbVaultFiles = await walkCategoryFiles(
        path.join(this.dshHome, 'workbuddy-vault'),
        'workbuddy-vault',
        rel => !stripConflictSuffix(rel),
      );
      for (const f of wbVaultFiles) {
        await writeEncrypted(f.key, await fs.readFile(f.absPath));
      }

      const wbAuthAbs = path.join(profileDir, '.dsh-workbuddy-connect', '.workbuddy-ai-auth.json');
      if (await isRegularFile(wbAuthAbs)) {
        await writeEncrypted('workbuddy-auth.json', await fs.readFile(wbAuthAbs));
      }

      const cliAuthFiles = await walkCategoryFiles(
        path.join(this.cloudSyncDir, 'cli-auth'),
        'cli-auth',
        rel => !stripConflictSuffix(rel),
      );
      for (const f of cliAuthFiles) {
        await writeEncrypted(f.key, await fs.readFile(f.absPath));
      }
    }

    // 7. Toolchain & optional dotfiles
    if (catSet.has('toolchain')) {
      if (await isRegularFile(this.localToolchainPath)) {
        await writeFileAtomic(
          path.join(this.stateRepoDir, 'environment', 'toolchain.json'),
          await fs.readFile(this.localToolchainPath),
        );
        exported.push('environment/toolchain.json');
      }
      if (this.configStore.getState().cloud?.syncDotfiles && this.envBootstrap?.collectPortableDotfiles) {
        const dotMap = await this.envBootstrap.collectPortableDotfiles(os.homedir());
        for (const [rel, text] of Object.entries(dotMap || {})) {
          assertSafeRelativePath(rel, { allowEmpty: false });
          await writeFileAtomic(path.join(this.stateRepoDir, 'environment', 'dotfiles', ...rel.split('/')), text);
          exported.push(`environment/dotfiles/${rel}`);
        }
      }
    }

    return exported;
  }

  /**
   * Run bidirectional Cloud State sync (`Pull -> Reconcile -> Export -> Push`).
   * @param {{ categories?: string[], dryRun?: boolean, reason?: string }} [opts]
   */
  syncNow(opts = {}) {
    const task = this.syncQueue.then(() => this.#runSyncNow(opts));
    this.syncQueue = task.catch(() => {});
    return task;
  }

  async #runSyncNow(opts = {}) {
    const cloudCfg = this.configStore.getState().cloud || {};
    const categories = Array.isArray(opts.categories) && opts.categories.length > 0
      ? opts.categories.filter(c => CLOUD_STATE_CATEGORIES.includes(c))
      : (Array.isArray(cloudCfg.categories) && cloudCfg.categories.length > 0
        ? cloudCfg.categories.filter(c => CLOUD_STATE_CATEGORIES.includes(c))
        : [...CLOUD_STATE_CATEGORIES]);
    const dryRun = Boolean(opts.dryRun);

    this.status.state = 'syncing';
    this.status.lastError = null;
    this.#emitStatus();
    this.#emitProgress({ scope: 'state', phase: 'start', categories, dryRun });

    try {
      const { remoteUrl, runWithEnv } = await this.#resolveRemoteAndEnv();
      const backupId = new Date().toISOString().replace(/[:.]/g, '-');

      let pullReport = null;
      let exported = [];
      let pushRes = { committed: false, pushed: false, headSha: this.meta.lastSyncSha };

      await runWithEnv(async (env) => {
        await ensureShadowRepo(this.stateRepoDir, remoteUrl, { branch: 'main' });

        for (let attempt = 0; attempt < 2; attempt++) {
          const fetchRes = await fetchBranch(this.stateRepoDir, 'origin', 'main', { env });
          if (fetchRes.remoteExists) {
            // A failed/interrupted previous sync can leave the shadow repo's
            // exported files dirty. They are recomputed from local state below,
            // so clear them before resetting the branch to the fetched tip.
            await runGit(['reset', '--hard'], { cwd: this.stateRepoDir });
            await runGit(['clean', '-fd'], { cwd: this.stateRepoDir });
            await checkoutOrCreateBranch(this.stateRepoDir, 'main', { startPoint: 'refs/remotes/origin/main' });
            // Clean untracked remnants before reconciling
            await runGit(['clean', '-fd'], { cwd: this.stateRepoDir });
          } else {
            await checkoutOrCreateBranch(this.stateRepoDir, 'main');
          }

          this.#emitProgress({ scope: 'state', phase: 'reconcile', attempt });
          pullReport = await this.#pullAndReconcile({ categories, dryRun, backupId });

          if (dryRun) {
            return;
          }

          this.#emitProgress({ scope: 'state', phase: 'export', attempt });
          exported = await this.#exportLocalToShadow({ categories });

          this.#emitProgress({ scope: 'state', phase: 'push', attempt });
          try {
            pushRes = await commitAndPush(
              this.stateRepoDir,
              'main',
              `dsh-cloud-sync(${this.configStore.getState().deviceName || this.identity.deviceId}): ${opts.reason || 'sync'}`,
              { env },
            );
            break;
          } catch (pushErr) {
            if (attempt === 0 && /non-fast-forward|fetch first|rejected/i.test(pushErr?.message || '')) {
              continue;
            }
            throw pushErr;
          }
        }
      });

      if (!dryRun) {
        const finalFiles = await listShadowRepoFiles(this.stateRepoDir);
        const nextHashes = {};
        for (const [rel, info] of finalFiles.entries()) {
          nextHashes[rel] = info.sha256;
        }
        this.meta.baseHashes = nextHashes;
        this.meta.lastSyncAt = new Date().toISOString();
        if (pushRes.headSha) {
          this.meta.lastSyncSha = pushRes.headSha;
        } else {
          const headRes = await runGit(['rev-parse', '--verify', 'HEAD'], { cwd: this.stateRepoDir });
          if (headRes.ok) this.meta.lastSyncSha = headRes.stdout.trim();
        }
        if (pullReport?.restartReasons?.length > 0) {
          this.meta.restartRequired = true;
          this.meta.restartReasons = Array.from(new Set([
            ...(this.meta.restartReasons || []),
            ...pullReport.restartReasons,
          ]));
        }
        this.meta.oauthReauthWarnings = pullReport?.oauthReauthWarnings || [];
        this.meta.conflicts = pullReport?.conflicts || [];
        await this.#saveMeta();
      }

      const finalReport = {
        dryRun,
        categories,
        pulled: pullReport?.pulled || [],
        exported,
        forkedSessions: pullReport?.forkedSessions || [],
        conflicts: pullReport?.conflicts || [],
        restartRequired: this.meta.restartRequired,
        restartReasons: [...this.meta.restartReasons],
        vaultNeedsUnlock: Boolean(pullReport?.vaultNeedsUnlock),
        oauthReauthWarnings: [...(pullReport?.oauthReauthWarnings || [])],
        pushed: Boolean(pushRes.pushed),
        headSha: this.meta.lastSyncSha,
      };

      this.status = {
        ...this.status,
        state: finalReport.conflicts.length > 0 ? 'conflict' : (cloudCfg.paused ? 'paused' : 'idle'),
        lastSyncAt: this.meta.lastSyncAt,
        lastSyncSha: this.meta.lastSyncSha,
        lastError: null,
        restartRequired: this.meta.restartRequired,
        restartReasons: [...this.meta.restartReasons],
        vaultNeedsUnlock: Boolean(pullReport?.vaultNeedsUnlock),
        oauthReauthWarnings: [...this.meta.oauthReauthWarnings],
        conflicts: [...this.meta.conflicts],
        cloudWorkspaces: { ...this.meta.cloudWorkspaces },
        lastReport: finalReport,
      };
      this.#emitStatus();
      this.#emitProgress({ scope: 'state', phase: 'done', report: finalReport });
      return finalReport;
    } catch (err) {
      this.status.state = 'error';
      this.status.lastError = err?.message || String(err);
      this.#emitStatus();
      this.#emitProgress({ scope: 'state', phase: 'error', error: this.status.lastError });
      throw err;
    }
  }

  /**
   * Rotate Vault Recovery Key and re-encrypt all `vault/*.enc.json` files inside `dsh-sync-state`.
   */
  async rotateVaultAndSync() {
    if (!this.vaultManager.isUnlocked()) {
      throw new Error('Vault must be unlocked before rotating the Recovery Key');
    }
    const { oldKey, newKey, recoveryKey, meta } = await this.vaultManager.rotateRecoveryKey();
    try {
      const vaultDir = path.join(this.stateRepoDir, 'vault');
      const encFiles = await walkCategoryFiles(vaultDir, '', rel => rel.endsWith('.enc.json'));
      const { decryptVaultPayload, encryptVaultPayload } = await import('./vault-crypto.js');
      for (const f of encFiles) {
        const inner = f.key.slice(0, -'.enc.json'.length);
        const envObj = JSON.parse(await fs.readFile(f.absPath, 'utf8'));
        const plainBuf = decryptVaultPayload(envObj, oldKey, inner);
        const nextEnv = encryptVaultPayload(plainBuf, newKey, inner);
        await writeFileAtomic(f.absPath, JSON.stringify(nextEnv, null, 2) + '\n');
      }
      await writeFileAtomic(path.join(vaultDir, 'vault.meta.json'), JSON.stringify(meta, null, 2) + '\n');
      const syncReport = await this.syncNow({ categories: ['vault'], reason: 'vault-key-rotation' });
      return { recoveryKey, meta, syncReport };
    } finally {
      oldKey.fill(0);
    }
  }

  async listBackups() {
    return await listBackupsInDir(this.backupsRoot);
  }

  #resolveLocalTargetForBackupKey(key) {
    const norm = assertSafeRelativePath(key, { allowEmpty: false });
    const slash = norm.indexOf('/');
    if (slash === -1) throw new Error(`Invalid backup key: ${key}`);
    const category = norm.slice(0, slash);
    const rel = norm.slice(slash + 1);
    const profileDir = resolveProfileDir(this.dshHome, this.profile);

    switch (category) {
      case 'settings':
        return { absPath: path.join(this.dshHome, ...rel.split('/')), mode: undefined };
      case 'plugins':
        return { absPath: path.join(profileDir, ...rel.split('/')), mode: undefined };
      case 'skills':
        return { absPath: path.join(this.dshHome, 'skills', ...rel.split('/')), mode: undefined };
      case 'sessions':
        return { absPath: path.join(this.dshHome, 'sessions', ...rel.split('/')), mode: undefined };
      case 'credentials':
        if (rel === 'workbuddy-connect/.workbuddy-ai-auth.json') {
          return { absPath: path.join(profileDir, '.dsh-workbuddy-connect', '.workbuddy-ai-auth.json'), mode: 0o600 };
        }
        if (rel.startsWith('cli-auth/')) {
          return { absPath: path.join(this.cloudSyncDir, ...rel.split('/')), mode: 0o600 };
        }
        return { absPath: path.join(this.dshHome, ...rel.split('/')), mode: 0o600 };
      default:
        throw new Error(`Unsupported backup category: ${category}`);
    }
  }

  async restoreBackup(backupId) {
    return await restoreBackupFromDir({
      backupsRoot: this.backupsRoot,
      backupId,
      resolveTargetFn: key => this.#resolveLocalTargetForBackupKey(key),
    });
  }

  handleCordisEvent(eventName) {
    const cloudCfg = this.configStore.getState().cloud || {};
    if (!cloudCfg.enabled || cloudCfg.paused || this.disposed) return;

    if (eventName === 'session/flush' || eventName === 'session/disposed') {
      this.pendingCategories.add('sessions');
      this.pendingCategories.add('workspaces');
      this.#scheduleDebouncedPush(cloudCfg.pushDebounceMs ?? 10_000, eventName);
      return;
    }

    if (eventName === 'domain/changed' || eventName === 'settings/document-updated') {
      this.pendingCategories.add('settings');
      this.pendingCategories.add('workspaces');
      this.#scheduleDebouncedPush(Math.min(cloudCfg.pushDebounceMs ?? 10_000, 8000), eventName);
      return;
    }

    if (eventName === 'plugin-manager/changed') {
      this.pendingCategories.add('plugins');
      this.#scheduleDebouncedPush(Math.min(cloudCfg.pushDebounceMs ?? 10_000, 8000), eventName);
      return;
    }

    if (eventName === 'credentials/record-updated' || eventName === 'credentials/reference-updated') {
      this.pendingCategories.add('vault');
      this.#scheduleDebouncedPush(Math.min(cloudCfg.pushDebounceMs ?? 10_000, 6000), eventName);
      return;
    }

    if (eventName === 'skills/change') {
      this.pendingCategories.add('skills');
      this.#scheduleDebouncedPush(Math.min(cloudCfg.pushDebounceMs ?? 10_000, 8000), eventName);
    }
  }

  #scheduleDebouncedPush(delayMs, reason) {
    if (this.debounceTimer) clearTimeout(this.debounceTimer);
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = null;
      if (this.disposed) return;
      const cloudCfg = this.configStore.getState().cloud || {};
      if (!cloudCfg.enabled || cloudCfg.paused) return;
      const cats = Array.from(this.pendingCategories);
      this.pendingCategories.clear();
      void this.syncNow({ categories: cats, reason }).catch((err) => {
        this.logger?.warn?.(`[dsh-multi-pc] Debounced cloud state sync failed: ${err?.message || err}`);
      });
    }, Math.max(500, delayMs));
    if (this.debounceTimer.unref) this.debounceTimer.unref();
  }

  async pollOnce() {
    const cloudCfg = this.configStore.getState().cloud || {};
    if (!cloudCfg.enabled || cloudCfg.paused || this.disposed) return { skipped: true };
    if (this.remoteUrlOverride) {
      return await this.syncNow({ reason: 'poll' });
    }
    const authStatus = this.githubAuth?.getStatus?.();
    if (!authStatus?.authenticated || !authStatus.login) return { skipped: true };
    const repoName = cloudCfg.stateRepoName || 'dsh-sync-state';
    const refRes = await this.githubApi.pollBranchRef(authStatus.login, repoName, 'main');
    if (refRes.notModified || refRes.missing) {
      return { notModified: true, status: refRes.status };
    }
    if (refRes.sha && refRes.sha === this.meta.lastSyncSha) {
      return { notModified: true, sha: refRes.sha };
    }
    const report = await this.syncNow({ reason: 'etag-poll' });
    return { synced: true, report };
  }

  startLoops() {
    this.stopLoops();
    const cloudCfg = this.configStore.getState().cloud || {};
    if (!cloudCfg.enabled || cloudCfg.paused || this.disposed) return;

    // Watch root Electron settings files
    for (const file of CLOUD_SETTINGS_ROOT_FILES) {
      const target = path.join(this.dshHome, file);
      if (!existsSyncSafe(target)) continue;
      try {
        const w = fsSync.watch(target, () => {
          this.pendingCategories.add('settings');
          this.#scheduleDebouncedPush(Math.min(cloudCfg.pushDebounceMs ?? 10_000, 6000), `watch:${file}`);
        });
        this.settingsWatchers.push(w);
      } catch {
        // ignore watch error
      }
    }

    const intervalMs = Math.max(10, Number(cloudCfg.pollIntervalSec) || 25) * 1000;
    this.pollTimer = setInterval(() => {
      void this.pollOnce().catch((err) => {
        this.logger?.debug?.(`[dsh-multi-pc] Cloud state poll error: ${err?.message || err}`);
      });
    }, intervalMs);
    if (this.pollTimer.unref) this.pollTimer.unref();
  }

  stopLoops() {
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    for (const w of this.settingsWatchers) {
      try {
        w.close();
      } catch {
        // ignore
      }
    }
    this.settingsWatchers = [];
  }

  dispose() {
    this.disposed = true;
    this.stopLoops();
  }
}

function existsSyncSafe(p) {
  try {
    return fsSync.existsSync(p);
  } catch {
    return false;
  }
}
