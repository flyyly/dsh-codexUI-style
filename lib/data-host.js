// 归档会话删除：DSH 当前版本没有公开的 session/delete RPC，只能在宿主侧按官方存储格式删除。
// 仅接受已经归档的会话 ID，避免误删正常聊天；先走工作区注册表的正规 detatch/unarchive，
// 再清理会话日志与投影缓存，最后兜底改写 workspace.json。
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import os from 'node:os';

function dshHome(ctx) {
  const fromEnv = process.env.DSH_HOME;
  if (typeof fromEnv === 'string' && fromEnv !== '') return fromEnv;
  const profileHome = ctx && ctx.profileContext && typeof ctx.profileContext.home === 'string' ? ctx.profileContext.home : '';
  if (profileHome && profileHome.endsWith('dsh')) return profileHome;
  return join(os.homedir(), '.dsh');
}

function workspaceFile(home) {
  return join(home, 'storages', 'workspace.json');
}

function readWorkspace(home) {
  try { return JSON.parse(readFileSync(workspaceFile(home), 'utf8')); }
  catch { return null; }
}

function writeWorkspace(home, doc) {
  const file = workspaceFile(home);
  const temp = file + '.codex-style.tmp';
  mkdirSync(join(home, 'storages'), { recursive: true });
  writeFileSync(temp, JSON.stringify(doc, null, 2), 'utf8');
  renameSync(temp, file);
}

/** 找会话日志目录；目录名就是 session id，位于 sessions/<encoded-cwd>/<sessionId>。 */
function findSessionDirs(root, id, depth = 0) {
  const found = [];
  if (!root || depth > 3 || !existsSync(root)) return found;
  let entries = [];
  try { entries = readdirSync(root, { withFileTypes: true }); } catch { return found; }
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const full = join(root, entry.name);
    if (entry.name === id) { found.push(full); continue; }
    found.push(...findSessionDirs(full, id, depth + 1));
  }
  return found;
}

function removeQuiet(paths) {
  const removed = [];
  for (const path of paths) {
    try {
      if (existsSync(path)) {
        rmSync(path, { recursive: true, force: true });
        removed.push(path);
      }
    } catch {}
  }
  return removed;
}

/**
 * 注册宿主服务 codexStyleData.deleteSessions。
 * 只处理归档会话；返回每个 ID 的结果，单个失败不影响批量中的其它项。
 */
export function applyDataHost(ctx, { Remote, TypertRemoteService }) {
  const initializers = [];
  let registry = null;
  try { ctx.inject(['workspaceRegistry'], scope => { registry = scope.workspaceRegistry; }); } catch {}

  class CodexStyleData extends TypertRemoteService {
    constructor(inner) {
      super(inner, 'codexStyleData');
      for (const initialize of initializers) initialize.call(this);
    }

    async deleteSessions(request) {
      request = request || {};
      const wanted = Array.isArray(request.ids) ? request.ids.map(String) : [];
      if (!wanted.length) return { ok: true, deleted: [], failed: [] };

      const home = dshHome(ctx);
      const doc = readWorkspace(home);
      const archived = new Set(((doc && doc.global && doc.global.archivedSessionIds) || []).map(String));
      const deleted = [];
      const failed = [];

      for (const id of wanted) {
        if (!archived.has(id)) {
          failed.push({ id, error: '不是已归档的聊天，已跳过' });
          continue;
        }
        try {
          // 走官方注册表，让内存中的工作区列表与磁盘同步；不触及会话正文。
          if (registry) {
            try {
              if (Array.isArray(registry.archivedSessionIds) && registry.archivedSessionIds.map(String).includes(id)
                && typeof registry.unarchiveSession === 'function') {
                await registry.unarchiveSession(id);
              }
              if (typeof registry.list === 'function') {
                for (const workspace of registry.list()) {
                  if (Array.isArray(workspace.sessionIds) && workspace.sessionIds.map(String).includes(id)
                    && typeof workspace.detachSession === 'function') {
                    await workspace.detachSession(id);
                  }
                }
              }
              if (Array.isArray(registry.pinnedSessionIds) && registry.pinnedSessionIds.map(String).includes(id)
                && typeof registry.unpinSession === 'function') {
                await registry.unpinSession(id);
              }
            } catch {}
          }

          const paths = [
            ...findSessionDirs(join(home, 'sessions'), id),
            join(home, 'storages', 'session_projcache', 'sessions', id),
            join(home, 'storages', 'session_projcache', 'sessions', id + '.json')
          ];
          removeQuiet(paths);

          try { ctx.emit('api-session/removed', id); } catch {}
          deleted.push(id);
        } catch (error) {
          failed.push({ id, error: error && error.message ? error.message : String(error) });
        }
      }

      if (deleted.length && doc) {
        const gone = new Set(deleted);
        if (doc.global && Array.isArray(doc.global.archivedSessionIds)) {
          doc.global.archivedSessionIds = doc.global.archivedSessionIds.filter(id => !gone.has(String(id)));
        }
        if (doc.global && Array.isArray(doc.global.pinnedSessionIds)) {
          doc.global.pinnedSessionIds = doc.global.pinnedSessionIds.filter(id => !gone.has(String(id)));
        }
        const tables = doc.tables && doc.tables.workspaces ? doc.tables.workspaces : {};
        for (const workspace of Object.values(tables)) {
          if (workspace && Array.isArray(workspace.sessionIds)) {
            workspace.sessionIds = workspace.sessionIds.filter(id => !gone.has(String(id)));
          }
        }
        try { writeWorkspace(home, doc); } catch (error) {
          failed.push({ id: '*', error: '保存工作区索引失败：' + (error && error.message ? error.message : String(error)) });
        }
      }

      return { ok: true, deleted, failed };
    }
  }

  Remote(CodexStyleData.prototype.deleteSessions, {
    kind: 'method',
    name: 'deleteSessions',
    static: false,
    private: false,
    addInitializer: initialize => initializers.push(initialize)
  });
  ctx.plugin(CodexStyleData);
}
