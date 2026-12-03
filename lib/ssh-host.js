// SSH 主机与远端目录桥接：把已有的 SSH 主机配置（dsh_ssh_hosts）与宿主 SSH 连接池
// 暴露给本插件客户端，作为插件自身的一部分，不依赖其它插件的客户端 bundle。
// 只向客户端返回主机展示信息（名称/地址/端口/用户），口令与私钥始终留在宿主侧。
import { readFileSync } from 'node:fs';
import { writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { mkdir } from 'node:fs/promises';
import os from 'node:os';

const HOSTS_RELATIVE = ['storages', 'dsh_ssh_hosts.json'];

// 与 SSH 引擎一致：DSH_HOME 优先，其次 ~/.dsh。不要用 profileContext.home（那是 profile 目录）。
function dshHome(ctx) {
  const fromEnv = process.env.DSH_HOME;
  if (typeof fromEnv === 'string' && fromEnv !== '') return fromEnv;
  const profileHome = ctx && ctx.profileContext && typeof ctx.profileContext.home === 'string' ? ctx.profileContext.home : '';
  if (profileHome && profileHome.endsWith('dsh')) return profileHome;
  return join(os.homedir(), '.dsh');
}

function readDocument(home) {
  if (typeof home !== 'string' || home === '') return null;
  try { return JSON.parse(readFileSync(join(home, ...HOSTS_RELATIVE), 'utf8')); }
  catch { return null; }
}

function readHostsDocument(home) {
  const doc = readDocument(home);
  const table = doc && doc.tables && doc.tables.hosts;
  return table && typeof table === 'object' ? table : {};
}

function writeDocument(home, doc) {
  const dir = join(home, 'storages');
  try { mkdirSync(dir, { recursive: true }); } catch {}
  writeFileSync(join(home, ...HOSTS_RELATIVE), JSON.stringify(doc, null, 2), 'utf8');
}

function remoteRoot(home) {
  if (process.env.DSH_SSH_REMOTE_ROOT) return process.env.DSH_SSH_REMOTE_ROOT;
  const dshHome = process.env.DSH_HOME || home;
  return join(String(dshHome), 'remote');
}

function encodeRemotePath(remotePath) {
  return Buffer.from(String(remotePath), 'utf8').toString('base64url');
}

/** 远端绝对路径 → 本地占位目录（与 dsh-ssh-toolkit 的编码保持一致）。 */
function mapRemoteToLocal(hostId, remotePath, home) {
  return join(remoteRoot(home), String(hostId), encodeRemotePath(remotePath));
}

function displayHost(id, entry) {
  const auth = entry.auth && typeof entry.auth === 'object' ? entry.auth : {};
  return {
    id,
    name: typeof entry.name === 'string' ? entry.name : '',
    host: typeof entry.host === 'string' ? entry.host : '',
    port: typeof entry.port === 'number' ? entry.port : 22,
    user: typeof entry.user === 'string' ? entry.user : '',
    authType: auth.type === 'key' ? 'key' : 'password',
    keyPath: typeof auth.privateKeyPath === 'string' ? auth.privateKeyPath : '',
    hasPassword: typeof auth.password === 'string' && auth.password.length > 0,
    ...(typeof entry.proxyJump === 'string' && entry.proxyJump ? { proxyJump: entry.proxyJump } : {})
  };
}

function workspaceTitle(remotePath) {
  const parts = String(remotePath).split('/').filter(Boolean);
  return parts.length ? parts[parts.length - 1] : 'root';
}

/**
 * 注册只读/低风险 Remote 服务 codexStyleSsh：
 * listHosts / resolveRemoteHome / listRemoteDir / createPlaceholder。
 * 依赖宿主的 sshPool 服务（由 dsh-ssh-toolkit 提供）；不可用时给出明确错误。
 */
export function applySshHost(ctx, { Remote, TypertRemoteService }) {
  const initializers = [];
  let pool = null;
  let registry = null;
  try { ctx.inject(['sshPool'], scope => { pool = scope.sshPool; }); } catch {}
  try { ctx.inject(['workspaceRegistry'], scope => { registry = scope.workspaceRegistry; }); } catch {}

  const home = () => dshHome(ctx);
  const requirePool = () => {
    if (!pool || typeof pool.acquire !== 'function') {
      throw new Error('SSH 连接池不可用：请确认 dsh-ssh-toolkit 已安装并启用');
    }
    return pool;
  };
  const requireHost = hostId => {
    const table = readHostsDocument(home());
    const entry = table && table[hostId];
    if (!entry) throw new Error('SSH 主机未配置：' + String(hostId));
    return entry;
  };

  class CodexStyleSsh extends TypertRemoteService {
    constructor(inner) {
      super(inner, 'codexStyleSsh');
      for (const initialize of initializers) initialize.call(this);
    }

    listHosts(request) {
      request = request || {};
      const table = readHostsDocument(home());
      const hosts = {};
      for (const [id, entry] of Object.entries(table)) {
        if (entry && typeof entry === 'object') hosts[id] = displayHost(id, entry);
      }
      return { hosts };
    }

    async resolveRemoteHome(request) {
      request = request || {};
      const entry = requireHost(request.hostId);
      const connection = await requirePool().acquire(entry);
      const result = await connection.exec('echo $HOME', { timeoutMs: 15000 });
      const value = String(result && result.stdout ? result.stdout : '').trim();
      if (!result || result.code !== 0 || !value.startsWith('/')) {
        const detail = result && result.stderr ? String(result.stderr).trim() : '';
        throw new Error('读取远端 HOME 失败' + (detail ? '：' + detail : ''));
      }
      return value;
    }

    async listRemoteDir(request) {
      request = request || {};
      const entry = requireHost(request.hostId);
      const target = String(request.path || '');
      if (!target) throw new Error('远端路径不能为空');
      const connection = await requirePool().acquire(entry);
      const fs = await connection.fs();
      const entries = await fs.listDir(target);
      return (Array.isArray(entries) ? entries : []).map(item => ({
        name: item.name,
        type: item.type,
        size: item.size,
        mtime: item.mtime
      }));
    }

    async createPlaceholder(request) {
      request = request || {};
      const hostId = request.hostId;
      requireHost(hostId);
      const target = String(request.remotePath || '');
      if (!target.startsWith('/')) throw new Error('远端路径必须是绝对路径');
      const localPath = mapRemoteToLocal(hostId, target, home());
      await mkdir(localPath, { recursive: true });
      let workspaceId = null;
      if (registry && typeof registry.create === 'function') {
        const entity = await registry.create(localPath, workspaceTitle(target));
        workspaceId = entity && typeof entity.id === 'string' ? entity.id : null;
      }
      return { localPath, hostId: String(hostId), remotePath: target, workspaceId };
    }

    saveHost(request) {
      request = request || {};
      const patch = request.patch && typeof request.patch === 'object' ? request.patch : {};
      const id = String(request.id || patch.id || '').trim();
      if (!id) throw new Error('主机名称（ID）不能为空');
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(id)) throw new Error('主机 ID 只能用字母、数字、点、下划线、短横线');
      const host = String(patch.host || '').trim();
      if (!host) throw new Error('主机地址不能为空');
      const doc = readDocument(home()) || { unit: { name: 'dsh_ssh_hosts', version: 1 }, global: null, tables: {} };
      if (!doc.tables || typeof doc.tables !== 'object') doc.tables = {};
      if (!doc.tables.hosts || typeof doc.tables.hosts !== 'object') doc.tables.hosts = {};
      const previous = doc.tables.hosts[id] && typeof doc.tables.hosts[id] === 'object' ? doc.tables.hosts[id] : {};
      const authInput = patch.auth && typeof patch.auth === 'object' ? patch.auth : {};
      const authType = authInput.type === 'key' ? 'key' : 'password';
      const auth = { type: authType };
      if (authType === 'key') {
        auth.privateKeyPath = String(authInput.privateKeyPath || (previous.auth && previous.auth.privateKeyPath) || '').trim();
      } else {
        const typed = typeof authInput.password === 'string' ? authInput.password : '';
        auth.password = typed || (previous.auth && previous.auth.password) || '';
      }
      const port = Number(patch.port || previous.port || 22);
      doc.tables.hosts[id] = {
        id,
        name: String(patch.name || previous.name || id).trim(),
        host,
        port: Number.isFinite(port) && port > 0 ? port : 22,
        user: String(patch.user || previous.user || '').trim(),
        auth,
        ...(String(patch.proxyJump || previous.proxyJump || '').trim()
          ? { proxyJump: String(patch.proxyJump || previous.proxyJump).trim() }
          : {})
      };
      writeDocument(home(), doc);
      return { ok: true, id };
    }

    deleteHost(request) {
      request = request || {};
      const id = String(request.id || '').trim();
      if (!id) throw new Error('缺少主机 ID');
      const doc = readDocument(home());
      if (doc && doc.tables && doc.tables.hosts && doc.tables.hosts[id]) {
        delete doc.tables.hosts[id];
        writeDocument(home(), doc);
      }
      return { ok: true };
    }

    async testConnection(request) {
      request = request || {};
      const id = request.id ? String(request.id) : '';
      const base = id ? requireHost(id) : {};
      const patch = request.patch && typeof request.patch === 'object' ? request.patch : {};
      const merged = { ...base, ...patch };
      if (!merged.host) throw new Error('主机地址不能为空');
      const connectionPool = requirePool();
      if (typeof connectionPool.testConnection !== 'function') throw new Error('测试连接不可用');
      const result = await connectionPool.testConnection(merged);
      return result && typeof result === 'object' ? result : { ok: true };
    }
  }

  for (const method of ['listHosts', 'resolveRemoteHome', 'listRemoteDir', 'createPlaceholder', 'saveHost', 'deleteHost', 'testConnection']) {
    Remote(CodexStyleSsh.prototype[method], {
      kind: 'method',
      name: method,
      static: false,
      private: false,
      addInitializer: initialize => initializers.push(initialize)
    });
  }
  ctx.plugin(CodexStyleSsh);
}
