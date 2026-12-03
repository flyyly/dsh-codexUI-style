import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { readFileSync, appendFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { apply as applySkillsHost } from './skills-host.js';
import { applyEnvironmentService } from './community-environment.js';
import { applySshHost } from './ssh-host.js';
import { applyDataHost } from './data-host.js';

// 诊断日志：写入临时目录，便于在无法打开控制台时定位宿主半启动失败。
function hostLog(step, error) {
  try {
    const detail = error ? (error && error.stack ? error.stack : String(error)) : '';
    appendFileSync(join(tmpdir(), 'codex-style-host.log'), '[' + new Date().toISOString() + '] ' + step + (detail ? ' :: ' + detail : '') + '\n', 'utf8');
  } catch {}
}

// 内置 SSH 引擎（vendored 自 dsh-ssh-toolkit，MIT）：打包为单文件 CJS，
// 运行时只把 @deepseek-ai/* 交给宿主 SDK（installAnchor）解析，其余依赖已内联。
// 这样远端会话的 bash/read/write/edit/glob/grep 路由、占位目录与文件面板都不再需要外部插件。
function loadSshEngine(anchor) {
  const fromSdk = createRequire(anchor);
  const fromSelf = createRequire(import.meta.url);
  const requireFrom = id => {
    if (id === 'cpu-features') { try { return fromSelf(id); } catch { return {}; } }
    try { return fromSdk(id); } catch { return fromSelf(id); }
  };
  const file = join(dirname(fileURLToPath(import.meta.url)), 'ssh-engine.cjs');
  const code = readFileSync(file, 'utf8');
  const mod = { exports: {} };
  new Function('require', 'module', 'exports', '__filename', '__dirname', code)(requireFrom, mod, mod.exports, file, dirname(file));
  return mod.exports;
}

export const name = 'codex-style';
export const inject = ['profileContext'];
export async function apply(ctx) {
  hostLog('apply:start profile=' + String(ctx.profileContext && ctx.profileContext.installAnchor));
  // 外部 profile 与日常手动安装都使用当前 runtime 的 SDK，避免复制或安装另一份宿主。
  const require = createRequire(ctx.profileContext.installAnchor);
  const { Remote, TypertRemoteService } = await import(pathToFileURL(require.resolve('@deepseek-ai/dsh-typert-protocol')).href);
  // 内置 SSH 引擎：sshPool 服务、远端工具路由（agent/created 钩子）、占位目录清理。
  try { loadSshEngine(ctx.profileContext.installAnchor).apply(ctx, {}); hostLog('engine:ok'); }
  catch (error) { hostLog('engine:fail', error); }
  // 只读运行环境判定：只读受管安装标记与 profileContext，不扫描用户配置、不写文件。
  applyEnvironmentService(ctx, { Remote, TypertRemoteService });
  // 只读技能目录/正文：复用宿主 SkillRegistry，不新增发现、启停或写文件能力。
  applySkillsHost(ctx, { Remote, TypertRemoteService });
  // SSH 主机与远端目录：读已有主机配置，复用 sshPool，供「工作位置/项目」选择器使用。
  try { applySshHost(ctx, { Remote, TypertRemoteService }); hostLog('sshHost:ok'); }
  catch (error) { hostLog('sshHost:fail', error); }
  // 归档聊天删除：宿主侧清理会话存储并同步工作区注册表。
  try { applyDataHost(ctx, { Remote, TypertRemoteService }); hostLog('dataHost:ok'); }
  catch (error) { hostLog('dataHost:fail', error); }
  hostLog('apply:done');
}
