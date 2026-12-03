import { build } from 'esbuild';
import { readFileSync, writeFileSync } from 'node:fs';

await build({
  entryPoints: ['lib/ssh-engine-src/index.js'],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  outfile: 'lib/ssh-engine.cjs',
  external: ['@deepseek-ai/*', 'cpu-features', '*.node'],
  logLevel: 'warning'
});

// ssh2 用一段固定的测试私钥探测 Ed25519 支持。打包结果里不应留下私钥字符串，
// 改成运行时生成临时密钥，行为等价。
let code = readFileSync('lib/ssh-engine.cjs', 'utf8');
const marker = /const key = "-----BEGIN PRIVATE KEY-----[^"]*-----END PRIVATE KEY-----";/;
if (marker.test(code)) {
  code = code.replace(
    marker,
    'const { privateKey: ed25519Key } = crypto2.generateKeyPairSync("ed25519");\n' +
    '      const key = ed25519Key.export({ type: "pkcs8", format: "pem" });'
  );
}
writeFileSync('lib/ssh-engine.cjs', code);
console.log('built lib/ssh-engine.cjs');
