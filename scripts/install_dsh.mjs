import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const name = 'dsh-mcp-shield';
const source = fileURLToPath(new URL('../plugins/dsh-mcp-shield/', import.meta.url));
const args = process.argv.slice(2);
const profile = args[0] ?? process.env.DSH_PROFILE ?? 'desktop';

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
}

function install() {
  if (args.length > 1 || !/^[a-z\d][a-z\d_.-]*$/i.test(profile)) {
    throw new Error('用法：node scripts/install_dsh.mjs [DSH profile 名称]');
  }
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
  const profileDir = path.join(home, 'profiles', profile);
  const manifest = path.join(profileDir, 'package.json');
  const modules = path.join(profileDir, 'node_modules');
  const link = path.join(modules, name);
  const plugin = readJson(path.join(source, 'package.json'));
  if (plugin.name !== name || !fs.existsSync(fileURLToPath(
    new URL('./shield_supervisor.py', import.meta.url)))) {
    throw new Error('请先完整解压 ZIP，再从解压目录运行安装命令');
  }
  if (!fs.existsSync(manifest) || !fs.existsSync(modules)) {
    throw new Error('找不到已初始化的 DSH profile，请先打开 DSH 一次');
  }
  const data = readJson(manifest);
  const bundles = data.dsh?.profile?.bundles;
  if (!Array.isArray(bundles) || !data.dependencies
      || typeof data.dependencies !== 'object' || Array.isArray(data.dependencies)) {
    throw new Error('当前 DSH profile 格式不受此安装器支持');
  }
  const before = fs.lstatSync(link, { throwIfNoEntry: false });
  if (before && !before.isSymbolicLink()) {
    throw new Error('该插件已有非链接安装，请先通过 DSH 卸载旧版');
  }
  const suffix = `${Date.now()}-${process.pid}`;
  const stage = `${link}.new-${suffix}`;
  const old = `${link}.bak-${suffix}`;
  const pending = `${manifest}.new-${suffix}`;
  const backup = `${manifest}.bak-mcpshield-${suffix}`;
  data.dependencies[name] = `link:${path.relative(profileDir, source).split(path.sep).join('/')}`;
  if (!bundles.includes(name)) bundles.push(name);
  fs.copyFileSync(manifest, backup, fs.constants.COPYFILE_EXCL);
  let movedOld = false;
  let installed = false;
  try {
    fs.writeFileSync(pending, `${JSON.stringify(data, null, 2)}\n`, { flag: 'wx' });
    fs.symlinkSync(source, stage, process.platform === 'win32' ? 'junction' : 'dir');
    if (before) {
      fs.renameSync(link, old);
      movedOld = true;
    }
    fs.renameSync(stage, link);
    installed = true;
    fs.renameSync(pending, manifest);
  } catch (error) {
    if (installed) fs.unlinkSync(link);
    if (movedOld) fs.renameSync(old, link);
    throw error;
  } finally {
    if (fs.lstatSync(stage, { throwIfNoEntry: false })) fs.unlinkSync(stage);
    fs.rmSync(pending, { force: true });
  }
  if (movedOld) fs.unlinkSync(old);
  console.log(`MCP Shield v${plugin.mcpShieldRelease} 已注册到 DSH profile ${profile}。`);
  console.log('保留当前解压目录。启动 DSH 后在 MCP-Shield 面板接线。');
  console.log(`原 profile 已备份至 ${backup}`);
}

try {
  install();
} catch (error) {
  console.error(`安装未完成：${error.message}`);
  process.exitCode = 1;
}
