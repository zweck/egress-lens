// The Python launcher on Windows and python3 on Unix share the same builder.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('./networks.py', import.meta.url));
const choices = process.platform === 'win32'
  ? [['py', '-3'], ['python'], ['python3']]
  : [['python3'], ['python']];
const python = choices.find(([bin, ...args]) =>
  spawnSync(bin, [...args, '-I', '-c', 'import sys; sys.exit(sys.version_info < (3, 9))'], {
    stdio: 'ignore', windowsHide: true, timeout: 8000,
  }).status === 0,
);
if (!python) {
  console.error('Install Python 3.9 or later to build the optional network directory.');
  process.exitCode = 1;
} else {
  const [bin, ...args] = python;
  const result = spawnSync(bin, [...args, '-I', script], { stdio: 'inherit', windowsHide: true });
  if (result.error) console.error(result.error.message);
  process.exitCode = result.status ?? 1;
}
