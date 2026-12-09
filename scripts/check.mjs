import { readdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

for (const folder of ['capture', 'reconstruction', 'casebook', 'capsule', 'cli', 'tests', 'fixtures', 'examples', 'scripts']) {
  const files = await readdir(new URL('../' + folder, import.meta.url));
  for (const filename of files.filter(value => value.endsWith('.mjs')).sort()) {
    const target = join(folder, filename);
    const result = spawnSync(process.execPath, ['--check', target], { stdio: 'inherit' });
    if (result.error) {
      throw result.error;
    }
    if (result.status !== 0) {
      process.exit(result.status ?? 1);
    }
  }
}
