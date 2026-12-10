import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, open, readdir, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { DIGEST_PATTERN, reject, sha256 } from '../capture/layout.mjs';

const NAMESPACES = new Set(['captures', 'capsules', 'pins', 'retention', 'archives', 'retained', 'supplements']);

function folderPath(casePath, namespace) {
  if (!NAMESPACES.has(namespace)) {
    reject('OBJECT_NAMESPACE', 'Unknown case object namespace');
  }
  return join(casePath, namespace);
}

function objectPath(casePath, namespace, digest) {
  if (typeof digest !== 'string' || !DIGEST_PATTERN.test(digest)) {
    reject('OBJECT_ID', 'Expected a lowercase SHA-256 object identifier');
  }
  return join(folderPath(casePath, namespace), digest);
}

export async function readBounded(path, maxBytes, options = {}) {
  const observed = options.internal ? await lstat(path) : await stat(path);
  if (!observed.isFile()) {
    reject(options.internal ? 'OBJECT_TYPE' : 'INPUT_TYPE', 'Evidence must be a regular file');
  }
  const flags = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0)
    | (options.internal ? constants.O_NOFOLLOW ?? 0 : 0);
  const file = await open(path, flags);
  try {
    const before = await file.stat();
    if (!before.isFile()) {
      reject('INPUT_TYPE', 'Input must be a regular file');
    }
    if (before.size > maxBytes) {
      reject('INPUT_SIZE', 'Input exceeds the byte limit', { size: before.size, maximum: maxBytes });
    }
    const buffer = Buffer.alloc(before.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const result = await file.read(buffer, length, buffer.length - length, length);
      if (!result.bytesRead) {
        break;
      }
      length += result.bytesRead;
    }
    const after = await file.stat();
    if (length !== before.size || after.size !== before.size) {
      reject('INPUT_CHANGED', 'Input changed while being read');
    }
    // The mtime/ctime stability check guards caller-supplied input files.
    // Internal content-addressed objects are verified by their SHA-256 after
    // reading; during concurrent first publication a racing hard-link stage
    // cleanup legitimately bumps the shared inode ctime without changing bytes.
    if (!options.internal
        && (after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs)) {
      reject('INPUT_CHANGED', 'Input changed while being read');
    }
    return buffer.subarray(0, length);
  } finally {
    await file.close();
  }
}

export async function listObjects(casePath, namespace, limit) {
  const folder = folderPath(casePath, namespace);
  let entries;
  try {
    entries = await readdir(folder);
  } catch (error) {
    if (error.code === 'ENOENT') {
      return [];
    }
    throw error;
  }
  const names = entries.filter(name => DIGEST_PATTERN.test(name));
  if (names.length > limit) {
    reject('CASE_COUNT', 'Case exceeds the stored object count limit', { limit, namespace });
  }
  return names.sort();
}

export async function readObject(casePath, namespace, digest, maxBytes) {
  const path = objectPath(casePath, namespace, digest);
  const data = await readBounded(path, maxBytes, { internal: true });
  if (sha256(data) !== digest) {
    reject('OBJECT_DIGEST', 'Stored bytes do not match the content address', { digest, namespace });
  }
  return data;
}

async function syncDirectory(path) {
  if (process.platform === 'win32') {
    return;
  }
  const folder = await open(path, 'r');
  try {
    await folder.sync();
  } finally {
    await folder.close();
  }
}

async function installObject(casePath, namespace, data, digest) {
  const folder = folderPath(casePath, namespace);
  const target = objectPath(casePath, namespace, digest);
  const temporary = join(folder, '.stage-' + randomUUID());
  await mkdir(folder, { recursive: true, mode: 0o700 });
  const staged = await open(temporary, 'wx', 0o600);
  try {
    try {
      await staged.writeFile(data);
      await staged.sync();
    } finally {
      await staged.close();
    }

    try {
      // An existing digest is immutable. A hard link makes the full staged
      // object visible in one operation without replacing a concurrent writer.
      await link(temporary, target);
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
      const existing = await readObject(casePath, namespace, digest, data.length);
      if (!existing.equals(data)) {
        reject('OBJECT_COLLISION', 'Different bytes share the same content address', { digest, namespace });
      }
      await syncDirectory(folder);
      await syncDirectory(casePath);
      return 'present';
    }

    await syncDirectory(folder);
    await syncDirectory(casePath);
    return 'stored';
  } finally {
    await unlink(temporary);
  }
}

export async function putObject(casePath, namespace, data) {
  const digest = sha256(data);
  const status = await installObject(casePath, namespace, data, digest);
  return { digest, status };
}

// Removes one content-addressed object and durably syncs the directory change.
// Missing objects are reported as 'absent' so purge phases stay idempotent:
// a retry after an interruption must converge instead of failing on ENOENT.
export async function removeObject(casePath, namespace, digest) {
  const path = objectPath(casePath, namespace, digest);
  try {
    await unlink(path);
  } catch (error) {
    if (error.code !== 'ENOENT') {
      throw error;
    }
    return { digest, status: 'absent' };
  }
  await syncDirectory(folderPath(casePath, namespace));
  await syncDirectory(casePath);
  return { digest, status: 'removed' };
}
