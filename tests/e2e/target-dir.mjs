import { execFileSync } from 'node:child_process';
import path from 'node:path';

export function resolveCargoTargetDir(root) {
  try {
    const meta = JSON.parse(
      execFileSync('cargo', ['metadata', '--no-deps', '--format-version=1'], {
        cwd: root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      })
    );
    if (meta && typeof meta.target_directory === 'string' && meta.target_directory.length > 0) {
      return meta.target_directory;
    }
  } catch {
    // Fall back when cargo metadata is unavailable
  }
  if (process.env.CARGO_TARGET_DIR) {
    return path.resolve(root, process.env.CARGO_TARGET_DIR);
  }
  return path.join(root, 'target');
}
