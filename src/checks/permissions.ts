import fs from 'node:fs/promises';

import { CategoryResult, ScanContext } from '../types.js';
import { createFinding, hasSensitiveName, relativePath, scoreCategory } from '../utils.js';

function formatMode(mode: number): string {
  return `0${(mode & 0o777).toString(8)}`;
}

export async function runPermissionsCheck(context: ScanContext): Promise<CategoryResult> {
  const findings = [];

  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    findings.push(
      createFinding({
        category: 'permissions',
        severity: 'critical',
        title: 'Scanner is running as root',
        description: 'Root execution increases the blast radius of a compromised skill or workspace.',
        recommendation: 'Run the agent and the scanner under a non-root user account.'
      })
    );
  }

  try {
    const rootStats = await fs.stat(context.rootPath);
    const rootMode = rootStats.mode & 0o777;

    if ((rootMode & 0o002) !== 0) {
      findings.push(
        createFinding({
          category: 'permissions',
          severity: 'high',
          title: 'Workspace directory is world-writable',
          file: '.',
          pattern: formatMode(rootMode),
          recommendation: 'Tighten workspace directory permissions to avoid untrusted local modification.'
        })
      );
    } else if ((rootMode & 0o007) !== 0) {
      findings.push(
        createFinding({
          category: 'permissions',
          severity: 'medium',
          title: 'Workspace directory is accessible to other users',
          file: '.',
          pattern: formatMode(rootMode),
          recommendation: 'Restrict workspace permissions so only the owning user can browse sensitive files.'
        })
      );
    }
  } catch {
    return scoreCategory('permissions', findings, 'Unable to read workspace permissions.');
  }

  const sensitiveFiles = context.files.filter((filePath) => hasSensitiveName(filePath));

  for (const filePath of sensitiveFiles) {
    try {
      const stats = await fs.stat(filePath);
      const mode = stats.mode & 0o777;
      const relative = relativePath(context.rootPath, filePath);

      if ((mode & 0o004) !== 0) {
        findings.push(
          createFinding({
            category: 'permissions',
            severity: 'high',
            title: 'Sensitive file is world-readable',
            file: relative,
            pattern: formatMode(mode),
            recommendation: 'Limit sensitive files to owner-only access, usually mode 0600 or 0640.'
          })
        );
      } else if ((mode & 0o040) !== 0) {
        findings.push(
          createFinding({
            category: 'permissions',
            severity: 'medium',
            title: 'Sensitive file is group-readable',
            file: relative,
            pattern: formatMode(mode),
            recommendation: 'Review group access for sensitive files and remove it when not strictly necessary.'
          })
        );
      }
    } catch {
      continue;
    }
  }

  const summary =
    findings.length === 0
      ? 'Workspace and sensitive file permissions look reasonably locked down.'
      : `Detected ${findings.length} permission-related finding${findings.length === 1 ? '' : 's'}.`;

  return scoreCategory('permissions', findings, summary, {
    sensitiveFilesChecked: sensitiveFiles.length
  });
}

