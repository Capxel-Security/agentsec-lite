import { CategoryResult, ScanContext } from '../types.js';
import {
  createFinding,
  looksLikeEnvReference,
  relativePath,
  scoreCategory,
  toJsonValue,
  truncate,
  walkObject
} from '../utils.js';
import { collectSecretMatches } from './secrets.js';

function looksSensitiveKey(key: string): boolean {
  return /(?:api[_-]?key|token|secret|password)/i.test(key);
}

export async function runConfigCheck(context: ScanContext): Promise<CategoryResult> {
  const findings = [];
  const configFiles = [...context.fileContents.entries()].filter(
    ([filePath]) => filePath.toLowerCase().endsWith('openclaw.json')
  );

  for (const [filePath, content] of configFiles) {
    const parsed = toJsonValue(content);

    if (!parsed) {
      continue;
    }

    let remoteAccessEnabled = false;
    let authTokenFound = false;
    let strongAuthToken = false;

    walkObject(parsed, (pathParts, value) => {
      const key = pathParts[pathParts.length - 1] ?? '';
      const normalizedPath = pathParts.join('.').toLowerCase();

      if (normalizedPath.includes('remoteaccess.enabled') && value === true) {
        remoteAccessEnabled = true;
      }

      if (typeof value === 'string') {
        if (/auth.?token/i.test(key)) {
          authTokenFound = true;
          strongAuthToken = value.length >= 24 && !/^(?:changeme|default|password|secret)$/i.test(value);
        }

        if (!looksSensitiveKey(key)) {
          return;
        }

        if (looksLikeEnvReference(value)) {
          return;
        }

        const secretMatches = collectSecretMatches(value);
        const pathLooksProviderSpecific = /(openai|anthropic|aws|github|stripe|provider)/i.test(normalizedPath);

        if (secretMatches.length > 0 || (pathLooksProviderSpecific && value.length >= 16)) {
          findings.push(
            createFinding({
              category: 'config',
              severity: 'high',
              title: 'Plaintext credential stored in config',
              file: relativePath(context.rootPath, filePath),
              pattern: `${normalizedPath}=${truncate(value, 36)}`,
              recommendation: 'Reference credentials from environment variables instead of storing them directly in openclaw.json.'
            })
          );
        }
      }

      if (normalizedPath.endsWith('allowunauthenticated') && value === true) {
        findings.push(
          createFinding({
            category: 'config',
            severity: 'critical',
            title: 'Remote access allows unauthenticated requests',
            file: relativePath(context.rootPath, filePath),
            recommendation: 'Require authentication for all remote access paths and rotate any exposed tokens.'
          })
        );
      }
    });

    if (remoteAccessEnabled && (!authTokenFound || !strongAuthToken)) {
      findings.push(
        createFinding({
          category: 'config',
          severity: 'high',
          title: 'Remote access is enabled without a strong auth token',
          file: relativePath(context.rootPath, filePath),
          recommendation: 'Require a long random token or disable remote access entirely.'
        })
      );
    }
  }

  const summary =
    findings.length === 0
      ? configFiles.length === 0
        ? 'No openclaw.json file found to harden.'
        : 'Config files do not show obvious plaintext credentials or weak remote access settings.'
      : `Detected ${findings.length} configuration hardening finding${findings.length === 1 ? '' : 's'}.`;

  return scoreCategory('config', findings, summary, {
    configsChecked: configFiles.length
  });
}

