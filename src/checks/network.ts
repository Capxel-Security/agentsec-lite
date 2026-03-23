import { CategoryResult, ScanContext } from '../types.js';
import {
  createFinding,
  relativePath,
  runCommand,
  scoreCategory,
  toJsonValue,
  truncate,
  walkObject
} from '../utils.js';

const DEFAULT_TOKEN_PATTERN = /^(?:changeme|default|password|secret|token|openclaw)$/i;

export async function runNetworkCheck(context: ScanContext): Promise<CategoryResult> {
  const findings = [];
  const configFiles = [...context.fileContents.entries()].filter(
    ([filePath]) => filePath.toLowerCase().endsWith('openclaw.json')
  );
  const discoveredPorts = new Set<number>();

  for (const [filePath, content] of configFiles) {
    const parsed = toJsonValue(content);

    if (!parsed) {
      continue;
    }

    let sawGatewayBinding = false;

    walkObject(parsed, (pathParts, value) => {
      const key = pathParts[pathParts.length - 1]?.toLowerCase() ?? '';
      const fullPath = pathParts.join('.').toLowerCase();

      if (typeof value === 'string') {
        if ((key === 'host' || key === 'bind') && fullPath.includes('gateway')) {
          sawGatewayBinding = true;

          if (['0.0.0.0', '::', '*'].includes(value.trim())) {
            findings.push(
              createFinding({
                category: 'network',
                severity: 'critical',
                title: 'Gateway bound to all network interfaces',
                file: relativePath(context.rootPath, filePath),
                pattern: value,
                recommendation: 'Bind the gateway to 127.0.0.1 unless you have a hardened remote access layer.'
              })
            );
          }
        }

        if (key.includes('token') && (fullPath.includes('gateway') || fullPath.includes('auth'))) {
          if (value.length < 24 || DEFAULT_TOKEN_PATTERN.test(value)) {
            findings.push(
              createFinding({
                category: 'network',
                severity: 'high',
                title: 'Gateway auth token appears weak',
                file: relativePath(context.rootPath, filePath),
                pattern: truncate(value, 24),
                recommendation: 'Use a long, random auth token and avoid defaults or human-memorable values.'
              })
            );
          }
        }

        if ((key === 'url' || key === 'endpoint') && fullPath.includes('tunnel')) {
          if (value.startsWith('http://') || value.startsWith('ws://')) {
            findings.push(
              createFinding({
                category: 'network',
                severity: 'high',
                title: 'Tunnel connection is unencrypted',
                file: relativePath(context.rootPath, filePath),
                pattern: value,
                recommendation: 'Use TLS-protected tunnel URLs such as https:// or wss://.'
              })
            );
          }
        }
      }

      if (typeof value === 'number' && Number.isInteger(value) && key === 'port') {
        discoveredPorts.add(value);
      }
    });

    if (!sawGatewayBinding) {
      continue;
    }
  }

  if (discoveredPorts.size > 0) {
    const lsofResult = runCommand('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN'], context.rootPath);

    if (lsofResult.status === 0) {
      const output = lsofResult.stdout;

      for (const port of discoveredPorts) {
        const wildcardPattern = new RegExp(`(?:\\*|0\\.0\\.0\\.0|::):${port}\\b`);

        if (wildcardPattern.test(output)) {
          findings.push(
            createFinding({
              category: 'network',
              severity: 'high',
              title: 'Agent-related port is listening on all interfaces',
              pattern: String(port),
              recommendation: 'Restrict listening services to localhost or place them behind authenticated network controls.'
            })
          );
        }
      }
    }
  }

  const summary =
    findings.length === 0
      ? configFiles.length === 0
        ? 'No openclaw.json gateway config found to audit for network exposure.'
        : 'No obvious gateway exposure or weak network settings were detected.'
      : `Detected ${findings.length} network exposure finding${findings.length === 1 ? '' : 's'}.`;

  return scoreCategory('network', findings, summary, {
    configsChecked: configFiles.length,
    portsInspected: discoveredPorts.size
  });
}
