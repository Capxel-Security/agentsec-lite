import path from 'node:path';

import { CategoryResult, ScanContext, Severity } from '../types.js';
import { createFinding, lineNumberAt, relativePath, scoreCategory, truncate, uniqueBy } from '../utils.js';

interface RuntimeRule {
  title: string;
  severity: Severity;
  regex: RegExp;
  recommendation: string;
}

const RUNTIME_RULES: RuntimeRule[] = [
  {
    title: 'Sandbox mode is set to danger-full-access',
    severity: 'high',
    regex: /danger-full-access/g,
    recommendation: 'Use a more restrictive sandbox mode wherever possible.'
  },
  {
    title: 'Approval policy is set to never',
    severity: 'medium',
    regex: /approval(?:_|\s)?policy[^\n:=]*[:=]\s*["']?never\b/gi,
    recommendation: 'Require approvals for risky tool execution when possible.'
  },
  {
    title: 'Sandbox is explicitly disabled',
    severity: 'high',
    regex: /sandbox(?:_|\s)?(?:mode|enabled)?[^\n:=]*[:=]\s*(?:false|off|disabled)\b/gi,
    recommendation: 'Enable sandboxing to reduce the impact of unsafe commands or compromised skills.'
  },
  {
    title: 'Unrestricted shell access is documented in workspace files',
    severity: 'medium',
    regex: /unrestricted shell access|full shell access/gi,
    recommendation: 'Document and constrain shell access expectations to the minimum needed capability.'
  }
];

function isRuntimeCandidate(filePath: string): boolean {
  return /\.(?:json|ya?ml|toml|md|sh|ts|js|mjs|cjs|conf|ini)$/i.test(filePath) || path.basename(filePath).startsWith('.');
}

export async function runRuntimeCheck(context: ScanContext): Promise<CategoryResult> {
  const findings = [];
  const runtimeFiles = [...context.fileContents.entries()].filter(([filePath]) => isRuntimeCandidate(filePath));
  const cronFiles = context.files.filter((filePath) => /(^|\/)(?:cron|crontab)(\/|$)|\.cron$/i.test(filePath));

  for (const [filePath, content] of runtimeFiles) {
    for (const rule of RUNTIME_RULES) {
      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      let match: RegExpExecArray | null;
      let count = 0;

      while ((match = regex.exec(content)) !== null) {
        findings.push(
          createFinding({
            category: 'runtime',
            severity: rule.severity,
            title: rule.title,
            file: relativePath(context.rootPath, filePath),
            line: lineNumberAt(content, match.index),
            pattern: truncate(match[0], 64),
            recommendation: rule.recommendation
          })
        );

        count += 1;

        if (count >= 2) {
          break;
        }
      }
    }
  }

  for (const cronFile of cronFiles.slice(0, 3)) {
    findings.push(
      createFinding({
        category: 'runtime',
        severity: 'low',
        title: 'Scheduled task definition detected',
        file: relativePath(context.rootPath, cronFile),
        recommendation: 'Review cron jobs for privilege level, command safety, and network exposure.'
      })
    );
  }

  const uniqueFindings = uniqueBy(findings, (finding) => `${finding.file}:${finding.line}:${finding.title}`);
  const summary =
    uniqueFindings.length === 0
      ? 'No obvious runtime policy or sandbox warnings were detected.'
      : `Detected ${uniqueFindings.length} runtime security finding${uniqueFindings.length === 1 ? '' : 's'}.`;

  return scoreCategory('runtime', uniqueFindings, summary, {
    runtimeFilesScanned: runtimeFiles.length,
    cronFilesDetected: cronFiles.length
  });
}

