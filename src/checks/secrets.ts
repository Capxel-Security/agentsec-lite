import path from 'node:path';

import { CategoryResult, ScanContext, Severity } from '../types.js';
import { createFinding, lineNumberAt, relativePath, runCommand, scoreCategory, truncate, uniqueBy } from '../utils.js';
import { SECRET_PATTERNS } from '../patterns/secret-patterns.js';

export interface SecretMatch {
  provider: string;
  value: string;
  index: number;
  line: number;
  severity: Severity;
  recommendation: string;
}

export function collectSecretMatches(content: string): SecretMatch[] {
  const matches: SecretMatch[] = [];

  for (const pattern of SECRET_PATTERNS) {
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    let match: RegExpExecArray | null;

    while ((match = regex.exec(content)) !== null) {
      const value = match[1] ?? match[0];
      matches.push({
        provider: pattern.provider,
        value,
        index: match.index,
        line: lineNumberAt(content, match.index),
        severity: pattern.severity,
        recommendation: pattern.recommendation
      });

      if (matches.length >= 100) {
        return matches;
      }
    }
  }

  return matches;
}

export async function runSecretsCheck(context: ScanContext): Promise<CategoryResult> {
  const findings = [];
  const trackedFiles = new Set<string>();
  const trackedResult = runCommand('git', ['ls-files'], context.rootPath);

  if (trackedResult.status === 0) {
    for (const filePath of trackedResult.stdout.split(/\r?\n/).filter(Boolean)) {
      trackedFiles.add(filePath);
    }
  }

  for (const [filePath, content] of context.fileContents) {
    const matches = collectSecretMatches(content).slice(0, 3);
    const relative = relativePath(context.rootPath, filePath);
    const isTracked = trackedFiles.has(relative);
    const isSkillFile = path.basename(filePath) === 'SKILL.md';

    for (const match of matches) {
      findings.push(
        createFinding({
          category: 'secrets',
          severity: isTracked && match.severity !== 'critical' ? 'high' : match.severity,
          title: isTracked ? `${match.provider} found in git-tracked file` : `${match.provider} found in file`,
          description: isSkillFile
            ? `Potential ${match.provider} exposure detected inside a SKILL.md file.`
            : `Potential ${match.provider} exposure detected in a workspace file.`,
          file: relative,
          line: match.line,
          pattern: truncate(match.value, 48),
          recommendation: match.recommendation
        })
      );

      if (isSkillFile) {
        findings.push(
          createFinding({
            category: 'secrets',
            severity: 'high',
            title: 'Secrets should not appear in SKILL.md files',
            file: relative,
            line: match.line,
            recommendation: 'Reference environment variables in skill instructions instead of embedding secrets directly.'
          })
        );
      }
    }
  }

  const uniqueFindings = uniqueBy(findings, (finding) => `${finding.file}:${finding.line}:${finding.title}`);
  const summary =
    uniqueFindings.length === 0
      ? 'No obvious secrets detected in scanned text files.'
      : `Detected ${uniqueFindings.length} potential secret exposure finding${uniqueFindings.length === 1 ? '' : 's'}.`;

  return scoreCategory('secrets', uniqueFindings, summary, {
    filesScanned: context.fileContents.size
  });
}
