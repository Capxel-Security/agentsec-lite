import fs from 'node:fs/promises';

import { CategoryResult, ScanContext, Severity } from '../types.js';
import { createFinding, lineNumberAt, relativePath, scoreCategory, truncate, uniqueBy } from '../utils.js';
import { collectSecretMatches } from './secrets.js';

interface DetectionRule {
  label: string;
  regex: RegExp;
  severity: Severity;
  recommendation: string;
}

const PII_RULES: DetectionRule[] = [
  {
    label: 'email address',
    regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
    severity: 'low',
    recommendation: 'Avoid storing personal email addresses in memory or log files unless required and protected.'
  },
  {
    label: 'phone number',
    regex: /\b(?:\+?1[-. ]?)?(?:\(?\d{3}\)?[-. ]?)\d{3}[-. ]\d{4}\b/g,
    severity: 'low',
    recommendation: 'Redact personal phone numbers from persisted memory files when possible.'
  },
  {
    label: 'US SSN',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    severity: 'medium',
    recommendation: 'Do not persist Social Security numbers in agent memory or logs.'
  }
];

function isMemoryFile(filePath: string): boolean {
  const normalized = filePath.toLowerCase();
  return (
    normalized.includes('/memory') ||
    normalized.includes('/memories') ||
    normalized.includes('/journal') ||
    normalized.includes('/daily') ||
    normalized.includes('/logs/') ||
    normalized.endsWith('.log') ||
    normalized.endsWith('.jsonl')
  );
}

function passesLuhn(candidate: string): boolean {
  const digits = candidate.replace(/\D/g, '');

  if (digits.length < 13 || digits.length > 19) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;

  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);

    if (Number.isNaN(digit)) {
      return false;
    }

    if (shouldDouble) {
      digit *= 2;

      if (digit > 9) {
        digit -= 9;
      }
    }

    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

export async function runMemoryCheck(context: ScanContext): Promise<CategoryResult> {
  const findings = [];
  const memoryFiles = context.files.filter((filePath) => isMemoryFile(filePath));
  const gitignoreContent = context.fileContents.get(`${context.rootPath}/.gitignore`) ?? '';

  if (memoryFiles.length > 0 && !/(?:^|\n)(?:memory\/|memories\/|logs\/|\*\.log)/im.test(gitignoreContent)) {
    findings.push(
      createFinding({
        category: 'memory',
        severity: 'low',
        title: 'Memory or log files are not clearly ignored by git',
        file: '.gitignore',
        recommendation: 'Add memory/, memories/, logs/, and *.log to .gitignore before sensitive data accumulates.'
      })
    );
  }

  for (const filePath of memoryFiles) {
    const relative = relativePath(context.rootPath, filePath);
    const content = context.fileContents.get(filePath);

    try {
      const stats = await fs.stat(filePath);

      if (stats.size > 5 * 1024 * 1024) {
        findings.push(
          createFinding({
            category: 'memory',
            severity: 'medium',
            title: 'Memory file is unusually large',
            file: relative,
            pattern: `${Math.round(stats.size / 1024 / 1024)} MB`,
            recommendation: 'Review oversized memory files for accidental dumps and trim persisted history.'
          })
        );
      }
    } catch {
      continue;
    }

    if (!content) {
      continue;
    }

    const secretMatches = collectSecretMatches(content).slice(0, 2);

    for (const match of secretMatches) {
      findings.push(
        createFinding({
          category: 'memory',
          severity: 'high',
          title: 'Secret-like value stored in memory file',
          file: relative,
          line: match.line,
          pattern: truncate(match.value, 48),
          recommendation: 'Purge secret material from memory files and rotate the affected credential.'
        })
      );
    }

    for (const rule of PII_RULES) {
      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      let match: RegExpExecArray | null;
      let hitCount = 0;

      while ((match = regex.exec(content)) !== null) {
        findings.push(
          createFinding({
            category: 'memory',
            severity: rule.severity,
            title: `Potential ${rule.label} stored in memory`,
            file: relative,
            line: lineNumberAt(content, match.index),
            pattern: truncate(match[0], 48),
            recommendation: rule.recommendation
          })
        );

        hitCount += 1;

        if (hitCount >= 2) {
          break;
        }
      }
    }

    const creditCardPattern = /\b(?:\d[ -]*?){13,19}\b/g;
    let cardMatch: RegExpExecArray | null;

    while ((cardMatch = creditCardPattern.exec(content)) !== null) {
      if (!passesLuhn(cardMatch[0])) {
        continue;
      }

      findings.push(
        createFinding({
          category: 'memory',
          severity: 'medium',
          title: 'Potential payment card number stored in memory',
          file: relative,
          line: lineNumberAt(content, cardMatch.index),
          pattern: truncate(cardMatch[0], 32),
          recommendation: 'Remove payment card data from persisted memory and follow PCI-safe handling practices.'
        })
      );
      break;
    }
  }

  const uniqueFindings = uniqueBy(findings, (finding) => `${finding.file}:${finding.line}:${finding.title}`);
  const summary =
    uniqueFindings.length === 0
      ? memoryFiles.length === 0
        ? 'No memory or log files were detected for data leakage review.'
        : 'Memory and log files do not show obvious secrets or PII patterns.'
      : `Detected ${uniqueFindings.length} memory leakage finding${uniqueFindings.length === 1 ? '' : 's'}.`;

  return scoreCategory('memory', uniqueFindings, summary, {
    memoryFilesChecked: memoryFiles.length
  });
}

