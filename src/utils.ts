import path from 'node:path';
import { spawnSync } from 'node:child_process';

import { CategoryName, CategoryResult, CategoryStatus, Finding, Severity } from './types.js';

export const CATEGORY_ORDER: CategoryName[] = [
  'secrets',
  'permissions',
  'skills',
  'network',
  'config',
  'memory',
  'git',
  'runtime'
];

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 10,
  high: 5,
  medium: 2,
  low: 1,
  info: 1
};

export function createFinding(finding: Omit<Finding, 'id'>): Finding {
  const location = `${finding.file ?? 'workspace'}:${finding.line ?? 0}`;
  const slug = `${finding.category}-${finding.severity}-${finding.title}-${location}`
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');

  return {
    id: slug,
    ...finding
  };
}

export function sortFindings<T extends Finding>(findings: T[]): T[] {
  return [...findings].sort((left, right) => {
    const severityDiff = SEVERITY_ORDER.indexOf(left.severity) - SEVERITY_ORDER.indexOf(right.severity);

    if (severityDiff !== 0) {
      return severityDiff;
    }

    if (left.category !== right.category) {
      return left.category.localeCompare(right.category);
    }

    return (left.file ?? '').localeCompare(right.file ?? '');
  });
}

export function scoreCategory(
  category: CategoryName,
  findings: Finding[],
  summary: string,
  metadata?: Record<string, string | number | boolean | string[]>
): CategoryResult {
  const score = Math.max(
    0,
    10 - findings.reduce((total, finding) => total + SEVERITY_WEIGHT[finding.severity], 0)
  );

  let status: CategoryStatus = 'pass';

  if (findings.some((finding) => finding.severity === 'critical') || score < 6) {
    status = 'fail';
  } else if (findings.length > 0 || score < 10) {
    status = 'warn';
  }

  return {
    category,
    score,
    max: 10,
    status,
    findings: sortFindings(findings),
    summary,
    metadata
  };
}

export function gradeFromScore(score: number): string {
  if (score >= 95) {
    return 'A+';
  }

  if (score >= 85) {
    return 'A';
  }

  if (score >= 70) {
    return 'B';
  }

  if (score >= 50) {
    return 'C';
  }

  if (score >= 30) {
    return 'D';
  }

  return 'F';
}

export function lineNumberAt(content: string, index: number): number {
  return content.slice(0, index).split(/\r?\n/).length;
}

export function relativePath(rootPath: string, filePath: string): string {
  const relative = path.relative(rootPath, filePath);
  return relative === '' ? '.' : relative;
}

export function truncate(value: string, maxLength = 72): string {
  if (value.length <= maxLength) {
    return value;
  }

  return `${value.slice(0, maxLength - 1)}…`;
}

export function walkObject(
  value: unknown,
  visitor: (pathParts: string[], value: unknown) => void,
  pathParts: string[] = []
): void {
  visitor(pathParts, value);

  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      walkObject(item, visitor, [...pathParts, String(index)]);
    });
    return;
  }

  if (!isRecord(value)) {
    return;
  }

  for (const [key, nestedValue] of Object.entries(value)) {
    walkObject(nestedValue, visitor, [...pathParts, key]);
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function looksLikeEnvReference(value: string): boolean {
  return (
    /^\$\{?[A-Z0-9_]+\}?$/.test(value) ||
    /^env:[A-Z0-9_]+$/i.test(value) ||
    /^process\.env\.[A-Z0-9_]+$/i.test(value)
  );
}

export function hasSensitiveName(filePath: string): boolean {
  const normalized = filePath.toLowerCase();

  // Exclude vendor/dependency paths — these are not user-owned sensitive files
  if (
    normalized.includes('/node_modules/') ||
    normalized.includes('/.venv/') ||
    normalized.includes('/site-packages/') ||
    normalized.includes('/__pycache__/') ||
    normalized.includes('/dist/') ||
    normalized.includes('/.git/')
  ) {
    return false;
  }

  return (
    /(^|\/)\.env(\.|$)/i.test(filePath) ||
    /\.(key|p12)$/i.test(filePath) ||          // .pem excluded (certs aren't secrets)
    normalized.includes('openclaw.json') ||
    normalized.includes('/memory/') ||           // Require trailing slash (not partial match)
    normalized.includes('/memories/') ||
    normalized.includes('/logs/') ||
    normalized.endsWith('.log')
  );
}

export function toJsonValue(content: string): unknown | undefined {
  try {
    return JSON.parse(content) as unknown;
  } catch {
    return undefined;
  }
}

export function capitalizeCategory(category: CategoryName): string {
  return `${category.charAt(0).toUpperCase()}${category.slice(1)}`;
}

export function uniqueBy<T>(items: T[], makeKey: (item: T) => string): T[] {
  const seen = new Set<string>();
  const uniqueItems: T[] = [];

  for (const item of items) {
    const key = makeKey(item);

    if (seen.has(key)) {
      continue;
    }

    seen.add(key);
    uniqueItems.push(item);
  }

  return uniqueItems;
}

export interface CommandResult {
  status: number;
  stdout: string;
  stderr: string;
  error?: string | undefined;
}

export function runCommand(command: string, args: string[], cwd: string): CommandResult {
  const result = spawnSync(command, args, {
    cwd,
    encoding: 'utf8'
  });

  return {
    status: result.status ?? (result.error ? 1 : 0),
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    error: result.error?.message
  };
}

export function isUrl(value: string): boolean {
  return /^https?:\/\//i.test(value);
}
