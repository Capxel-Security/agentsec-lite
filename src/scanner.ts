import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { runConfigCheck } from './checks/config.js';
import { runGitCheck } from './checks/git.js';
import { runMemoryCheck } from './checks/memory.js';
import { runNetworkCheck } from './checks/network.js';
import { runPermissionsCheck } from './checks/permissions.js';
import { runRuntimeCheck } from './checks/runtime.js';
import { runSecretsCheck } from './checks/secrets.js';
import { runSkillsCheck } from './checks/skills.js';
import { CheckRunner, CategoryName, ScanContext, ScanResult } from './types.js';
import { CATEGORY_ORDER, gradeFromScore, isUrl, runCommand, sortFindings } from './utils.js';

const CHECKS: Record<CategoryName, CheckRunner> = {
  secrets: runSecretsCheck,
  permissions: runPermissionsCheck,
  skills: runSkillsCheck,
  network: runNetworkCheck,
  config: runConfigCheck,
  memory: runMemoryCheck,
  git: runGitCheck,
  runtime: runRuntimeCheck
};

const IGNORED_DIRECTORIES = new Set([
  '.git', 'node_modules', 'dist', 'coverage',
  '.venv', '__pycache__', 'site-packages', '.tox', '.mypy_cache',
]);
const MAX_TEXT_FILE_SIZE = 2 * 1024 * 1024;

async function walkDirectory(rootPath: string): Promise<string[]> {
  const entries = await fs.readdir(rootPath, { withFileTypes: true });
  const files: string[] = [];

  for (const entry of entries) {
    const fullPath = path.join(rootPath, entry.name);

    if (entry.isSymbolicLink()) {
      continue;
    }

    if (entry.isDirectory()) {
      if (IGNORED_DIRECTORIES.has(entry.name)) {
        continue;
      }

      files.push(...(await walkDirectory(fullPath)));
      continue;
    }

    if (entry.isFile()) {
      files.push(fullPath);
    }
  }

  return files;
}

async function buildFileContents(files: string[]): Promise<Map<string, string>> {
  const fileContents = new Map<string, string>();

  for (const file of files) {
    try {
      const stats = await fs.stat(file);

      if (stats.size > MAX_TEXT_FILE_SIZE) {
        continue;
      }

      const buffer = await fs.readFile(file);

      if (buffer.includes(0)) {
        continue;
      }

      fileContents.set(file, buffer.toString('utf8'));
    } catch {
      continue;
    }
  }

  return fileContents;
}

export function normalizeChecks(checks?: string): CategoryName[] {
  if (!checks) {
    return [...CATEGORY_ORDER];
  }

  const requested = checks
    .split(',')
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean);

  const invalid = requested.filter((value) => !CATEGORY_ORDER.includes(value as CategoryName));

  if (invalid.length > 0) {
    throw new Error(`Unknown checks: ${invalid.join(', ')}`);
  }

  return requested as CategoryName[];
}

export const parseChecks = normalizeChecks;

export { gradeFromScore };

export interface RunScanOptions {
  rootPath: string;
  selectedChecks?: CategoryName[];
  mode?: 'workspace' | 'skill';
  source?: string;
}

export async function runScan(options: RunScanOptions): Promise<ScanResult> {
  const startedAt = Date.now();
  const rootPath = path.resolve(options.rootPath);
  const selectedChecks = options.selectedChecks ?? [...CATEGORY_ORDER];
  const files = await walkDirectory(rootPath);
  const fileContents = await buildFileContents(files);

  const context: ScanContext = {
    rootPath,
    files,
    fileContents,
    selectedChecks,
    mode: options.mode ?? 'workspace',
    source: options.source
  };

  const categories: ScanResult['categories'] = {};

  for (const check of selectedChecks) {
    categories[check] = await CHECKS[check](context);
  }

  const findings = sortFindings(
    selectedChecks.flatMap((category) => categories[category]?.findings ?? [])
  );
  const totalPossible = selectedChecks.length * 10;
  const totalScore = selectedChecks.reduce(
    (score, category) => score + (categories[category]?.score ?? 0),
    0
  );
  const overallScore = totalPossible === 0 ? 0 : Math.round((totalScore / totalPossible) * 100);

  return {
    score: overallScore,
    grade: gradeFromScore(overallScore),
    scannedPath: rootPath,
    scanTimeMs: Date.now() - startedAt,
    filesScanned: files.length,
    categories,
    findings,
    selectedChecks,
    mode: options.mode ?? 'workspace',
    source: options.source
  };
}

export async function scanWorkspace(options: { path?: string; checks?: CategoryName[] } = {}): Promise<{
  score: number;
  grade: string;
  scanned_path: string;
  scan_time_ms: number;
  files_scanned: number;
  checks_run: number;
  categories: ScanResult['categories'];
  findings: ScanResult['findings'];
}> {
  const result = await runScan({
    rootPath: options.path ?? process.cwd(),
    ...(options.checks ? { selectedChecks: options.checks } : {}),
    mode: 'workspace'
  });

  return {
    score: result.score,
    grade: result.grade,
    scanned_path: result.scannedPath,
    scan_time_ms: result.scanTimeMs,
    files_scanned: result.filesScanned,
    checks_run: result.selectedChecks.length,
    categories: result.categories,
    findings: result.findings
  };
}

export async function auditSkill(
  target: string,
  options: { checks?: CategoryName[] } = {}
): Promise<Awaited<ReturnType<typeof scanWorkspace>>> {
  const prepared = await prepareAuditTarget(target);

  try {
    const result = await runScan({
      rootPath: prepared.scanPath,
      ...(options.checks ? { selectedChecks: options.checks } : {}),
      mode: 'skill',
      source: prepared.source
    });

    return {
      score: result.score,
      grade: result.grade,
      scanned_path: result.scannedPath,
      scan_time_ms: result.scanTimeMs,
      files_scanned: result.filesScanned,
      checks_run: result.selectedChecks.length,
      categories: result.categories,
      findings: result.findings
    };
  } finally {
    await prepared.cleanup?.();
  }
}

async function pathExists(targetPath: string): Promise<boolean> {
  try {
    await fs.access(targetPath);
    return true;
  } catch {
    return false;
  }
}

async function prepareAuditTarget(target: string): Promise<{
  scanPath: string;
  source: string;
  cleanup?: () => Promise<void>;
}> {
  if (!isUrl(target)) {
    const resolvedPath = path.resolve(target);

    if (!(await pathExists(resolvedPath))) {
      throw new Error(`Path not found: ${resolvedPath}`);
    }

    return {
      scanPath: resolvedPath,
      source: resolvedPath
    };
  }

  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'agentsec-lite-'));
  const checkoutPath = path.join(tempRoot, 'skill');
  const cloneResult = runCommand('git', ['clone', '--depth', '1', target, checkoutPath], process.cwd());

  if (cloneResult.status !== 0) {
    await fs.rm(tempRoot, { recursive: true, force: true });
    throw new Error((cloneResult.error ?? cloneResult.stderr.trim()) || `Failed to clone ${target}`);
  }

  return {
    scanPath: checkoutPath,
    source: target,
    cleanup: async () => {
      await fs.rm(tempRoot, { recursive: true, force: true });
    }
  };
}
