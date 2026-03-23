#!/usr/bin/env node

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { Command } from 'commander';

import { printScanResult } from './reporter.js';
import { normalizeChecks, runScan } from './scanner.js';
import { runCommand } from './utils.js';

async function pathExists(targetPath: string): Promise<boolean> {
  try {
    await fs.access(targetPath);
    return true;
  } catch {
    return false;
  }
}

function isUrl(value: string): boolean {
  return /^https?:\/\//i.test(value);
}

async function detectWorkspacePath(startPath: string): Promise<string> {
  let currentPath = path.resolve(startPath);

  while (true) {
    const hasOpenClawConfig = await pathExists(path.join(currentPath, 'openclaw.json'));
    const hasSkillManifest = await pathExists(path.join(currentPath, 'SKILL.md'));
    const hasGitRepo = await pathExists(path.join(currentPath, '.git'));

    if (hasOpenClawConfig || hasSkillManifest || hasGitRepo) {
      return currentPath;
    }

    const parentPath = path.dirname(currentPath);

    if (parentPath === currentPath) {
      return path.resolve(startPath);
    }

    currentPath = parentPath;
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
    throw new Error(cloneResult.error || cloneResult.stderr.trim() || `Failed to clone ${target}`);
  }

  return {
    scanPath: checkoutPath,
    source: target,
    cleanup: async () => {
      await fs.rm(tempRoot, { recursive: true, force: true });
    }
  };
}

const program = new Command();

program
  .name('agentsec-lite')
  .description('Security scanner for OpenClaw workspaces and skills.')
  .version('0.1.0');

program
  .command('scan')
  .description('Scan an OpenClaw workspace or the current directory.')
  .option('-p, --path <path>', 'Path to scan')
  .option('-c, --checks <checks>', 'Comma-separated checks to run')
  .option('--json', 'Output the report as JSON', false)
  .action(async (options: { path?: string; checks?: string; json?: boolean }) => {
    const scanRoot = options.path ? path.resolve(options.path) : await detectWorkspacePath(process.cwd());
    const result = await runScan({
      rootPath: scanRoot,
      selectedChecks: normalizeChecks(options.checks),
      mode: 'workspace'
    });

    printScanResult(result, options.json ?? false);
  });

program
  .command('audit-skill')
  .description('Audit a local or remote skill before installation.')
  .argument('<target>', 'Local skill path or git-cloneable URL')
  .option('-c, --checks <checks>', 'Comma-separated checks to run')
  .option('--json', 'Output the report as JSON', false)
  .action(async (target: string, options: { checks?: string; json?: boolean }) => {
    const prepared = await prepareAuditTarget(target);

    try {
      const result = await runScan({
        rootPath: prepared.scanPath,
        selectedChecks: normalizeChecks(options.checks),
        mode: 'skill',
        source: prepared.source
      });

      printScanResult(result, options.json ?? false);
    } finally {
      await prepared.cleanup?.();
    }
  });

program.parseAsync(process.argv).catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`agentsec-lite: ${message}`);
  process.exitCode = 1;
});
