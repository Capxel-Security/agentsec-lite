import chalk from 'chalk';

import { ScanResult, Severity } from './types.js';
import { capitalizeCategory, truncate } from './utils.js';

const STATUS_STYLES = {
  pass: chalk.green,
  warn: chalk.yellow,
  fail: chalk.red
};

const STATUS_ICON = {
  pass: '✅',
  warn: '⚠️',
  fail: '❌'
};

const SEVERITY_ICON: Record<Severity, string> = {
  critical: '❌',
  high: '⚠️',
  medium: '⚠️',
  low: 'ℹ️',
  info: 'ℹ️'
};

const SEVERITY_STYLE: Record<Severity, (text: string) => string> = {
  critical: chalk.redBright.bold,
  high: chalk.red.bold,
  medium: chalk.yellow.bold,
  low: chalk.blue.bold,
  info: chalk.cyan.bold
};

function formatDuration(scanTimeMs: number): string {
  if (scanTimeMs < 1000) {
    return `${scanTimeMs}ms`;
  }

  return `${(scanTimeMs / 1000).toFixed(1)}s`;
}

function divider(): string {
  const width = Math.max(38, Math.min(54, process.stdout.columns ?? 54));
  return '━'.repeat(width);
}

export function printScanResult(result: ScanResult, jsonMode = false): void {
  if (jsonMode) {
    console.log(JSON.stringify(toJsonReport(result), null, 2));
    return;
  }

  console.log(chalk.cyanBright.bold('🔒 AgentSec Lite — Security Scan Report'));
  console.log(chalk.gray(divider()));
  console.log(`Scanned: ${chalk.bold(result.scannedPath)}`);

  if (result.mode === 'skill' && result.source) {
    console.log(`Source:  ${chalk.bold(result.source)}`);
  }

  console.log(
    `Time: ${formatDuration(result.scanTimeMs)} | Files: ${result.filesScanned} | Checks: ${result.selectedChecks.length}`
  );
  console.log();

  const scoreStyle =
    result.score >= 90 ? chalk.greenBright.bold : result.score >= 70 ? chalk.yellowBright.bold : chalk.redBright.bold;

  console.log(`OVERALL SCORE: ${scoreStyle(`${result.score}/100`)} ${scoreStyle(`(${result.grade})`)}`);
  console.log();

  for (const category of result.selectedChecks) {
    const categoryResult = result.categories[category];

    if (!categoryResult) {
      continue;
    }

    const statusLabel = categoryResult.status.toUpperCase();
    const label = `${capitalizeCategory(category)} `;
    const dottedLabel = label.padEnd(24, '.');
    const statusText = `${statusLabel} (${categoryResult.score}/${categoryResult.max})`;
    const findingsSuffix =
      categoryResult.findings.length > 0 ? ` — ${categoryResult.findings.length} finding${categoryResult.findings.length === 1 ? '' : 's'}` : '';

    console.log(
      ` ${STATUS_ICON[categoryResult.status]} ${dottedLabel} ${STATUS_STYLES[categoryResult.status](statusText)}${findingsSuffix}`
    );
  }

  console.log();
  console.log(chalk.gray(divider()));

  if (result.findings.length === 0) {
    console.log(chalk.green('No findings detected. Nice work.'));
    return;
  }

  console.log(chalk.bold(`FINDINGS (${result.findings.length})`));
  console.log(chalk.gray(divider()));

  for (const finding of result.findings) {
    const severity = SEVERITY_STYLE[finding.severity](finding.severity.toUpperCase());
    console.log(`${SEVERITY_ICON[finding.severity]} ${severity}: ${finding.title}`);

    if (finding.file) {
      console.log(`   File: ${finding.file}${finding.line ? `:${finding.line}` : ''}`);
    }

    if (finding.pattern) {
      console.log(`   Pattern: ${truncate(finding.pattern, 88)}`);
    }

    if (finding.description) {
      console.log(`   Detail: ${finding.description}`);
    }

    console.log(`   Fix: ${finding.recommendation}`);
    console.log();
  }
}

function toJsonReport(result: ScanResult): Record<string, unknown> {
  return {
    score: result.score,
    grade: result.grade,
    scanned_path: result.scannedPath,
    scan_time_ms: result.scanTimeMs,
    files_scanned: result.filesScanned,
    checks_run: result.selectedChecks.length,
    categories: Object.fromEntries(
      Object.entries(result.categories).map(([category, categoryResult]) => [
        category,
        {
          score: categoryResult?.score,
          max: categoryResult?.max,
          status: categoryResult?.status,
          findings: categoryResult?.findings.map((finding) => ({
            severity: finding.severity,
            category: finding.category,
            title: finding.title,
            file: finding.file,
            line: finding.line,
            pattern: finding.pattern,
            fix: finding.recommendation
          }))
        }
      ])
    ),
    findings: result.findings.map((finding) => ({
      severity: finding.severity,
      category: finding.category,
      title: finding.title,
      file: finding.file,
      line: finding.line,
      pattern: finding.pattern,
      fix: finding.recommendation
    }))
  };
}
