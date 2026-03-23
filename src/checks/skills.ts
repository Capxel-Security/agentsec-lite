import path from 'node:path';

import { CategoryResult, ScanContext, Severity } from '../types.js';
import { createFinding, lineNumberAt, relativePath, scoreCategory, truncate, uniqueBy } from '../utils.js';

interface PatternRule {
  title: string;
  severity: Severity;
  regex: RegExp;
  recommendation: string;
}

const DANGEROUS_SCRIPT_PATTERNS: PatternRule[] = [
  {
    title: 'Skill script pipes remote content into a shell',
    severity: 'high',
    regex: /\bcurl\b[^\n|]*\|\s*(?:bash|sh)\b/g,
    recommendation: 'Download scripts separately, verify integrity, and avoid pipe-to-shell execution.'
  },
  {
    title: 'Skill script uses eval',
    severity: 'high',
    regex: /\beval\s*\(/g,
    recommendation: 'Remove dynamic eval usage and replace it with explicit, auditable logic.'
  },
  {
    title: 'Skill script uses exec-style process execution',
    severity: 'medium',
    regex: /\bexec\s*\(/g,
    recommendation: 'Prefer safer process spawning with explicit arguments and reviewed command inputs.'
  },
  {
    title: 'Skill script performs destructive recursive deletion',
    severity: 'high',
    regex: /\brm\s+-rf\b/g,
    recommendation: 'Review destructive file deletion closely and scope it to known-safe directories.'
  },
  {
    title: 'Skill script downloads remote content',
    severity: 'medium',
    regex: /\b(?:curl|wget)\b[^\n]*https?:\/\//g,
    recommendation: 'Pin remote URLs, verify signatures or checksums, and review third-party hosts.'
  },
  {
    title: 'Skill script contains obfuscation indicators',
    severity: 'medium',
    regex: /(?:Buffer\.from\([^\n]*base64|atob\(|base64\s+-d|\\x[0-9a-fA-F]{2}|fromCharCode\()/g,
    recommendation: 'Review obfuscated code manually before trusting or installing the skill.'
  }
];

function isScriptCandidate(filePath: string): boolean {
  return (
    /(^|\/)scripts\//.test(filePath) ||
    /\.(?:sh|bash|zsh|js|mjs|cjs|ts|py)$/i.test(filePath)
  );
}

export async function runSkillsCheck(context: ScanContext): Promise<CategoryResult> {
  const findings = [];
  const skillManifests = context.files.filter((filePath) => path.basename(filePath) === 'SKILL.md');
  const scriptFiles = [...context.fileContents.keys()].filter((filePath) => isScriptCandidate(filePath));

  for (const manifestPath of skillManifests) {
    const content = context.fileContents.get(manifestPath);

    if (!content) {
      continue;
    }

    if (!/\bauthor\s*:/i.test(content) && !/\bsource\s*:/i.test(content) && !/\binstall\s*:/i.test(content)) {
      findings.push(
        createFinding({
          category: 'skills',
          severity: 'medium',
          title: 'Skill metadata does not declare a source or author',
          file: relativePath(context.rootPath, manifestPath),
          recommendation: 'Add source, author, or installation metadata so the skill can be traced and reviewed.'
        })
      );
    }
  }

  for (const filePath of scriptFiles) {
    const content = context.fileContents.get(filePath);

    if (!content) {
      continue;
    }

    for (const rule of DANGEROUS_SCRIPT_PATTERNS) {
      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      let match: RegExpExecArray | null;
      let perFileMatches = 0;

      while ((match = regex.exec(content)) !== null) {
        findings.push(
          createFinding({
            category: 'skills',
            severity: rule.severity,
            title: rule.title,
            description: 'Review skill installation and runtime scripts before trusting them on a local machine.',
            file: relativePath(context.rootPath, filePath),
            line: lineNumberAt(content, match.index),
            pattern: truncate(match[0], 80),
            recommendation: rule.recommendation
          })
        );

        perFileMatches += 1;

        if (perFileMatches >= 2) {
          break;
        }
      }

      const urlMatches = content.matchAll(/https?:\/\/[^\s"')]+/g);

      for (const urlMatch of urlMatches) {
        try {
          const host = new URL(urlMatch[0]).hostname;

          if (/^(?:github\.com|raw\.githubusercontent\.com|registry\.npmjs\.org|npmjs\.org)$/i.test(host)) {
            continue;
          }

          findings.push(
            createFinding({
              category: 'skills',
              severity: 'medium',
              title: 'Skill script contacts an unverified host',
              file: relativePath(context.rootPath, filePath),
              line: lineNumberAt(content, urlMatch.index ?? 0),
              pattern: truncate(host, 80),
              recommendation: 'Verify the ownership and integrity of third-party hosts before installing the skill.'
            })
          );
        } catch {
          continue;
        }
      }
    }
  }

  const uniqueFindings = uniqueBy(findings, (finding) => `${finding.file}:${finding.line}:${finding.title}`);
  const summary =
    uniqueFindings.length === 0
      ? skillManifests.length === 0 && context.mode !== 'skill'
        ? 'No installed skills or skill scripts were detected in the workspace.'
        : 'No obviously dangerous skill script patterns were detected.'
      : `Detected ${uniqueFindings.length} skill supply-chain finding${uniqueFindings.length === 1 ? '' : 's'}.`;

  return scoreCategory('skills', uniqueFindings, summary, {
    skillsDetected: context.mode === 'skill' ? Math.max(skillManifests.length, 1) : skillManifests.length,
    scriptFilesScanned: scriptFiles.length
  });
}
