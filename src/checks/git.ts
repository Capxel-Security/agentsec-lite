import { CategoryResult, ScanContext } from '../types.js';
import { createFinding, runCommand, scoreCategory, truncate, uniqueBy } from '../utils.js';

const HISTORY_SECRET_PATTERN =
  'sk-(proj-|live-|test-)?[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|(sk|rk)_(live|test)_[0-9A-Za-z]{16,}|-----BEGIN (RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----';

export async function runGitCheck(context: ScanContext): Promise<CategoryResult> {
  const findings = [];
  const insideRepo = runCommand('git', ['rev-parse', '--is-inside-work-tree'], context.rootPath);

  if (insideRepo.status !== 0 || insideRepo.stdout.trim() !== 'true') {
    return scoreCategory('git', [], 'Directory is not a git repository, so git hygiene checks were skipped.');
  }

  const gitignore = context.fileContents.get(`${context.rootPath}/.gitignore`) ?? '';

  if (!gitignore) {
    findings.push(
      createFinding({
        category: 'git',
        severity: 'medium',
        title: '.gitignore is missing',
        recommendation: 'Add a .gitignore covering secrets, keys, memory, logs, and build output.'
      })
    );
  } else {
    const missingPatterns = ['.env', '*.key', '*.pem', 'memory/', 'logs/'].filter(
      (pattern) => !gitignore.includes(pattern)
    );

    if (missingPatterns.length > 0) {
      findings.push(
        createFinding({
          category: 'git',
          severity: 'low',
          title: '.gitignore is missing common sensitive paths',
          file: '.gitignore',
          pattern: missingPatterns.join(', '),
          recommendation: 'Ignore dotenv files, private keys, memory folders, and logs before they are committed.'
        })
      );
    }
  }

  const trackedFilesResult = runCommand('git', ['ls-files'], context.rootPath);

  if (trackedFilesResult.status === 0) {
    const trackedSensitiveFiles = trackedFilesResult.stdout
      .split(/\r?\n/)
      .filter(Boolean)
      .filter(
        (filePath) =>
          /(^|\/)\.env(\.|$)/i.test(filePath) ||
          /\.(?:key|pem|p12)$/i.test(filePath) ||
          /(^|\/)(?:memory|memories|logs)(\/|$)/i.test(filePath)
      );

    for (const trackedFile of trackedSensitiveFiles.slice(0, 5)) {
      findings.push(
        createFinding({
          category: 'git',
          severity: /\.(?:key|pem|p12)$/i.test(trackedFile) ? 'high' : 'medium',
          title: 'Sensitive file is tracked by git',
          file: trackedFile,
          recommendation: 'Remove sensitive files from version control and rotate any exposed credentials.'
        })
      );
    }
  }

  const commitsResult = runCommand('git', ['rev-list', '--max-count=50', 'HEAD'], context.rootPath);

  if (commitsResult.status === 0 && commitsResult.stdout.trim()) {
    const commits = commitsResult.stdout.trim().split(/\r?\n/).filter(Boolean);
    const historyResult = runCommand(
      'git',
      ['grep', '-n', '-I', '-E', HISTORY_SECRET_PATTERN, ...commits],
      context.rootPath
    );

    if (historyResult.stdout.trim()) {
      const lines = historyResult.stdout.trim().split(/\r?\n/).slice(0, 5);

      for (const line of lines) {
        const [commit, filePath, lineNumber, ...rest] = line.split(':');
        if (!commit || !filePath) {
          continue;
        }

        const parsedLineNumber = Number(lineNumber);
        findings.push(
          createFinding({
            category: 'git',
            severity: 'high',
            title: 'Potential secret found in recent git history',
            file: filePath,
            ...(Number.isFinite(parsedLineNumber) && parsedLineNumber > 0
              ? { line: parsedLineNumber }
              : {}),
            pattern: truncate(rest.join(':'), 48),
            description: `Commit ${commit.slice(0, 10)} contains a secret-like value.`,
            recommendation: 'Purge secrets from git history and rotate the exposed credential.'
          })
        );
      }
    }
  }

  const uniqueFindings = uniqueBy(findings, (finding) => `${finding.file}:${finding.line}:${finding.title}`);
  const summary =
    uniqueFindings.length === 0
      ? 'Git ignore rules and recent history do not show obvious security issues.'
      : `Detected ${uniqueFindings.length} git security finding${uniqueFindings.length === 1 ? '' : 's'}.`;

  return scoreCategory('git', uniqueFindings, summary, {
    historyDepth: 50
  });
}
