import type { Severity } from '../types.js';

export interface SecretPattern {
  provider: string;
  regex: RegExp;
  severity: Severity;
  recommendation: string;
}

export const SECRET_PATTERNS: SecretPattern[] = [
  {
    provider: 'OpenAI API key',
    regex: /\bsk-[A-Za-z0-9]{20,}\b/g,
    severity: 'high',
    recommendation: 'Move OpenAI credentials into environment variables and rotate the key.'
  },
  {
    provider: 'Anthropic API key',
    regex: /\bsk-ant-(?:api|oat)[A-Za-z0-9-]{20,}\b/g,
    severity: 'high',
    recommendation: 'Move Anthropic credentials into environment variables and rotate the key.'
  },
  {
    provider: 'AWS access key',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    severity: 'high',
    recommendation: 'Remove AWS credentials from files, rotate them, and use IAM roles or env vars instead.'
  },
  {
    provider: 'AWS secret key',
    regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*["']?([0-9A-Za-z/+]{40})/g,
    severity: 'high',
    recommendation: 'Remove AWS secret keys from files and replace them with environment variables or IAM roles.'
  },
  {
    provider: 'GitHub token',
    regex: /\bgh[ps]_[A-Za-z0-9_]{36,}\b/g,
    severity: 'high',
    recommendation: 'Replace hardcoded GitHub tokens with environment variables or a secrets manager.'
  },
  {
    provider: 'Stripe secret key',
    regex: /\bsk_(?:live|test)_[A-Za-z0-9]{20,}\b/g,
    severity: 'high',
    recommendation: 'Store Stripe secrets outside the repository and rotate the exposed key.'
  },
  {
    provider: 'Twilio secret',
    regex: /\bSK[a-f0-9]{32}\b/g,
    severity: 'high',
    recommendation: 'Remove Twilio secrets from files and rotate them before reuse.'
  },
  {
    provider: 'Generic API key',
    regex: /(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["']?[A-Za-z0-9/_+=.-]{16,}/gi,
    severity: 'medium',
    recommendation: 'Replace hardcoded API credentials with environment variables.'
  },
  {
    provider: 'Private key',
    regex: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    severity: 'critical',
    recommendation: 'Remove private keys from the workspace immediately and reissue affected credentials.'
  },
  {
    provider: 'JWT',
    regex: /eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+/g,
    severity: 'medium',
    recommendation: 'Do not persist bearer tokens in workspace files.'
  },
  {
    provider: 'Generic token',
    regex: /(?:token|secret|password)\s*[:=]\s*["']?[A-Za-z0-9/_+=.-]{16,}/gi,
    severity: 'medium',
    recommendation: 'Move secrets and passwords into environment variables or a secret store.'
  }
];
