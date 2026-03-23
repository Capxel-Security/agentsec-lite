export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type CategoryName =
  | 'secrets'
  | 'permissions'
  | 'skills'
  | 'network'
  | 'config'
  | 'memory'
  | 'git'
  | 'runtime';

export type CategoryStatus = 'pass' | 'warn' | 'fail';

export interface Finding {
  id: string;
  severity: Severity;
  category: CategoryName;
  title: string;
  description?: string | undefined;
  file?: string | undefined;
  line?: number | undefined;
  pattern?: string | undefined;
  recommendation: string;
}

export interface CategoryResult {
  category: CategoryName;
  score: number;
  max: number;
  status: CategoryStatus;
  findings: Finding[];
  summary: string;
  metadata?: Record<string, string | number | boolean | string[]> | undefined;
}

export interface ScanContext {
  rootPath: string;
  files: string[];
  fileContents: Map<string, string>;
  selectedChecks: CategoryName[];
  mode: 'workspace' | 'skill';
  source?: string | undefined;
}

export interface ScanResult {
  score: number;
  grade: string;
  scannedPath: string;
  scanTimeMs: number;
  filesScanned: number;
  categories: Partial<Record<CategoryName, CategoryResult>>;
  findings: Finding[];
  selectedChecks: CategoryName[];
  mode: 'workspace' | 'skill';
  source?: string | undefined;
}

export type CheckRunner = (context: ScanContext) => Promise<CategoryResult>;
