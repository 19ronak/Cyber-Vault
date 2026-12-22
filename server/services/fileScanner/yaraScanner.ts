
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { config } from '../../config.ts';
import {
  BUILTIN_YARA_RULES,
  listBuiltinYaraRuleSummaries,
} from './yaraRules.ts';
import type {
  YaraMatch,
  YaraRuleSummary,
  YaraScanResult,
} from '../../../src/types/security.ts';

const execFileAsync = promisify(execFile);

const MAX_BUFFER_SCAN_BYTES = 16 * 1024 * 1024;

let cachedYaraBin: string | null | undefined;

/**
 * Locate native YARA executable.
 *
 * Supports:
 * - YARA_BINARY environment variable
 * - Windows WinGet YARA installation
 * - Windows PATH: yara.exe / yara64.exe
 * - Linux/macOS PATH: yara
 */
async function findYaraBinary(): Promise<string | null> {
  if (cachedYaraBin !== undefined) return cachedYaraBin;

  const candidates: string[] = [];

  // Explicit executable path from environment.
  const configuredBinary = (process.env.YARA_BINARY || '').trim();

  if (configuredBinary) {
    candidates.push(path.resolve(configuredBinary));
  }

  // Windows-specific WinGet installation discovery.
  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA;

    if (localAppData) {
      const wingetPackagesDir = path.join(
        localAppData,
        'Microsoft',
        'WinGet',
        'Packages'
      );

      try {
        if (fs.existsSync(wingetPackagesDir)) {
          const packageDirs = fs
            .readdirSync(wingetPackagesDir, { withFileTypes: true })
            .filter(
              (entry) =>
                entry.isDirectory() &&
                entry.name.startsWith('VirusTotal.YARA_')
            );

          for (const packageDir of packageDirs) {
            const packagePath = path.join(
              wingetPackagesDir,
              packageDir.name
            );

            candidates.push(
              path.join(packagePath, 'yara64.exe'),
              path.join(packagePath, 'yara.exe')
            );
          }
        }
      } catch {
        // Continue with PATH discovery.
      }
    }
  }

  // Search executable names in PATH.
  const dirs = (process.env.PATH || '')
    .split(path.delimiter)
    .filter(Boolean);

  const executableNames =
    process.platform === 'win32'
      ? ['yara.exe', 'yara64.exe']
      : ['yara'];

  for (const dir of dirs) {
    for (const executableName of executableNames) {
      candidates.push(path.join(dir, executableName));
    }
  }

  // Remove duplicate paths and validate candidates.
  const uniqueCandidates = [...new Set(candidates)];

  for (const candidate of uniqueCandidates) {
    try {
      fs.accessSync(
        candidate,
        process.platform === 'win32'
          ? fs.constants.F_OK
          : fs.constants.X_OK
      );

      if (fs.statSync(candidate).isFile()) {
        cachedYaraBin = candidate;
        return candidate;
      }
    } catch {
      // Continue searching.
    }
  }

  cachedYaraBin = null;
  return null;
}

function listCustomRuleFiles(): {
  files: string[];
  errors: string[];
} {
  const dir = config.yara.rulesDir;

  if (!dir) return { files: [], errors: [] };

  if (!fs.existsSync(dir)) {
    return {
      files: [],
      errors: [`Configured YARA_RULES_DIR does not exist: ${dir}`],
    };
  }

  try {
    const files = fs
      .readdirSync(dir)
      .filter((f) => /\.(yar|yara)$/i.test(f))
      .map((f) => path.resolve(dir, f))
      .filter((p) => {
        try {
          return fs.statSync(p).isFile();
        } catch {
          return false;
        }
      });

    return { files, errors: [] };
  } catch (err) {
    return {
      files: [],
      errors: [
        `Failed reading YARA rules directory: ${(err as Error).message}`,
      ],
    };
  }
}

function truncateMatchLabel(val: string): string {
  const sanitized = val.replace(/[\r\n\t]+/g, ' ').trim();

  return sanitized.length > 72
    ? `${sanitized.slice(0, 69)}...`
    : sanitized;
}

function runBuiltinRulesMatcher(
  fileBuffer: Buffer,
  fileCategory: string,
  extractedText: string,
  isPlainTextFile: boolean
): YaraMatch[] {
  const rawLower = fileBuffer.toString('latin1').toLowerCase();
  const textLower = extractedText ? extractedText.toLowerCase() : '';
  const magicHex = fileBuffer.subarray(0, 8).toString('hex').toLowerCase();

  const matches: YaraMatch[] = [];

  for (const rule of BUILTIN_YARA_RULES) {
    if (rule.skipPureText && isPlainTextFile) continue;

    if (
      rule.appliesToCategories &&
      rule.appliesToCategories.length > 0 &&
      !rule.appliesToCategories.includes(fileCategory)
    ) {
      continue;
    }

    if (
      rule.magicHexPrefix &&
      rule.magicHexPrefix.length > 0 &&
      !rule.magicHexPrefix.some((prefix) => magicHex.startsWith(prefix))
    ) {
      continue;
    }

    const haystack =
      rule.scanExtractedText && textLower
        ? `${rawLower}\n${textLower}`
        : rawLower;

    const requiredHits: string[] = [];

    if (rule.allOfLiterals && rule.allOfLiterals.length > 0) {
      let allMatched = true;

      for (const lit of rule.allOfLiterals) {
        if (!haystack.includes(lit.toLowerCase())) {
          allMatched = false;
          break;
        }

        requiredHits.push(truncateMatchLabel(lit));
      }

      if (!allMatched) continue;
    }

    const groupHits: string[] = [];

    if (rule.groupLiterals && rule.groupLiterals.length > 0) {
      for (const lit of rule.groupLiterals) {
        if (haystack.includes(lit.toLowerCase())) {
          groupHits.push(truncateMatchLabel(lit));
        }
      }

      const threshold = rule.minGroupMatches ?? 1;

      if (groupHits.length < threshold) continue;
    }

    const anyHits: string[] = [];

    if (rule.anyOfLiterals && rule.anyOfLiterals.length > 0) {
      for (const lit of rule.anyOfLiterals) {
        if (haystack.includes(lit.toLowerCase())) {
          anyHits.push(truncateMatchLabel(lit));
        }
      }

      if (anyHits.length === 0) continue;
    }

    const matchedStrings = Array.from(
      new Set([...requiredHits, ...groupHits, ...anyHits])
    ).slice(0, 8);

    if (matchedStrings.length === 0) continue;

    matches.push({
      ruleId: rule.id,
      ruleName: rule.name,
      category: rule.category,
      severity: rule.severity,
      isTestSignature: rule.isTestSignature,
      description: rule.description,
      matchedStrings,
      falsePositiveNote: rule.falsePositiveNote,
      engine: 'builtin_yara_ruleset',
    });
  }

  return matches;
}

async function runNativeYaraRules(
  yaraBin: string,
  filePath: string,
  ruleFiles: string[]
): Promise<{ matches: YaraMatch[]; errors: string[] }> {
  const matches: YaraMatch[] = [];
  const errors: string[] = [];

  for (const ruleFile of ruleFiles) {
    try {
      const { stdout } = await execFileAsync(
        yaraBin,
        ['-w', '-s', '--timeout=10', ruleFile, filePath],
        {
          timeout: 12000,
          maxBuffer: 256 * 1024,
        }
      );

      const lines = stdout.split(/\r?\n/).filter(Boolean);
      const ruleSource = fs.readFileSync(ruleFile, 'utf8');

      const severityMatch = ruleSource.match(
        /severity\s*=\s*"(critical|high|medium|low)"/i
      );

      const configuredSeverity = (
        severityMatch?.[1]?.toLowerCase() || 'high'
      ) as YaraMatch['severity'];

      let current: YaraMatch | null = null;

      for (const line of lines) {
        if (/^0x[0-9a-f]+:\$/i.test(line)) {
          if (current && current.matchedStrings.length < 6) {
            current.matchedStrings.push(truncateMatchLabel(line));
          }

          continue;
        }

        const parts = line.trim().split(/\s+/);

        if (parts.length >= 2) {
          const ruleName = parts[0];
          const isTest = /eicar/i.test(ruleName);

          current = {
            ruleId: `NATIVE_${ruleName}`,
            ruleName,
            category: isTest ? 'Test Signature' : 'Custom YARA Rule',
            severity: configuredSeverity,
            isTestSignature: isTest,
            description: `Matched native YARA rule "${ruleName}" from ${path.basename(ruleFile)}.`,
            matchedStrings: [],
            falsePositiveNote:
              'Review rule logic and matched offsets to confirm whether the indicator is benign in context.',
            engine: 'native_yara',
          };

          matches.push(current);
        }
      }
    } catch (err) {
      errors.push(
        `${path.basename(ruleFile)}: ${(err as Error).message.slice(0, 120)}`
      );
    }
  }

  return { matches, errors };
}

export async function runYaraScan(params: {
  filePath: string;
  fileCategory: string;
  extractedText: string;
  isPlainTextFile: boolean;
}): Promise<YaraScanResult> {
  const started = Date.now();

  const yaraBin = await findYaraBinary();

  const {
    files: customRuleFiles,
    errors: ruleLoadErrors,
  } = listCustomRuleFiles();

  const allErrors: string[] = [...ruleLoadErrors];

  let builtinMatches: YaraMatch[] = [];

  let builtinMatcherStatus: YaraScanResult['builtinMatcherStatus'] =
    'completed';

  try {
    const st = fs.statSync(params.filePath);

    const readLen = Math.min(st.size, MAX_BUFFER_SCAN_BYTES);

    const buffer = Buffer.alloc(readLen);

    if (readLen > 0) {
      const fd = fs.openSync(params.filePath, 'r');

      try {
        fs.readSync(fd, buffer, 0, readLen, 0);
      } finally {
        fs.closeSync(fd);
      }
    }

    builtinMatches = runBuiltinRulesMatcher(
      buffer,
      params.fileCategory,
      params.extractedText,
      params.isPlainTextFile
    );
  } catch (err) {
    builtinMatcherStatus = 'failed';

    allErrors.push(
      `Built-in pattern matcher failed: ${(err as Error).message}`
    );
  }

  let nativeMatches: YaraMatch[] = [];

  let nativeEngineStatus: YaraScanResult['nativeEngineStatus'] =
    'unavailable';

  if (yaraBin) {
    if (ruleLoadErrors.length > 0 && customRuleFiles.length === 0) {
      nativeEngineStatus = 'rule_load_failed';
    } else if (customRuleFiles.length > 0) {
      const nativeRes = await runNativeYaraRules(
        yaraBin,
        params.filePath,
        customRuleFiles
      );

      nativeMatches = nativeRes.matches;

      if (nativeRes.errors.length > 0) {
        allErrors.push(...nativeRes.errors);

        nativeEngineStatus =
          nativeRes.errors.length === customRuleFiles.length
            ? 'execution_failed'
            : 'executed';
      } else {
        nativeEngineStatus = 'executed';
      }
    } else {
      nativeEngineStatus = 'unavailable';
    }
  }

  // Deduplicate by rule name.
  const dedupMap = new Map<string, YaraMatch>();

  for (const match of [...nativeMatches, ...builtinMatches]) {
    if (!dedupMap.has(match.ruleName)) {
      dedupMap.set(match.ruleName, match);
    }
  }

  const matches = Array.from(dedupMap.values());

  const nativeActive = nativeEngineStatus === 'executed';

  const engine: YaraScanResult['engine'] = nativeActive
    ? 'native_yara'
    : builtinMatcherStatus === 'completed'
      ? 'builtin_yara_ruleset'
      : 'unavailable';

  const executionModeLabel = nativeActive
    ? 'Native YARA engine + Built-in pattern matching'
    : nativeEngineStatus === 'execution_failed'
      ? 'Built-in pattern matching (Native YARA execution failed)'
      : nativeEngineStatus === 'rule_load_failed'
        ? 'Built-in pattern matching (Native YARA rule loading failed)'
        : 'Built-in pattern matching (Native YARA unavailable)';

  const durationMs = Date.now() - started;

  const stSize = (() => {
    try {
      return fs.statSync(params.filePath).size;
    } catch {
      return 0;
    }
  })();

  const truncationNote =
    stSize > MAX_BUFFER_SCAN_BYTES
      ? ` Scanned first ${Math.round(MAX_BUFFER_SCAN_BYTES / (1024 * 1024))} MB window.`
      : '';

  const overallStatus: YaraScanResult['status'] =
    builtinMatcherStatus === 'failed' && !nativeActive
      ? 'error'
      : matches.length > 0
        ? 'matched'
        : 'clean';

  return {
    engine,
    status: overallStatus,
    available: builtinMatcherStatus === 'completed' || nativeActive,
    rulesLoaded: BUILTIN_YARA_RULES.length + customRuleFiles.length,
    nativeBinaryAvailable: Boolean(yaraBin),
    nativeEngineStatus,
    builtinMatcherStatus,
    executionModeLabel,
    customRulesLoaded: customRuleFiles.length,
    ruleErrors: allErrors.length > 0 ? allErrors : undefined,
    durationMs,
    matches,
    message:
      matches.length > 0
        ? `${matches.length} pattern match(es) detected via ${executionModeLabel}.${truncationNote}`
        : `No matches across ${BUILTIN_YARA_RULES.length} built-in pattern rule(s)${customRuleFiles.length > 0 ? ` and ${customRuleFiles.length} custom rule file(s)` : ''} via ${executionModeLabel}.${truncationNote}`,
  };
}

export async function probeYaraStatus(): Promise<{
  available: boolean;
  mode: YaraScanResult['engine'];
  nativeBinaryAvailable: boolean;
  rulesCount: number;
  customRulesCount: number;
  note: string;
}> {
  const yaraBin = await findYaraBinary();

  const { files: customRuleFiles } = listCustomRuleFiles();

  const nativeActive = Boolean(yaraBin && customRuleFiles.length > 0);

  return {
    available: true,
    mode: nativeActive ? 'native_yara' : 'builtin_yara_ruleset',
    nativeBinaryAvailable: Boolean(yaraBin),
    rulesCount: BUILTIN_YARA_RULES.length + customRuleFiles.length,
    customRulesCount: customRuleFiles.length,
    note: yaraBin
      ? `Native YARA binary available with ${BUILTIN_YARA_RULES.length} built-in pattern rule(s) and ${customRuleFiles.length} custom rule file(s).`
      : `Native YARA engine unavailable on this host; built-in JavaScript pattern matcher runs ${BUILTIN_YARA_RULES.length} pattern rule(s) (NOT native YARA).`,
  };
}

export function listYaraRules(): YaraRuleSummary[] {
  return listBuiltinYaraRuleSummaries();
}
