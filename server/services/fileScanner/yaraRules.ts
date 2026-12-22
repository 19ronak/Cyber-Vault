import type { FindingSeverity, YaraRuleSummary } from '../../../src/types/security.ts';

export interface BuiltinYaraRule extends YaraRuleSummary {
  /** YARA source definition (also usable if native `yara` binary is installed). */
  source: string;
  /** File categories or extensions where rule applies; empty means all files. */
  appliesToCategories?: string[];
  /** Case-insensitive literal strings to match against raw bytes / extracted text. */
  anyOfLiterals?: string[];
  /** Strings where ALL must be present. */
  allOfLiterals?: string[];
  /** Minimum count of `groupLiterals` required to match. */
  minGroupMatches?: number;
  groupLiterals?: string[];
  /** Whether rule scans extracted text as well as raw file buffer. */
  scanExtractedText?: boolean;
  /** Require file NOT to be a plain documentation/text test fixture unless EICAR. */
  skipPureText?: boolean;
  /** Optional custom magic prefix hex (lowercase) check. */
  magicHexPrefix?: string[];
}

// Standard harmless AV test string split so this source file itself does not trigger AV scanners.
const EICAR_PART_A = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$';
const EICAR_PART_B = 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
export const EICAR_TEST_SIGNATURE = EICAR_PART_A + EICAR_PART_B;

export const BUILTIN_YARA_RULES: BuiltinYaraRule[] = [
  {
    id: 'CV_EICAR_TEST_FILE',
    name: 'EICAR_Standard_AV_Test_Signature',
    category: 'Test Signature',
    severity: 'high',
    isTestSignature: true,
    tags: ['test', 'eicar', 'non-malicious'],
    description:
      'Matches the standard 68-byte EICAR harmless antivirus test string used to verify signature detection pipelines.',
    falsePositiveNote:
      'This is an industry-standard benign test pattern, NOT real malware. Security training docs or AV test packs intentionally include it.',
    allOfLiterals: [EICAR_TEST_SIGNATURE],
    scanExtractedText: true,
    source: `rule EICAR_Standard_AV_Test_Signature {
  meta:
    description = "Harmless EICAR standard antivirus test signature"
    severity = "high"
    test_signature = "true"
  strings:
    $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
  condition:
    $a
}`,
  },
  {
    id: 'CV_PDF_ACTIVE_EXPLOIT_MARKERS',
    name: 'PDF_Active_Script_Or_Launch',
    category: 'Active Document',
    severity: 'high',
    isTestSignature: false,
    tags: ['pdf', 'javascript', 'launch'],
    description:
      'Detects PDF objects combining automatic open actions (/OpenAction or /AA) with active JavaScript (/JavaScript, /JS) or OS command launch directives (/Launch).',
    falsePositiveNote:
      'Interactive enterprise forms sometimes use benign JavaScript for field calculations without /Launch directives.',
    appliesToCategories: ['Document'],
    magicHexPrefix: ['25504446'],
    groupLiterals: ['/openaction', '/aa ', '/javascript', '/js ', '/launch', '/embeddedfile', '/richmedia'],
    minGroupMatches: 2,
    source: `rule PDF_Active_Script_Or_Launch {
  meta:
    description = "PDF containing combined active script or launch directives"
    severity = "high"
  strings:
    $open = "/OpenAction" nocase
    $js = "/JavaScript" nocase
    $launch = "/Launch" nocase
    $embed = "/EmbeddedFile" nocase
  condition:
    uint32(0) == 0x46445025 and 2 of ($open, $js, $launch, $embed)
}`,
  },
  {
    id: 'CV_OFFICE_MACRO_CRADLE',
    name: 'Office_Macro_AutoExec_Cradle',
    category: 'Embedded Macros',
    severity: 'high',
    isTestSignature: false,
    tags: ['office', 'macro', 'vba', 'dropper'],
    description:
      'Identifies Office VBA macro streams combining auto-execution hooks with shell execution or remote download routines.',
    falsePositiveNote:
      'Rarely triggered by legitimate automation macros that invoke local shell utilities; verify workbook source.',
    groupLiterals: [
      'autoopen',
      'auto_open',
      'document_open',
      'workbook_open',
      'wscript.shell',
      'powershell',
      'urldownloadtofile',
      'msxml2.xmlhttp',
      'adodb.stream',
      'createobject',
    ],
    minGroupMatches: 3,
    scanExtractedText: true,
    skipPureText: true,
    source: `rule Office_Macro_AutoExec_Cradle {
  meta:
    description = "Office VBA auto-execution combined with shell or download primitives"
    severity = "high"
  strings:
    $a1 = "AutoOpen" nocase
    $a2 = "Document_Open" nocase
    $a3 = "Workbook_Open" nocase
    $s1 = "WScript.Shell" nocase
    $s2 = "URLDownloadToFile" nocase
    $s3 = "ADODB.Stream" nocase
    $s4 = "powershell" nocase
  condition:
    any of ($a*) and 2 of ($s*)
}`,
  },
  {
    id: 'CV_POWERSHELL_OBFUSCATED_CRADLE',
    name: 'Script_PowerShell_Obfuscated_Cradle',
    category: 'Obfuscated Script',
    severity: 'high',
    isTestSignature: false,
    tags: ['powershell', 'obfuscation', 'loader'],
    description:
      'Detects script indicators combining encoded/hidden PowerShell invocation flags with in-memory download or execution primitives.',
    falsePositiveNote:
      'Can match defensive security playbooks or admin scripts written in plain text.',
    groupLiterals: [
      '-encodedcommand',
      '-enc ',
      '-windowstyle hidden',
      '-w hidden',
      'downloadstring(',
      'invoke-expression',
      'iex(',
      'iex (',
      'net.webclient',
      'frombase64string(',
      'bypass -noprofile',
    ],
    minGroupMatches: 2,
    scanExtractedText: true,
    source: `rule Script_PowerShell_Obfuscated_Cradle {
  meta:
    description = "Obfuscated PowerShell download and execute pattern"
    severity = "high"
  strings:
    $enc = "-EncodedCommand" nocase
    $hid = "-WindowStyle Hidden" nocase
    $dl = "DownloadString" nocase
    $iex = "Invoke-Expression" nocase
    $wc = "Net.WebClient" nocase
  condition:
    2 of them
}`,
  },
  {
    id: 'CV_HTML_CREDENTIAL_HARVEST_FORM',
    name: 'HTML_Credential_Harvesting_Form',
    category: 'Phishing Content',
    severity: 'medium',
    isTestSignature: false,
    tags: ['html', 'phishing', 'credentials'],
    description:
      'Detects HTML markup pairing password input fields with suspicious external form actions or deceptive account verification wording.',
    falsePositiveNote:
      'Legitimate login pages also contain password input fields; inspect the form action domain and hosting context.',
    allOfLiterals: ['<form', 'type="password"'],
    groupLiterals: [
      'action="http://',
      'action="https://',
      'verify your account',
      'account suspended',
      'confirm your identity',
      'wallet',
      'security alert',
      'unusual activity',
      'atob(',
      'document.write(unescape(',
    ],
    minGroupMatches: 1,
    scanExtractedText: true,
    source: `rule HTML_Credential_Harvesting_Form {
  meta:
    description = "HTML password form paired with external submission or lure keywords"
    severity = "medium"
  strings:
    $form = "<form" nocase
    $pw = "type=\\"password\\"" nocase
    $ext = "action=\\"http" nocase
    $lure = "verify your account" nocase
  condition:
    $form and $pw and ($ext or $lure)
}`,
  },
  {
    id: 'CV_WEBSHELL_SIGNATURES',
    name: 'Server_Webshell_Execution_Patterns',
    category: 'Webshell Indicators',
    severity: 'critical',
    isTestSignature: false,
    tags: ['webshell', 'php', 'asp', 'rce'],
    description:
      'Matches common PHP/ASP/JSP webshell patterns combining user-controlled request inputs with dynamic code execution or command execution.',
    falsePositiveNote:
      'Legitimate CMS plugins rarely combine base64 decoding directly with eval() of raw request globals.',
    groupLiterals: [
      'eval(base64_decode(',
      'eval(gzinflate(',
      'assert($_post',
      'system($_get',
      'system($_post',
      'shell_exec($_get',
      'shell_exec($_post',
      'passthru($_request',
      'runtime.getruntime().exec(request.getparameter',
      'eval(request.item[',
      'wscript.shell")',
    ],
    minGroupMatches: 1,
    scanExtractedText: true,
    source: `rule Server_Webshell_Execution_Patterns {
  meta:
    description = "Common dynamic command execution webshell patterns"
    severity = "critical"
  strings:
    $p1 = "eval(base64_decode(" nocase
    $p2 = "system($_POST" nocase
    $p3 = "shell_exec($_GET" nocase
    $p4 = "eval(gzinflate(" nocase
  condition:
    any of them
}`,
  },
  {
    id: 'CV_PE_SUSPICIOUS_INJECTION_APIS',
    name: 'PE_Process_Injection_API_Cluster',
    category: 'Executable Indicators',
    severity: 'high',
    isTestSignature: false,
    tags: ['pe', 'windows', 'injection'],
    description:
      'Flags Windows PE executables containing clusters of process-injection or memory-protection API imports often associated with loaders and packers.',
    falsePositiveNote:
      'Debuggers, profilers, anti-cheat engines, and legitimate installers occasionally import these APIs.',
    magicHexPrefix: ['4d5a'],
    groupLiterals: [
      'virtualalloc',
      'virtualallocex',
      'writeprocessmemory',
      'createremotethread',
      'ntunmapviewofsection',
      'loadlibrarya',
      'setthreadcontext',
      'queueuserapc',
    ],
    minGroupMatches: 3,
    source: `rule PE_Process_Injection_API_Cluster {
  meta:
    description = "Windows PE referencing multiple process injection APIs"
    severity = "high"
  strings:
    $a1 = "VirtualAllocEx" ascii nocase
    $a2 = "WriteProcessMemory" ascii nocase
    $a3 = "CreateRemoteThread" ascii nocase
    $a4 = "NtUnmapViewOfSection" ascii nocase
  condition:
    uint16(0) == 0x5A4D and 3 of ($a*)
}`,
  },
  {
    id: 'CV_JS_DROPPER_OBFUSCATION',
    name: 'JS_WSH_Suspicious_Dropper',
    category: 'Obfuscated Script',
    severity: 'high',
    isTestSignature: false,
    tags: ['javascript', 'wsh', 'dropper'],
    description:
      'Identifies Windows Script Host / JavaScript droppers combining ActiveXObject instantiation with filesystem or remote HTTP primitives.',
    falsePositiveNote:
      'Legacy internal intranet scripts on Windows may legitimately use ActiveXObject.',
    groupLiterals: [
      'new activexobject(',
      'wscript.shell',
      'scripting.filesystemobject',
      'msxml2.xmlhttp',
      'adodb.stream',
      '.savetofile(',
      'fromcharcode(',
    ],
    minGroupMatches: 3,
    scanExtractedText: true,
    source: `rule JS_WSH_Suspicious_Dropper {
  meta:
    description = "JavaScript/WSH script dropper pattern"
    severity = "high"
  strings:
    $a = "ActiveXObject" nocase
    $b = "WScript.Shell" nocase
    $c = "ADODB.Stream" nocase
    $d = "SaveToFile" nocase
  condition:
    3 of them
}`,
  },
  {
    id: 'CV_PHP_RANSOMWARE_OR_BACKDOOR_KEYWORDS',
    name: 'Script_Reverse_Shell_Primitive',
    category: 'Malicious Script',
    severity: 'high',
    isTestSignature: false,
    tags: ['reverse-shell', 'bash', 'python'],
    description:
      'Detects reverse shell one-liner primitives commonly dropped during post-exploitation.',
    falsePositiveNote:
      'Security engineering labs and penetration testing notes may reference these strings for detection training.',
    groupLiterals: [
      '/bin/sh -i >& /dev/tcp/',
      '/bin/bash -i >& /dev/tcp/',
      'nc -e /bin/sh',
      'ncat -e /bin/bash',
      'mkfifo /tmp/',
      'socket.socket(socket.af_inet',
      'pty.spawn("/bin/sh")',
      'subprocess.call(["/bin/sh"',
    ],
    minGroupMatches: 1,
    scanExtractedText: true,
    source: `rule Script_Reverse_Shell_Primitive {
  meta:
    description = "Common reverse shell invocation strings"
    severity = "high"
  strings:
    $r1 = "/dev/tcp/" ascii
    $r2 = "nc -e /bin/sh" ascii
    $r3 = "pty.spawn(\\"/bin/sh\\")" ascii
  condition:
    any of them
}`,
  },
  {
    id: 'CV_ARCHIVE_LNK_OR_HTA_LURE',
    name: 'Document_Remote_Template_Or_HTA_Lure',
    category: 'Embedded Payload',
    severity: 'high',
    isTestSignature: false,
    tags: ['hta', 'office', 'remote-template'],
    description:
      'Detects HTA script hosts or Office external relationship lures attempting to fetch executable payloads from remote targets.',
    falsePositiveNote:
      'Standard corporate template servers occasionally trigger remote template references; verify the remote domain.',
    groupLiterals: [
      '<hta:application',
      'vbscript:execute(',
      'mshta http://',
      'mshta https://',
      'targetmode="external"',
      'attachedtemplate',
    ],
    minGroupMatches: 2,
    scanExtractedText: true,
    source: `rule Document_Remote_Template_Or_HTA_Lure {
  meta:
    description = "HTA application or Office remote template lure indicators"
    severity = "high"
  strings:
    $h1 = "<hta:application" nocase
    $h2 = "mshta http" nocase
    $o1 = "TargetMode=\\"External\\"" nocase
    $o2 = "attachedTemplate" nocase
  condition:
    ($h1 and $h2) or ($o1 and $o2)
}`,
  },
];

export function listBuiltinYaraRuleSummaries(): YaraRuleSummary[] {
  return BUILTIN_YARA_RULES.map(
    ({ id, name, category, severity, isTestSignature, description, falsePositiveNote, tags }) => ({
      id,
      name,
      category,
      severity,
      isTestSignature,
      description,
      falsePositiveNote,
      tags,
    })
  );
}
