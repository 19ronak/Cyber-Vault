rule CV_SCRIPT_WEBSHELL_EXECUTION
{
  meta:
    description = "Common webshell dynamic command execution patterns"
    severity = "critical"
  strings:
    $a = "eval(base64_decode(" nocase
    $b = "system($_POST" nocase
    $c = "shell_exec($_GET" nocase
    $d = "eval(gzinflate(" nocase
    $e = "passthru($_REQUEST" nocase
  condition:
    1 of them
}
