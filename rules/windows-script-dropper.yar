rule CV_WINDOWS_SCRIPT_DROPPER
{
  meta:
    description = "Windows Script Host dropper primitive combination"
    severity = "high"
  strings:
    $a = "ActiveXObject" nocase
    $b = "WScript.Shell" nocase
    $c = "ADODB.Stream" nocase
    $d = "SaveToFile" nocase
    $e = "MSXML2.XMLHTTP" nocase
  condition:
    3 of them
}
