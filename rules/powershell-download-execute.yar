rule CV_POWERSHELL_DOWNLOAD_EXECUTE
{
  meta:
    description = "PowerShell download and execution primitive combination"
    severity = "high"
  strings:
    $enc = "-EncodedCommand" nocase
    $hidden = "-WindowStyle Hidden" nocase
    $download = "DownloadString" nocase
    $iex = "Invoke-Expression" nocase
    $client = "Net.WebClient" nocase
  condition:
    2 of them
}
