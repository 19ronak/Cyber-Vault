rule CV_PDF_LAUNCH_ACTION
{
  meta:
    description = "PDF launch action indicator"
    severity = "high"
  strings:
    $launch = "/Launch" ascii
    $embedded = "/EmbeddedFile" ascii
  condition:
    $launch and $embedded
}
