rule CV_EICAR_TEST_SIGNATURE
{
  meta:
    description = "EICAR harmless antivirus test string"
    severity = "high"
  strings:
    $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
  condition:
    $eicar
}
