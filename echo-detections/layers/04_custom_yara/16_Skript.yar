rule Skript
{
   strings:
      $s1 = "t$09k@~WH" fullword
      $s2 = "`A_A^A]A\\_][" fullword
      $s3 = "pA_A^A]A\\_^[" fullword
      $s4 = "XA_A^A]A\\_^][" fullword

   condition:
      3 of them and
      (pe.characteristics & pe.DLL) == 0 and
      filesize >= 2000000 and filesize <= 3000000 and
      math.entropy(0, filesize) > 6.5 and math.entropy(0, filesize) < 7.5
}
