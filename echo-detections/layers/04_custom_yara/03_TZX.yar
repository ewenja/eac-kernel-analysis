rule TZX {
   meta:
      description = "TZX"
      author = "Maurice"
   strings:
      $s1 = { 52 55 70 65 50 62 2E F2 56 37 75 E1 F7 10 61 8A }
      $s2 = { 66 57 31 14 2E 3B B9 73 A5 F5 43 CB A5 5E BF 02 }
      $s3 = { 24 6D 77 3C 2E 6D B1 19 F2 A1 96 9B D6 D4 7E 2D}
   condition:
      all of them
}
