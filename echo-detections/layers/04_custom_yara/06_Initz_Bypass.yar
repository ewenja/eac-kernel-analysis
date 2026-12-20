rule Initz_Bypass {
    meta:
        description = "Initz Bypass"
        author = "Maurice"
        date = "2025-08-20"
    strings:
        $s1 = "D:\\29.07\\LoaderBP\\x64\\Release\\kowdjkoodf.pdb" nocase ascii
        $s2 = "kernel32.dll" nocase ascii
        $s3 = "virtualprotect" nocase ascii
        $s4 = "!This program cannot be run in DOS mode" nocase ascii wide

   condition: 
        all of them
}
