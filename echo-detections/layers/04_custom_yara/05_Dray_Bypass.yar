rule Dray_Bypass {
    meta:
        description = "Dray Bypass - Slotted"
        author = "Maurice"
        date = "2025-07-28"
    strings:
        $s1 = "draybypass" nocase ascii
        $s2 = "kernel32.dll" nocase ascii
        $s3 = "virtualprotect" nocase ascii

   condition: 
        all of them
}
