rule Oler_Spoofer {
    strings:
        $s1 = "PermWoofer" ascii wide nocase
        $s2 = "Oler.exe" ascii wide nocase

    condition:
        all of them
}
