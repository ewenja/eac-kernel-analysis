rule Keyser {
    strings:
        $s1 = "KeyserSpoofer" ascii wide nocase
        $s2 = "keyser-cleaner.pdb" ascii wide nocase
        
    condition:
        any of them
}
