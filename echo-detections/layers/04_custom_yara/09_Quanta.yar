rule Quanta {
    strings:
        $s1 = { 38 41 5F 41 5E 5F 5B }
        $s2 = { 28 41 5F 41 5E 41 5C 5E }
        $s3 = { 41 5F 41 5E 41 5D 41 5C 5F 5E 5D }
        $s4 = { 56 43 52 55 4E 54 49 4D 45 31 34 30 5F 31 2E 64 6C 6C }
        $s5 = { 2E 30 30 63 66 67 }

    condition:
        pe.is_pe and
        (pe.characteristics & pe.DLL) == 0 and
        all of them and
        filesize >= 7000000 and filesize <= 11000000
}
