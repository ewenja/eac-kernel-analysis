rule Oler_Cleaner {
    strings:
        $s1 = "olerlogo200x200" ascii wide nocase
        $s2 = "ProcessprefetchFiles" ascii wide nocase
        $s3 = "This is an All In One cleaner" ascii wide nocase
        
    condition:
        all of them
}
