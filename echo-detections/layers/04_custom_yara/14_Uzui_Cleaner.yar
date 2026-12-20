rule Uzui_Cleaner {
    strings:
        $s1 = "Uzui Cleaner" ascii wide nocase

    condition:
        all of them
}
