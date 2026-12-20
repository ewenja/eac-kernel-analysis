rule Skript_dll {
    strings:
        $s1 = "skript.dll" ascii wide nocase
        $s2 = "please visit www.skript.gg" ascii wide nocase

    condition:
        all of them and
        (pe.characteristics & pe.EXECUTABLE_IMAGE) == 0
}
