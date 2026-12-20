rule SlappIN {
    strings:
        $stringEXE = "This program cannot be run in DOS mode"
        $string1 = "B.imports"
    condition:
        all of them and pe.imphash() == "7128bf252743e0e9188f872770448e38"
}
