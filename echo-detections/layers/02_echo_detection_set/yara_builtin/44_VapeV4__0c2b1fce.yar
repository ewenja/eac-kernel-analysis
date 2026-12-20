rule VapeV4 {
    strings:
        $string1 = "Vape has finished loading"
        $string2 = "online.vape.gg"
        $string3 = "This program cannot be run in DOS mode"
    condition:
        all of them
}
