rule drip {
    strings:
        $stringEXE = "This program cannot be run in DOS mode"
        $string1 = {44 3A 5C 6C 6F 63 61 6C 5C 63 72 79 70 74 6F 70 70 2D 43 52 59 50 54 4F 50 50 5F 38 5F 32 5F 30 5C 72 69 6A 6E 64 61 65 6C 5F 73 69 6D 64 2E 63 70 70}
    condition:
        all of them
}
