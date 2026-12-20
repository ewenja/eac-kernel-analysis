rule VoidBatchClicker {
    strings:
        $string1 = {4F 6C 64 56 6F 69 64 41 22 20 22 56 6F 69 64 20 76 31 2E 34 2E 32 20 72 61 6E 64 6F 6D 69 7A 61 74 69 6F 6E}
    condition:
        all of them
}
