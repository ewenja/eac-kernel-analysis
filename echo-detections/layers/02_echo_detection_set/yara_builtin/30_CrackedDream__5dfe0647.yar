rule CrackedDream
{
    strings:
        $crackeddream = {43 3A 5C 55 73 65 72 73 5C 47 65 62 72 75 69 6B 65 72 2E 45 47 4F 4E 5C 73 6F 75 72 63 65 5C 72 65 70 6F 73 5C 49 6E 6A 65 63 74 6F 72 5C 78 36 34 5C 52 65 6C 65 61 73 65 5C 49 6E 6A 65 63 74 6F 72 2E 70  64 62}
    condition:
        all of them
}
