import "pe"
rule crimanother
{
    strings:
        $b = {73 75 67 6D 61 2D 6C 61 75 6E 63 68 65 72}
    condition:
        $b
}
