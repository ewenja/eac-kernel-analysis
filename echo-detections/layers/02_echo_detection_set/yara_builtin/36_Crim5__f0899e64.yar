rule Crim5
{
    strings:
        $b = "Crim v1.01" nocase
    condition:
        all of them
}
