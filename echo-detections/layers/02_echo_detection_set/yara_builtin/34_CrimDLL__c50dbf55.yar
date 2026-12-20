rule CrimDLL
{
    strings:
        $a = "Echoless.dll"
    condition:
        $a
}
