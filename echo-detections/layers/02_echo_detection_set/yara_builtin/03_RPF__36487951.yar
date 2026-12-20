rule RPF
{
    strings:
        $a = "hollowing process" wide ascii 
    condition:
        $a
}
