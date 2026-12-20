rule RPF
{
    strings:
        $a = "process hollowed" wide ascii 
    condition:
        $a
}
