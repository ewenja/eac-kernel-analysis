rule RPF
{
    strings:
        $a = "processhollowing" wide ascii 
    condition:
        $a
}
