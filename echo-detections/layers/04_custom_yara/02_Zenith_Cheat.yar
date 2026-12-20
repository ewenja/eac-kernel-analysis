rule Zenith_Cheat
{
    strings:
        $s1 = "\\FiveM\\FiveM.app\\CitizenFX.ini" ascii wide
        $s2 = "\\Release\\zenith.online v2.pdb" ascii wide
    condition:
        all of them
}
