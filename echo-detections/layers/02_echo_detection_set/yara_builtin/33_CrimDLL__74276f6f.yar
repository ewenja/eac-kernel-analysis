rule CrimDLL
{
    strings:
        $a = "sugma-cheat.pdb"
    condition:
        $a
}
