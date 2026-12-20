rule Keyauth
{
    strings:
            $s1= "keyauth.cc" nocase ascii wide
            $s2= "keyauth.win" nocase ascii wide
        condition:
            any of them
}
