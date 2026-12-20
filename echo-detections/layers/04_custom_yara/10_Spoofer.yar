rule Spoofer {
    strings:
        $s1 = "Spoofer" ascii wide nocase
        $s2= "spoof fivem" ascii wide nocase
        $s3 = "auto spoof fivem" ascii wide nocase
        $s4 = "Permwoofer" ascii wide nocase
        $s5 = "tempwoofer" ascii wide nocase
        
    condition:
        2 of them
}
