import "pe"
import "math"
import "console"
import "dotnet"

rule Keyauth
{
    strings:
            $s1= "keyauth.cc" nocase ascii wide
            $s2= "keyauth.win" nocase ascii wide
        condition:
            any of them
}
//rule Imgui
//{
//    strings:
//        $s1 = "imgui" nocase ascii wide
//    condition:
//        any of them
//}
rule Zenith_Cheat
{
    strings:
        $s1 = "\\FiveM\\FiveM.app\\CitizenFX.ini" ascii wide
        $s2 = "\\Release\\zenith.online v2.pdb" ascii wide
    condition:
        all of them
}
rule TZX {
   meta:
      description = "TZX"
      author = "Maurice"
   strings:
      $s1 = { 52 55 70 65 50 62 2E F2 56 37 75 E1 F7 10 61 8A }
      $s2 = { 66 57 31 14 2E 3B B9 73 A5 F5 43 CB A5 5E BF 02 }
      $s3 = { 24 6D 77 3C 2E 6D B1 19 F2 A1 96 9B D6 D4 7E 2D}
   condition:
      all of them
}
rule machocheats {
    meta:
      author = "Maurice"
    strings:
        $custom_string = "machocheats"
        $custom_string2 = "https://www.machocheats.com/discord"
    condition:
        any of them
}



rule Dray_Bypass {
    meta:
        description = "Dray Bypass - Slotted"
        author = "Maurice"
        date = "2025-07-28"
    strings:
        $s1 = "draybypass" nocase ascii
        $s2 = "kernel32.dll" nocase ascii
        $s3 = "virtualprotect" nocase ascii

   condition: 
        all of them
}
rule Initz_Bypass {
    meta:
        description = "Initz Bypass"
        author = "Maurice"
        date = "2025-08-20"
    strings:
        $s1 = "D:\\29.07\\LoaderBP\\x64\\Release\\kowdjkoodf.pdb" nocase ascii
        $s2 = "kernel32.dll" nocase ascii
        $s3 = "virtualprotect" nocase ascii
        $s4 = "!This program cannot be run in DOS mode" nocase ascii wide

   condition: 
        all of them
}
rule Star_Bypass {
    meta:
        description = "Star Bypass"
        author = "Maurice"
        date = "2025-08-30"
    strings:
        $s1 = "cstretch" fullword ascii
        $s2 = "onedotleader" fullword ascii
        $s3 = "cr_lc_read(len=%zu) -> %d, nread=%zu, eos=%d" fullword ascii
        $s4 = "Alt-svc connecting from [%s]%s:%d to [%s]%s:%d" fullword ascii
        $s5 = "Error %d sending MQTT CONNECT request" fullword ascii
        $s6 = "#532654&#\"" fullword ascii
        $s7 = "/4763317167" fullword ascii
        $s8 = "tackleftsubcomb" fullword ascii
        $s9 = "#!\"&&546633" fullword ascii
        $s10 = "macpqbam" fullword ascii

   condition: 
        8 of them
}

rule StoppedBypass {
    strings:
        $s1 = "_Query_perf_frequency" ascii wide nocase
        $s2 = "blPRX.y" ascii wide nocase
    condition:
        all of them
}

rule Quanta {
    strings:
        $s1 = { 38 41 5F 41 5E 5F 5B }
        $s2 = { 28 41 5F 41 5E 41 5C 5E }
        $s3 = { 41 5F 41 5E 41 5D 41 5C 5F 5E 5D }
        $s4 = { 56 43 52 55 4E 54 49 4D 45 31 34 30 5F 31 2E 64 6C 6C }
        $s5 = { 2E 30 30 63 66 67 }

    condition:
        pe.is_pe and
        (pe.characteristics & pe.DLL) == 0 and
        all of them and
        filesize >= 7000000 and filesize <= 11000000
}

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

rule Keyser {
    strings:
        $s1 = "KeyserSpoofer" ascii wide nocase
        $s2 = "keyser-cleaner.pdb" ascii wide nocase
        
    condition:
        any of them
}

rule Oler_Cleaner {
    strings:
        $s1 = "olerlogo200x200" ascii wide nocase
        $s2 = "ProcessprefetchFiles" ascii wide nocase
        $s3 = "This is an All In One cleaner" ascii wide nocase
        
    condition:
        all of them
}

rule Oler_Spoofer {
    strings:
        $s1 = "PermWoofer" ascii wide nocase
        $s2 = "Oler.exe" ascii wide nocase

    condition:
        all of them
}

rule Uzui_Cleaner {
    strings:
        $s1 = "Uzui Cleaner" ascii wide nocase

    condition:
        all of them
}

rule Skript_dll {
    strings:
        $s1 = "skript.dll" ascii wide nocase
        $s2 = "please visit www.skript.gg" ascii wide nocase

    condition:
        all of them and
        (pe.characteristics & pe.EXECUTABLE_IMAGE) == 0
}

rule Skript
{
   strings:
      $s1 = "t$09k@~WH" fullword
      $s2 = "`A_A^A]A\\_][" fullword
      $s3 = "pA_A^A]A\\_^[" fullword
      $s4 = "XA_A^A]A\\_^][" fullword

   condition:
      3 of them and
      (pe.characteristics & pe.DLL) == 0 and
      filesize >= 2000000 and filesize <= 3000000 and
      math.entropy(0, filesize) > 6.5 and math.entropy(0, filesize) < 7.5
}