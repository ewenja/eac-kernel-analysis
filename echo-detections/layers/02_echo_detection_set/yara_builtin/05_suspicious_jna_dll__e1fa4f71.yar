rule suspicious_jna_dll
{
    strings:
        $path_fragment = "Temp\\jna-104\\jna" nocase
        $dll_pattern = /jna[0-9]{16}\.dll/ nocase
    condition:
        any of them
}
