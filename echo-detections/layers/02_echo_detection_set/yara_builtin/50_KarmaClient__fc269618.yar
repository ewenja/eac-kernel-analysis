rule KarmaClient {
    strings:
        $stringEXE = "This program cannot be run in DOS mode"
        $string1 = "d3d10.dll"
        $string2 = "ADVAPI32.dll"
        $string3 = "D3DCOMPILER_47.dll"
        $string4 = "WS2_32.dll"
        $string5 = "OIMM32.dll"
        $string6 = "D3D10CreateDeviceAndSwapChain"
        $string7 = "D3DCompile"
        $string8 = ".UPX2"
    condition:
        all of them
}
