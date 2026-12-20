rule StoppedBypass {
    strings:
        $s1 = "_Query_perf_frequency" ascii wide nocase
        $s2 = "blPRX.y" ascii wide nocase
    condition:
        all of them
}
