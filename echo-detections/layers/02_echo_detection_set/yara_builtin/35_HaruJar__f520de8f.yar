rule HaruJar {
    strings:
        $string1 = "assets/minecraft/blockstates/yellow_stained_glass_pane.json"
        $string2 = "assets/minecraft/haru/PK"
        $string3 = "assets/minecraft/haru/img/clickgui/astolfo.png"
    condition:
        all of them
}
