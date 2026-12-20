rule machocheats {
    meta:
      author = "Maurice"
    strings:
        $custom_string = "machocheats"
        $custom_string2 = "https://www.machocheats.com/discord"
    condition:
        any of them
}
