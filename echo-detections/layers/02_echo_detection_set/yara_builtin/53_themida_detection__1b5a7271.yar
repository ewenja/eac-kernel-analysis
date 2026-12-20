rule themida_detection {
    strings:
        $string1 = "@.themida"
        $echo = "github.com/josheyr/echo-imgui-go"
    condition:
        $string1 and not $echo
}
