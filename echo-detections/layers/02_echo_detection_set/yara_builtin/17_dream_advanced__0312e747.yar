rule dream_advanced
{
	meta:
		name = "Dream Client"
		severity = "severe"
	strings:
		$stringEXE = "This program cannot be run in DOS mode"
		$string1 = {44 00 69 00 65 00 67 00 6F 00 5C 00 44 00 65 00 73 00 6B 00 74 00 6F 00 70 00 5C 00 77 00 6F 00 72 00 6B 00 5C 00 63 00 6C 00 69 00 65 00 6E 00 74}
	condition:
		pe.imphash() == "dbfeae9ec56a48388da874da990bca0a" or
		all of them
}
