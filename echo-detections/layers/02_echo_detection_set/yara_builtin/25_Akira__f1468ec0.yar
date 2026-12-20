rule Akira
{
	strings:
		$a = {21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}
		$c = "IDI_AKIRA" wide ascii
		$e = {00 43 72 79 70 74 45 6E 63 72 79 70 74 00 49 4D 4D 33 32 2E 64 6C 6C}
		$f = {55 53 45 52 33 32 2E 64 6C 6C}
	condition:
		all of them
}
