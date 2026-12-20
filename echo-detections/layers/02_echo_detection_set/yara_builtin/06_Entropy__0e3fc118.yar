rule Entropy
{
	strings:
		$a = {21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}
		$b = {40 2E 65 6E 74 72 6F 70 79}
		$c = "Your text" wide ascii
		$d = "kernel32.dll"
		$e = "CRYPT32.dll"
	condition:
		all of them
}
