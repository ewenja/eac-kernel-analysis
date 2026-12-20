rule Dopeghost
{
	strings:
		$a = {21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}
		$b = {64 6F 70 65 20 6C 6F 61 64 65 72 2E 65 78 65}
	condition:
		all of them
}
