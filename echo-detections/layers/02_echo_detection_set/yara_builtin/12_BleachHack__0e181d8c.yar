rule BleachHack
{
	strings:
		$a = {4C 49 43 45 4E 53 45 2D 62 6C 65 61 63 68 68 61 63 6B}
        $b = {6F 72 67 2F 62 6C 65 61 63 68 68 61 63 6B 2F 75 74 69 6C 2F 42 6C 65 61 63 68 4C 6F 67 67 65 72 2E 63 6C 61 73 73 55 54}
		$c = {66 61 62 72 69 63 2E 6D 6F 64 2E 6A 73 6F 6E}
	condition:
		all of them
}
