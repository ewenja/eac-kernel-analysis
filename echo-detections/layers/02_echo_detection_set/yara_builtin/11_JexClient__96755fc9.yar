rule JexClient
{
	strings:
		$a = {6D 65 2F 64 75 73 74 69 6E 2F 6A 65 78 2F 66 65 61 74 75 72 65 2F 6D 6F 64 2F 69 6D 70 6C 2F 63 6F 6D 62 61 74 2F 6B 69 6C 6C 61 75 72 61 2F 55 54}
        $b = {64 75 73 74 69 6E 2F 6A 65 78 2F 4A 65 78 43 6C 69 65 6E 74}
		$c = {66 61 62 72 69 63 2E 6D 6F 64 2E 6A 73 6F 6E}
	condition:
		all of them
}
