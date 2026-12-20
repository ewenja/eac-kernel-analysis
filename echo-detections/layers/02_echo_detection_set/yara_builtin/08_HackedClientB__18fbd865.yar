rule HackedClientB
{
	strings:
		$a = /[^A-Za-z0-9_$]Killaura(Mod|Hack)?\.class/
	condition:
		$a
}
