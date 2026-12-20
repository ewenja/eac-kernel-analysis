rule HackedClientA
{
	strings:
		$a = /[^A-Za-z0-9_$]AutoClicker\.class/
	condition:
		$a
}
