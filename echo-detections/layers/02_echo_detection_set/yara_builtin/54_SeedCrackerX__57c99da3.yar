rule SeedCrackerX
{
	strings:
		$a = "kaptainwutax/seedcrackerX"
		$b = "SeedCracker.class"
	condition:
		$a and $b
}
