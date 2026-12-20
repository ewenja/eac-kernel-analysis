rule drip
{
	meta:
		name = "Drip Lite"
		severity = "severe"
	strings:
		$a = "This program cannot be run in DOS mode"
		$b = {44 3A 5C 6C 6F 63 61 6C 5C 63 72 79 70 74 6F 70 70 2D 43 52 59 50 54 4F 50 50 5F 38 5F 32 5F 30 5C 72 69 6A 6E 64 61 65 6C 5F 73 69 6D 64 2E 63 70 70}
		$c = "5444444444" ascii
		$d = "xyyyyyy" fullword ascii
		$e = ".?AV?$TF_CryptoSystemBase@VPK_Encryptor@CryptoPP@@V?$TF_Base@VRandomizedTrapdoorFunction@CryptoPP@@VPK_EncryptionMessageEncoding" ascii
		$f = "AppPolicyGetProcessTerminationMethod" fullword ascii
		$g = " !!!!!" fullword ascii
		$h = "$!!!!!!" fullword ascii
		$i = "ecccccc" ascii
		$j = "7444444444" ascii
		$k = "PUUUUUUUUU" fullword ascii
		$l = "QUUUUUU" fullword ascii
	condition:
		pe.imphash() == "d1c1dbbd3f23a12ffe26914c72391cde" or
		pe.imphash() == "63d2f752574c22121b27ade5b8e5c109" or
		uint16(0) == 0x754e and all of them
}
