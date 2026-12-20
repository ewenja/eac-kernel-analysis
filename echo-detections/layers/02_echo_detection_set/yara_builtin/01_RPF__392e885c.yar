import "pe"
import "hash"

rule RPF
{
    strings:
        $a = "process hollowing" wide ascii

    condition:
        $a
        and not (
            // CentrumSkaner 1.9 (CodeFanatics SS tool), unsigned test build seen 2026-10-25
            hash.sha1(0, filesize) == "0f3111037b35c66a7811a949cc110d5c39ecc79c"

            // Anything validly signed by CODEFANATICS SPÓŁKA Z OGRANICZONĄ ODPOWIEDZIALNOŚCIĄ
            // (Nidzica, PL), the signer of the Fanatic Client launcher. They sign through
            // Microsoft Trusted Signing, whose leaf certificates last 3 days, so match the
            // subject (YARA-X shows the Polish BMPString as hex) plus Microsoft's
            // "ID Verified Code Signing PCA 2021" in the chain, not a leaf thumbprint.
            or for any sig in pe.signatures : (
                sig.verified
                and sig.subject == "/C=PL/L=Nidzica/O=#0043004f0044004500460041004e0041005400490043005300200053005000d30141004b00410020005a0020004f004700520041004e00490043005a004f004e01040020004f00440050004f0057004900450044005a00490041004c004e004f015a004300490104/CN=#0043004f0044004500460041004e0041005400490043005300200053005000d30141004b00410020005a0020004f004700520041004e00490043005a004f004e01040020004f00440050004f0057004900450044005a00490041004c004e004f015a004300490104"
                and for any cert in sig.certificates : (
                    cert.thumbprint == "8e750f459daf9a79d6370db747ad2226866ad818"
                )
            )
        )
}
