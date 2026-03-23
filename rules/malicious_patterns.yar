rule malicious_binary {
    meta:
        description = "Detects common executable patterns in plain text streams"
    strings:
        $mz = "MZ"
        $elf = { 7F 45 4C 46 }
        $pe = "PE\0\0"
        $macho = { CA FE BA BE }
        $sh = "#!/bin/"
    condition:
        ($mz at 0 and $pe) or ($elf at 0) or ($macho at 0) or ($sh at 0)
}

rule obfuscated_payload {
    meta:
        description = "Detects obfuscated scripts and payloads"
    strings:
        $eval = "eval("
        $setto = "setTimeout("
        $sfcc = "String.fromCharCode("
        $base64_decode1 = "atob("
        $base64_decode2 = "btoa("
        $hex_encoding = /\\x[0-9a-fA-F]{2}/
        $unicode_encoding = /\\u[0-9a-fA-F]{4}/
    condition:
        3 of them or (#hex_encoding > 20) or (#unicode_encoding > 50)
}
