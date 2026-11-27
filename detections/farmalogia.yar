/*
  Farmalogia / GoldenForgeNetworks incident rules
  Author: incident-response
  Date: 2026-11-25
  TLP: WHITE
  Tested with YARA 4.5.8 and YARA-X 1.21.0.
*/

import "pe"

rule Stage2_GoldenForgeNetworks_Go_Loader
{
    meta:
        description = "Stage2 17 MB Go loader using the GoldenForgeNetworks firefly simulation as cover and embedding an in-memory PE"
        author = "incident-response"
        date = "2026-11-25"
        sha256 = "4cb2632e3f5254510ac68a7340e37c6c6df52a226c5c3c029beed361050768e1"
        tlp = "WHITE"
        reference = "telegram.me/mon0cot"
    strings:
        $go_id = "Go build ID: \""
        $module = "GoldenForgeNetworks" ascii
        $mainsrc = "GoldenForgeNetworks/main.go" ascii
        $firefly1 = "Photinus_carolinus" ascii
        $firefly2 = "Photuris_congener" ascii
        $firefly3 = "Photinus_macdermotti" ascii
        $ledger1 = "TWIST_REJECTED [BoundsGuard]" ascii
        $ledger2 = "TWIST_REJECTED [LedgerGuard]" ascii
        $key1 = "empty_ledger" ascii
        $key2 = "troll_bridge" ascii
        $scenario1 = "Appalachian Hollow Baseline Photinus Ledger" ascii
        $scenario2 = "Great Smoky Canopy Wind-Stressed Burst Ledger" ascii
        $artifact = "a.txt" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize > 10MB and
        pe.is_pe and
        pe.machine == pe.MACHINE_AMD64 and
        pe.number_of_sections == 8 and
        $module and $mainsrc and $firefly1 and 1 of ($firefly2, $firefly3) and
        2 of ($go_id, $ledger1, $ledger2, $key1, $key2, $scenario1, $scenario2, $artifact)
}

rule Stage3_Embedded_Stealer_PE
{
    meta:
        description = "Stage3 974 KB x64 PE recovered from the Go loader; manual API resolution, anti-debug, RC4/stack strings and Luhn card validation"
        author = "incident-response"
        date = "2026-11-25"
        sha256 = "514e504784a638637d49b4bc0b4a97110e5788c243874356c872377f34a245c9"
        tlp = "WHITE"
    strings:
        $api_resolve1 = "LoadLibraryA" ascii
        $api_resolve2 = "GetProcAddress" ascii
        $api_resolve3 = "GetModuleHandleA" ascii
        $heap1 = "GetProcessHeap" ascii
        $heap2 = "HeapAlloc" ascii
        $heap3 = "HeapFree" ascii
        $exit = "ExitProcess" ascii
        $marker1 = "token56cusom" ascii
        $marker2 = "pssivesnapsot" ascii
        $marker3 = "fahu uqe. Gode jowa roapiz zo." ascii
        $marker4 = "absract20direcory" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.machine == pe.MACHINE_AMD64 and
        pe.number_of_sections == 5 and
        pe.image_base == 0x141A50000 and
        pe.entry_point == 0x6AE98 and
        all of ($api_resolve1, $api_resolve2, $api_resolve3, $heap1, $heap2, $heap3, $exit) and
        2 of ($marker1, $marker2, $marker3, $marker4)
}

rule Telegram_DeadDrop_Mon0cot_Memory
{
    meta:
        description = "Memory/HTML artifact for the mon0cot Telegram dead-drop resolver and rotating g0k1 gate token"
        author = "incident-response"
        date = "2026-11-25"
        tlp = "WHITE"
    strings:
        $ch1 = "mon0cot" ascii wide
        $ch2 = "telegram.me" ascii wide
        $ch3 = "t.me/mon0cot" ascii wide
        $gate = "g0k1 " ascii wide
    condition:
        any of them
}

rule Generic_GoldenForgeNetworks_Artifact
{
    meta:
        description = "Low-confidence hunting rule for GoldenForgeNetworks/Farmalogia artifacts"
        author = "incident-response"
        tlp = "WHITE"
    strings:
        $a = "GoldenForgeNetworks" ascii
        $b = "Photinus_" ascii
        $c = "TWIST_REJECTED" ascii
        $d = "randomized_ledger" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Ayo887_DGA_Gate_C2
{
    meta:
        description = "Campaign gate apex y0.ayo887.net/ji/gate and DGA sibling gates; URLscan observed Cloudflare 521 on 2026-11-25"
        author = "incident-response"
        date = "2026-11-25"
        tlp = "WHITE"
        reference = "https://urlscan.io/api/v1/search/?q=domain%3Aayo887.net"
    strings:
        $apex = "ayo887.net" ascii wide
        $gate_y0 = "y0.ayo887.net/ji/gate" ascii wide
        $path = "/ji/gate" ascii wide
        $sib1 = "cd.ayo887.net/d3/gate" ascii wide
        $sib2 = "rv.ayo887.net/w/gate" ascii wide
        $sib3 = "fe.ayo887.net/b/gate" ascii wide
    condition:
        any of them
}

rule Ayojp888_Live_WinHTTP_Gate
{
    meta:
        description = "Live ayojp888.com/ayukjp88.org WinHTTP gate (ha0/n4/zc), POST multipart, HTTP 200; anti-VM mode 701 -> block; last stage uses zc.ayojp888.com/et/gate and n4.ayukjp88.org/v8/gate with mode=lg and file_data uploads. Captured 2026-11-26."
        author = "incident-response"
        date = "2026-11-26"
        tlp = "WHITE"
        reference = "README.md#detection-usage"
        confidence = "high for HTTP/memory artifacts; strings are obfuscated in the packed stage3"
    strings:
        $apex = "ayojp888.com" ascii wide
        $apex2 = "ayukjp88.org" ascii wide
        $host = "ha0.ayojp888.com" ascii wide
        $host_zc = "zc.ayojp888.com" ascii wide
        $host_n4 = "n4.ayukjp88.org" ascii wide
        $p1 = "/z1/gate" ascii wide
        $p2 = "/q47/gate" ascii wide
        $p3 = "/gcx/gate" ascii wide
        $p4 = "/et/gate" ascii wide
        $p5 = "/w2/gate" ascii wide
        $p6 = "/k4/gate" ascii wide
        $p7 = "/v8/gate" ascii wide
        $p8 = "/pw/gate" ascii wide
        $build = "781382a00d88071e88e186ca4c02ce39" ascii
        $field2 = "grabber_size_max" ascii wide
        $field3 = "from_IndexedDB" ascii wide
        $field4 = "file_data" ascii wide
        $av1 = "BOCHS bios" ascii wide
        $av2 = "frida-server.exe" ascii wide
        $av3 = "[environ]" ascii wide
        $block = "block" ascii
    condition:
        any of ($apex, $apex2, $host, $host_zc, $host_n4, $p1, $p2, $p3, $p4, $p5, $p6, $p7, $p8, $build) or
        3 of ($av1, $av2, $av3, $block, $field2, $field3, $field4)
}
