/*
    POSGrabber (Dexter-era POS RAM scraper) - YARA rules
    Source of every string: the sample's own source files (file names cited in each rule).

    Teaching notes
    - Strings are ASCII (compiled from char[] literals) unless marked wide.
    - /MERGE:.rdata=.text means the strings live INSIDE the executable section,
      so do not scope string matches to a ".rdata" section; scan the whole file.
    - Tune: a rule is a hypothesis. Rule 1 = high fidelity, Rule 2 = hunting.
*/

import "pe"

rule POSGrabber_Strings_HighFidelity
{
    meta:
        description = "POSGrabber loader: unique mutex/registry/window-class strings plus C2 POST field names"
        author      = "fsantos094tmc"
        reference   = "Config.h, Globals.h, Infect.c, remotescript.c"
        mitre       = "T1055, T1547.001, T1071.001"
        confidence  = "high"

    strings:
        // Unique to this family (Config.h / Globals.h)
        $mutex   = "WindowsResilienceServiceMutex" ascii
        $regkey  = "Software\\Resilience Software" ascii
        $wndcls  = "DetectShutdownClass" ascii
        $updmark = "UpdateMutex:" ascii

        // POST field names (Globals.h) - weak alone, strong together
        $f1 = "page=" ascii
        $f2 = "&ump=" ascii
        $f3 = "&opt=" ascii
        $f4 = "&unm=" ascii
        $f5 = "&cnm=" ascii
        $f6 = "&view=" ascii
        $f7 = "&spec=" ascii
        $f8 = "&query=" ascii
        $f9 = "&val=" ascii
        $f10 = "&var=" ascii

        // Command grammar (Globals.h)
        $c1 = "download-" ascii
        $c2 = "update-" ascii
        $c3 = "checkin:" ascii
        $c4 = "scanin:" ascii
        $c5 = "uninstall" ascii

        // Warning-suppression artifacts (Infect.c)
        $lowrisk = "LowRiskFileTypes" ascii
        $ext     = ".exe;.bat;.reg;.vbs;" ascii

    condition:
        uint16(0) == 0x5A4D and filesize < 1MB and
        (
            // any 2 of the family-unique strings
            2 of ($mutex, $regkey, $wndcls, $updmark)
            or
            // 1 unique string + most of the C2 field set
            ( 1 of ($mutex, $regkey, $wndcls, $updmark) and 7 of ($f*) )
            or
            // no unique string survived (renamed config): field set + commands + warning suppression
            ( 8 of ($f*) and 4 of ($c*) and $lowrisk and $ext )
        )
}

rule POSGrabber_Structure_Hunting
{
    meta:
        description = "Hunting: tiny PE, executable+writable .text, no .rdata, no CRT - matches the linker pragmas in POSGrabber.c"
        confidence  = "low (hunting only - expect other packed/handwritten binaries)"
        reference   = "POSGrabber.c pragmas: /MERGE:.rdata=.text, /SECTION:.text,ERW, /NODEFAULTLIB"

    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and
        pe.machine == pe.MACHINE_I386 and
        // .text must be Execute(0x20000000) + Write(0x80000000)
        for any s in pe.sections : (
            s.name == ".text" and
            (s.characteristics & 0x20000000) != 0 and
            (s.characteristics & 0x80000000) != 0
        ) and
        // no .rdata (merged into .text)
        not for any s in pe.sections : ( s.name == ".rdata" ) and
        // wininet + advapi32 + tool-help style imports of a scraper/beacon
        pe.imports("wininet.dll") and
        pe.imports("kernel32.dll", "ReadProcessMemory")
}
