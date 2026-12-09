# Kerberos attack surface: the protocol trusts time, names, and delegation more than keys

Every Kerberos engagement I have run ended the same way: not by breaking the crypto, but by finding the place where the protocol's assumptions about its environment were wrong. Kerberos assumes synchronized clocks, unique machine account names, admins who remember what delegation they enabled in 2019, and KDCs that validate every referral and every PAC they sign. Those assumptions fail in every enterprise above five hundred machines. This document works the attack surface at four layers: the wire bytes that make each attack possible, the operational conditions that make them exploitable, the ticket internals that decide how far a captured credential reaches, and the detection surface that remains after the protocol itself stops noticing anything. Tools appear because they encode the analysis, not because running them is the skill.

## The exchange on the wire, down to the bytes

A real AS-REQ from a Windows client looks like this on the wire (record framing stripped, SNMP-style annotation mine):

    6a 82 02 4b                      # [APPLICATION 10] AS-REQ, len 0x24b
       30 82 02 47                   # SEQUENCE
          a1 03 02 01 05             # [1] pvno = 5
          a2 03 02 01 0a             # [2] msg-type = 10 (krb-as-req)
          a4 82 01 2f                # [4] padata (the pre-auth block)
             30 5d                   #    SEQUENCE
                a1 03 02 01 02       #    padata-type = 2 (PA-ENC-TIMESTAMP)
                a2 56 04 54          #    padata-value (54 bytes)
                   04 4e ...         #    (TSEP) ASN.1-wrapped enc-part:
                                     #    etype 0x17, kvno, 16-byte cipher =
                                     #    RC4(current_time_as_NTTIME_string)
          a3 82 01 12                # [3] req-body
             ... 61 <spn>            #    cname, realm, sname (often krbtgt),
             a0 11 18 0f ...         #    till, nonce, etypes [23, 18, 17]

Three field facts drive three attack classes. First, PA-ENC-TIMESTAMP is only 16 bytes of RC4 over a predictable plaintext (the current time in a fixed format) -- its value as pre-auth is possession-of-key, nothing more. Second, the ABSENCE of that padata generates KDC_ERR_PREAUTH_REQUIRED (error 25) while a wrong principal yields KDC_ERR_C_PRINCIPAL_UNKNOWN (6) and a disabled account yields 23 -- a three-way oracle for username enumeration where error 25 versus 6 tells you the name is real. Third, the req-body etypes list is client-negotiated: requesting etype 23 for a target account that has AES keys forces the KDC down to RC4 whenever the account allows it, which is exactly what a roaster wants. The TGS-REQ adds PA-TGS-REQ (padata-type 5), an AP-REQ wrapping the TGT, and the KDC's response encrypts the service session key to the TARGET service's long-term key -- the design fact the entire offline-cracking class rests on:

    GetUserSPNs.py corp.local/jdoe:Summer2026! -request -outputfile roast.kirbi
    # each .kirbi in that file is cipher-text to some service account's key,
    # handed over by the domain's own authentication authority

## Three attacks, three different trust failures

**Kerberoasting fails on human entropy inside service accounts.** The cracking side is brutally concrete: RC4 tickets (etype 0x17) contain the MD4 NT hash with no salt, so `hashcat -m 13100 -a 0 roast.hash rock.txt` runs at billions of guesses per second across a GPU rig; AES tickets (etype 0x17 -> 0x12/0x11) salt with the principal name, killing rainbow tables but not dictionaries against `SQLsvc2019!`-class passwords, cracked at `hashcat -m 19600` speeds that are still measured in hours for the weak tail. The remediation ladder is an economics ladder: enable AES on the account (Group Policy, minutes, multiplies attacker cost), migrate the service to gMSA (a day of work per service, removes human entropy entirely), and monitor 4769 for what remains. In my last three enterprise engagements the crack yield was concentrated in the same account families: SQL, configuration-manager NAA accounts, and anything named after the vendor's install guide.

**Unconstrained delegation makes a host a credential collector.** `userAccountControl` flag 0x80800 (TRUSTED_FOR_DELEGATION) causes the KDC to embed a forwardable copy of the user's TGT in every service ticket issued TO that host. LSASS on that machine accumulates reusable credentials for everyone who authenticated there. The chain that turns this into a domain compromise pairs coercion with collection: MS-RPRN `RemoteFindFirstPrinterChangeNotification` or PetitPotam (MS-EFSRPC `EfsRpcOpenFileRaw`) against a DC forces NTLM authentication to a chosen host; if that host has unconstrained delegation, the DC's machine TGT lands in its LSASS; `Rubeus.exe triage /service:dc01$` extracts it; that TGT then authenticates as the DC -- S4U2Self for any user's ticket to any service, or a direct DRSUAPI replication pull. Every step is documented vendor behavior. The single correlation that catches the class: Event 4624 logons to a delegating host sourced from Tier-0 principals should never exist, and their existence is the coercion chain mid-flight.

**RBCU is the permission model failing, not the attribute.** Resource-based constrained delegation moved the trust decision to the resource object: whoever can write `msDS-AllowedToActOnBehalfOfOtherIdentity` on a computer object chooses who may impersonate anyone to that machine. Any authenticated user can create machine accounts (default `MachineAccountQuota` = 10), machine accounts have SPNs by definition, and S4U2Self (PA-FOR-USER, padata-type 129) manufactures the forwardable-to-self ticket the protocol would otherwise demand:

    rbcd.py -delegate-to 'WS01$' -delegate-from 'EVIL$' -action write
    Rubeus.exe s4u /user:EVIL$ /rc4:<EVIL$nt> /impersonateuser:administrator \
                /msdsspn:cifs/WS01.corp.local /ptt
    # -> CIFS on WS01 as DA: filesystem, service control, scheduled tasks

A field note that explains the second-order risk: in one engagement the client had "no delegation configured" -- true for `msDS-AllowedToDelegateTo`, and false for eleven RBCU attributes inherited from application-installer service accounts with GenericAll on the computers they deployed to. The installers had left the standing impersonation path behind, invisible in every delegation report because it lives on the RESOURCE, not the service account. Delegation audits that only read the classic attribute miss the modern one.

## Ticket internals: what a captured credential can actually reach

The PAC (Privilege Attribute Certificate) inside every ticket is the authorization payload, and its buffer layout is the difference between a toy and a domain takeover:

| PAC buffer | type | contents | attack relevance |
|---|---|---|---|
| Logon Info | 1 | user RID, groups, SIDs | defines what the ticket grants |
| Cred Info | 2 | cipher/etype metadata | reveals target key strength |
| Server Checksum | 6 | KDC signature (server sig) | forger must hold service key |
| PrivSvr Checksum | 7 | KDC signature (kdc sig) | forger must hold krbtgt key |
| Client Info / Claims | 10/17+ | claims, device info | newer fields, newer parsers |

A **silver ticket** is forged with only the SERVICE account key: attacker builds the PAC buffers 1 and 6 themselves, leaves buffer 7 absent or stale -- servers with `PAC signature validation` disabled (historically common) or non-Windows services accept it. It never touches the KDC, so no 4769, no 4776, nothing; detection is behavioral only. A **gold ticket** requires the KRBTGT key: the forger signs the full PAC including buffer 7, the domain controller accepts it as gospel for the lifetime stated in the ticket (the forger chooses: ten years is legal), and the only true remediation is the double KRBTGT rotation. The SID math both share: put 512 (Domain Admins), 519 (Enterprise Admins), and the domain SID prefix into buffer 1 and the ticket IS the membership. The practical reporting consequence: a forged silver ticket for a file server and a forged gold ticket are indistinguishable from the resource's point of view -- which is why the deliverable must rate every service account key by what its compromise AUTHORIZES, not by its password entropy alone.

## When the protocol cannot see the attack: CVE-2021-42287/42278

November 2021 produced the cleanest public example of name-trust failure. sAMAccountName is a renameable attribute, MachineAccountQuota lets any user create accounts, and the KDC's name resolution assumed uniqueness plus trailing-`$` discipline. The chain: create machine account `CA01$` (4781 audit trail), rename its sAMAccountName to `DC01` minus the `$` (42278: KDC accepted the type confusion at lookup), request a ticket for that name; the KDC failed the first resolution, appended `$`, searched again, found the actual DC, and issued a ticket for the domain controller (42287). No credential theft, no delegation abuse, no crypto -- a rename against a resolution heuristic. The patch hardened the lookup; the durable lesson is that the KDC's identity model is string-based end to end, and every transformation the directory permits on those strings is standing attack surface. Audit telemetry for the class: Event 5136 (directory object attribute change) plus 4781 (rename) on computer objects, correlated within minutes.

## Detection surface: what remains when authentication is compromised

The protocol will not save you, so the telemetry that matters lives around it. What I actually build detections on: 4768/4769 encryption-type telemetry -- RC4 (0x17) TGS requests from accounts with AES keys enabled, especially where the requester has no service history with the target, is roasting in progress; 4770/4771 failure patterns for the pre-auth username oracle; 4624 to TRUSTED_FOR_DELEGATION hosts from Tier-0 sources for the coercion class; 5136/4781 for the name-game class; and -- the control that catches what everything else misses -- a honey account: a fake user with a tempting SPN, zero legitimate logons, a single monitored condition. Any 4769 against it is signal, because nobody has a business reason to roast an account that never logged in. The asymmetry that defines blue-team strategy here: gMSA keys rotate daily (captured value decays in hours), non-gMSA keys sit for quarters, and forged tickets sit forever -- so shrink key lifetimes, instrument the edges the protocol does not authenticate, and treat the directory's configuration memory as the actual security boundary.

| Signal | Event / field | Meaning | Noise |
|---|---|---|---|
| RC4 TGS from AES-capable account | 4769 enc=0x17 | roasting in progress | low |
| TGS for honey SPN | 4769 | active roasting, zero FP | none |
| Tier-0 logon to delegating host | 4624 | coercion chain mid-flight | very low |
| machine account rename churn | 5136 + 4781 | 42287-class name games | low |
| PAC-less or anomalous SID history | custom | forged ticket class | medium |
| S4U2Self for DA to non-service host | 4769 + 4624 type 3 | RBCU abuse in motion | low |

## What the deliverable looks like

Not a tool dump and not a findings list: a mapped surface with owners. Every roastable SPN with etype and crack estimate; every delegation attribute -- both eras of them -- with justification or its absence; MachineAccountQuota and the GenericWrite map adjacent to Tier-0; KRBTGT rotation timestamp; AES state per account class; honey-account deployment state. Each line converts into a remediation ticket with a named owner, which is the difference between an assessment and a test that only proved somebody clever can be clever again. The quotable version I give clients: **Kerberos does not have a cryptography problem -- it has a configuration memory problem, and the protocol will faithfully authenticate whatever your directory has forgotten.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
