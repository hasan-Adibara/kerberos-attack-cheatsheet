# Kerberos attack cheatsheet: every convenience in the protocol is a trust decision someone made on your behalf

Five-minute clock skew. RC4 fallback. Delegation flags. Optional pre-authentication. String-based name resolution. Each one is a trust decision embedded in RFC 4120 and Microsoft's extensions, made by committee or by a 2003-era compatibility requirement, and still honored by your KDC today. Kerberos attacks do not succeed because the protocol is broken -- they succeed because every optimization it offers is a place where it decided to trust something it did not re-verify. This cheatsheet is my working map of that state machine, written from engagements rather than from the RFC alone. I organize it the way I attack: by which component accepts a ticket or an assertion it did not verify end to end, because that is the question whose answer is always longer than clients expect.

## The exchange, compressed to what attacks

The AS-REQ carries pre-authentication (PA-ENC-TIMESTAMP, padata-type 2) encrypted with the user's long-term key; the KDC replies with an AS-REP whose enc-part is encrypted to the user's key and contains the logon session key plus a TGT wrapped for the krbtgt account. Two error codes matter more than any others in the exchange: KDC_ERR_PREAUTH_REQUIRED (25) versus KDC_ERR_C_PRINCIPAL_UNKNOWN (6) is a username enumeration oracle that survives in most forests, and KDC_ERR_ETYPE_NOSUPP (14) tells you the account has no RC4 key left, which is a hygiene signal you can read from the outside. The TGS-REQ wraps the TGT in PA-TGS-REQ (padata-type 5) and the KDC encrypts the service session key to the TARGET service's long-term key -- the single design fact that the entire offline-cracking class rests on, because the KDC will happily hand that ciphertext to anyone who asks:

```
# any authenticated domain user, any SPN in the forest
Rubeus.exe kerberoast /rc4opsec /outfile:roast.txt
hashcat -m 13100 roast.txt rockyou.txt -r rules/best64.rule
```

The `req-body` etypes list is client-negotiated, so a roaster requests etype 23 for accounts that hold AES keys and forces RC4 downgrade wherever `msDS-SupportedEncryptionTypes` permits it. When I triage a Kerberoast haul, my order is not "most privileged first" but "most crackable first": RC4 keys, stale accounts, human-chosen passwords on service accounts. A domain still issuing etype 23 tickets in 2026 is publishing its cracking economics, and it is publishing them to the attacker too.

## The three roast families and what each one proves

**Kerberoasting** proves the service account password has human entropy in it. **AS-REP roasting** is what happens when pre-auth is optional: an account with UF_DONT_REQUIRE_PREAUTH (userAccountControl flag 4194304, bit 0x400000) lets anyone request its AS-REP with no credentials at all -- the one crack in most forests that needs zero foothold. I hunt it with one LDAP filter:

```
(&(objectClass=user)
  (userAccountControl:1.2.840.113556.1.4.803:=4194304))
```

Nothing in the console tells the admin the flag turned the account into an offline-cracking oracle; the request looks like a normal 4768 with pre-auth type 0, and almost nobody alerts on it. **Silver and gold tickets** are the forge class: a silver ticket is built from a service account key alone (attacker constructs the PAC, servers with PAC signature validation disabled or non-Windows services accept it, and the KDC never sees a 4769), while a gold ticket requires the krbtgt key and is accepted for whatever lifetime the forger states -- ten years is legal -- making the double KRBTGT rotation the only true reset. The lesson I generalize for juniors: Kerberos does not distinguish "rare and dangerous configuration" from "normal account," and neither does the event log unless you make it.

## Delegation is the protocol's permanent confession

Unconstrained delegation (`userAccountControl` TRUSTED_FOR_DELEGATION, 0x80800) embeds a forwardable copy of the user's TGT in every service ticket issued to that host -- a design from when the protocol could not imagine hostile administrators. Constrained delegation (S4U2Self/S4U2Proxy, `msDS-AllowedToDelegateTo`) was the fix, and RBCD (`msDS-AllowedToActOnBehalfOfOtherIdentity`, written on the resource) was the further fix that moved the authorization decision to the target. Each generation of fix created its own abuse economy, and attackers only need the weakest surface:

```
# RBCD: any user can create a machine account (MachineAccountQuota=10)
rbcd.py -delegate-to 'WS01$' -delegate-from 'EVIL$' -action write
Rubeus.exe s4u /user:EVIL$ /rc4:<EVIL$nt> /impersonateuser:administrator \
            /msdsspn:cifs/WS01.corp.local /ptt
```

Unconstrained-delegation hosts (print servers, legacy app tiers) are TGT-collection honeypots -- coerce a DC to authenticate to them via MS-RPRN or PetitPotam and you hold a DC TGT. RBCD lets anyone with GenericWrite over a computer object bootstrap a trust from nothing. In every debrief I make the same point: delegation is not three misconfiguration types, it is one trust decision -- "service A may act as user B to service C" -- implemented three times with three different ACL surfaces. So when I assess delegation I do not enumerate flags; I enumerate who has GenericWrite/GenericAll on computer objects and who controls delegation-configured hosts, because the attribute writes are the modern economy and the flags are the legacy one.

## The name-game: CVE-2021-42287/42278 as the model case

November 2021 gave the cleanest public example of name-trust failure. sAMAccountName is renameable, MachineAccountQuota lets any user create accounts, and the KDC's name resolution assumed uniqueness plus trailing-`$` discipline. Create machine account `CA01$`, rename it to `DC01` minus the dollar (42278), request a ticket; the KDC fails the first lookup, appends `$`, searches again, finds the actual DC, and issues its ticket (42287). No credential theft, no delegation, no crypto -- a rename against a resolution heuristic. The patch hardened the lookup; the durable lesson is that the KDC's identity model is string-based end to end, and every transformation the directory permits on those strings is standing attack surface. Audit trail for the class: Event 4781 (rename) and 5136 (attribute change) on computer objects, correlated within minutes. The same reasoning powers S4U2Self abuse (PA-FOR-USER, padata-type 129), where the KDC manufactures an impersonation ticket on the strength of a claim the target never checked -- the protocol trusting names all the way down.

## Detection surface: the KDC's point of view is the only point of view

Everything above shares one detection plane: the DC's event stream. 4768 (AS-REQ), 4769 (TGS-REQ), 4771 (pre-auth failed), 4776 (NTLM, for contrast), plus 4662 TGT-request auditing for delegation abuse and the 4769 ticket-encryption-type field -- which almost no client has ever had populated in their SIEM when I arrived. What I actually build detections on:

| Signal | Event / field | Meaning | Noise |
|---|---|---|---|
| RC4 TGS from AES-capable account | 4769 enc=0x17 | roasting or downgrade pressure | low |
| TGS against honey SPN | 4769 | active roasting, near-zero FP | none |
| AS-REP without pre-auth | 4768 preauth=0 | AS-REP roasting | very low |
| Tier-0 logon to delegating host | 4624 type 3 | coercion chain mid-flight | very low |
| machine account rename churn | 4781 + 5136 | 42287-class name games | low |
| S4U ticket for DA to non-service host | 4769 + 4624 | RBCD/S4U abuse in motion | low |

Two operational notes close the loop. First, the username oracle: because the KDC returns KDC_ERR_PREAUTH_REQUIRED (25) for real names and KDC_ERR_C_PRINCIPAL_UNKNOWN (6) for invented ones, `GetNPUsers.py corp.local/ -usersfile names.txt -no-pass -format hashcat` and plain AS-REQ probing both enumerate valid accounts without credentials, and the fix is uniform KDC responses -- most forests have never considered it. Second, time: the five-minute MaxClockSkew window means every replay-adjacent attack is planned against NTP reachability, and one of the quietest engagement-ending events I know is a client hardening NTP to the point where the skew check fires before the attack window opens -- protocol hygiene that defeats an entire class without a single AV signature.

One memory that earns its place here: on one engagement the client's SIEM showed a thousand 4769s per hour and no useful alerts, so we added a fake user with a tempting SPN and zero legitimate logons. Two weeks later a single 4769 fired against it and it was the only true-positive alert of the quarter -- nobody has a business reason to roast an account that never logged in. The remediation shortlist I hand clients is unglamorous and mostly missing: AES-only accounts with RC4 disabled via domain policy, pre-auth required everywhere, delegation inventoried and justified per principal, MachineAccountQuota reduced, and full KDC event fields forwarded. None of it is novel. Nearly all of it is absent, which is precisely why the cheatsheet still works year after year.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
