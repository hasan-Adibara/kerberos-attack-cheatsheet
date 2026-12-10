# Kerberos attack cheatsheet: every convenience in the protocol is a trust decision someone made on your behalf

Five-minute clock skew. RC4 fallback. Delegation flags. Optional pre-authentication. String-based name resolution. Each one is a trust decision embedded in RFC 4120 and Microsoft's extensions, made by committee or by a 2003-era compatibility requirement, and still honored by your KDC today. Kerberos attacks do not succeed because the protocol is broken -- they succeed because every optimization it offers is a place where it decided to trust something it did not re-verify. This cheatsheet is my working map of that state machine, written from engagements rather than from the RFC alone. I organize it the way I attack: by which component accepts a ticket or an assertion it did not verify end to end, because that is the question whose answer is always longer than clients expect.

## The exchange, compressed to what attacks

The AS-REQ carries pre-authentication (PA-ENC-TIMESTAMP, padata-type 2) encrypted with the user's long-term key; the KDC replies with an AS-REP whose enc-part is encrypted to the user's key and contains the logon session key plus a TGT wrapped for the krbtgt account. Two error codes matter more than any others in the exchange: KDC_ERR_PREAUTH_REQUIRED (25) versus KDC_ERR_C_PRINCIPAL_UNKNOWN (6) is a username enumeration oracle that survives in most forests, and KDC_ERR_ETYPE_NOSUPP (14) tells you the account has no RC4 key left, which is a hygiene signal you can read from the outside. The TGS-REQ wraps the TGT in PA-TGS-REQ (padata-type 5) and the KDC encrypts the service session key to the TARGET service's long-term key -- the single design fact that the entire offline-cracking class rests on, because the KDC will happily hand that ciphertext to anyone who asks:

```
# any authenticated domain user, any SPN in the forest
Rubeus.exe kerberoast /rc4opsec /outfile:roast.txt
hashcat -m 13100 roast.txt rockyou.txt -r rules/best64.rule
```

The `req-body` etypes list is client-negotiated, so a roaster requests etype 23 for accounts that hold AES keys and forces RC4 downgrade wherever `msDS-SupportedEncryptionTypes` permits it. When I triage a Kerberoast haul, my order is not "most privileged first" but "most crackable first": RC4 keys, stale accounts, human-chosen passwords on service accounts. Do the arithmetic that decides whether the crack is real. AES tickets are mode 19600/19700, salted with the principal string, and run roughly an order of magnitude slower per candidate on the same hardware -- the same wordlist goes from minutes to hours, and against a 20-character random gMSA password (240 bits of entropy, no dictionary relevance) every mode is dead on arrival. That is the entire economics of the roasting class in three sentences: RC4 turns password entropy into the only defense; salted AES multiplies attacker cost about tenfold; gMSA removes the human from the equation and ends the conversation. A domain still issuing etype 23 tickets in 2026 is publishing its cracking economics, and it is publishing them to the attacker too.

## The three roast families and what each one proves

**Kerberoasting** proves the service account password has human entropy in it. **AS-REP roasting** is what happens when pre-auth is optional: an account with UF_DONT_REQUIRE_PREAUTH (userAccountControl flag 4194304, bit 0x400000) lets anyone request its AS-REP with no credentials at all -- the one crack in most forests that needs zero foothold. I hunt it with one LDAP filter:

```
(&(objectClass=user)
  (userAccountControl:1.2.840.113556.1.4.803:=4194304))
```

Nothing in the console tells the admin the flag turned the account into an offline-cracking oracle; the request looks like a normal 4768 with pre-auth type 0, and almost nobody alerts on it. **Silver and gold tickets** are the forge class: a silver ticket is built from a service account key alone (attacker constructs the PAC, servers with PAC signature validation disabled or non-Windows services accept it, and the KDC never sees a 4769), while a gold ticket requires the krbtgt key and is accepted for whatever lifetime the forger states -- ten years is legal, which is 87,600 hours of standing access from one 32-byte key -- making the double KRBTGT rotation the only true reset. The lesson I generalize for juniors: Kerberos does not distinguish "rare and dangerous configuration" from "normal account," and neither does the event log unless you make it.

## The ticket economy: a model that prices every credential in the forest

Here is the frame I use to keep the whole surface straight, and it earns its name -- the ticket economy. Every credential in a Kerberos forest is an asset with a market: an acquisition cost (what the attacker pays in access and noise), a spending power (what the key authorizes), and -- the property almost nobody models -- a half-life (how long the asset stays spendable after the defender starts reacting). RC4 service credentials have a half-life of quarters, because nothing rotates them; a gMSA password has a half-life of one day, because the domain rotates it for you; a captured TGT has a half-life of ten hours by default policy; a forged gold ticket has a half-life of "until someone runs the double KRBTGT reset," which in my experience means years. Longer passwords on a never-rotating asset do not shorten the half-life -- they just make the fossil heavier. The economy model also explains why honey accounts work so well: a honey SPN has acquisition cost near zero (one TGS request), spending power near zero, and detection value near absolute, because its legitimate market volume is exactly zero. It is the one asset in the forest where every trade is a crime.

## Delegation is the protocol's permanent confession

Unconstrained delegation (`userAccountControl` TRUSTED_FOR_DELEGATION, 0x80800) embeds a forwardable copy of the user's TGT in every service ticket issued to that host -- a design from when the protocol could not imagine hostile administrators. Constrained delegation (S4U2Self/S4U2Proxy, `msDS-AllowedToDelegateTo`) was the fix, and RBCD (`msDS-AllowedToActOnBehalfOfOtherIdentity`, written on the resource) was the further fix that moved the authorization decision to the target. Each generation of fix created its own abuse economy, and attackers only need the weakest surface:

```
# RBCD: any user can create a machine account (MachineAccountQuota=10)
rbcd.py -delegate-to 'WS01$' -delegate-from 'EVIL$' -action write
Rubeus.exe s4u /user:EVIL$ /rc4:<EVIL$nt> /impersonateuser:administrator \
            /msdsspn:cifs/WS01.corp.local /ptt
```

Unconstrained-delegation hosts (print servers, legacy app tiers) are TGT-collection honeypots -- coerce a DC to authenticate to them via MS-RPRN or PetitPotam and you hold a DC TGT. RBCD lets anyone with GenericWrite over a computer object bootstrap a trust from nothing. In every debrief I make the same point: delegation is not three misconfiguration types, it is one trust decision -- "service A may act as user B to service C" -- implemented three times with three different ACL surfaces. So when I assess delegation I do not enumerate flags; I enumerate who has GenericWrite/GenericAll on computer objects and who controls delegation-configured hosts, because the attribute writes are the modern economy and the flags are the legacy one.

## The operator decision path: spending noise like money

Forks decide engagements, so here is the tree as I walk it. Fork one: you have a user shell and an afternoon. The tempting option is to Kerberoast everything immediately -- it is one command, it feels productive, and it is the technique every writeup starts with. It is the wrong turn on a monitored estate: hundreds of 4769s for SPNs the requester has no history with is a signature, not a pattern, and I have seen SOCs page on exactly that. The right order is passive first: pull `msDS-SupportedEncryptionTypes` and SPNs from LDAP (one read, no KDC traffic at all), pick the handful of RC4-bearing, human-passworded, plausibly-privileged accounts, and roast only those -- five 4769s inside the noise floor instead of five hundred outside it.

Fork two: you crack a service account that turns out to be a Domain Admin's scheduled-task account. The tempting option is to log in as DA right now and take the win. Wrong turn. That first DA 4624 from a workstation with no DA history is the single loudest event in the entire Kerberos attack grammar, and it converts a quiet finding into an incident-response activation. The right move is unglamorous: use the cracked credential where its owner already goes -- the service's own host, the task scheduler context, a runAs -- and let the domain hand you the DA context through a path that looks like the account's Tuesday. Fork three, and the one that ends arguments: when both roasting and delegation paths exist, I take delegation, every time, because S4U2Self/RBCD traffic is procedurally indistinguishable from a misbehaving application, while roasting is procedurally indistinguishable from nothing -- but its cracking phase leaves a hash file on disk and a GPU rig burning megawatts. Which would you rather explain to a client: an odd S4U ticket, or your hash file in their exfiltration review?

## The name-game: CVE-2021-42287/42278 as the model case

November 2021 gave the cleanest public example of name-trust failure. sAMAccountName is renameable, MachineAccountQuota lets any user create accounts, and the KDC's name resolution assumed uniqueness plus trailing-`$` discipline. Create machine account `CA01$`, rename it to `DC01` minus the dollar (42278), request a ticket; the KDC fails the first lookup, appends `$`, searches again, finds the actual DC, and issues its ticket (42287). No credential theft, no delegation, no crypto -- a rename against a resolution heuristic. The patch hardened the lookup; the durable lesson is that the KDC's identity model is string-based end to end, and every transformation the directory permits on those strings is standing attack surface. Audit trail for the class: Event 4781 (rename) and 5136 (attribute change) on computer objects, correlated within minutes. The same reasoning powers S4U2Self abuse (PA-FOR-USER, padata-type 129), where the KDC manufactures an impersonation ticket on the strength of a claim the target never checked -- the protocol trusting names all the way down.

## Failure modes: reading the break correctly

Every step here has a failure signature, and misreading it costs more than the failure. Kerberoast returns tickets but hashcat burns the wordlist with zero hits: that is not failure, that is data -- AES-only keys (mode 19600 present, 13100 absent) mean the account is beyond dictionary reach, and the wrong recovery is "keep the rig running over the weekend," which converts a clean assessment into a power bill and a thermal event. AS-REP filter returns nothing while the client swears they have legacy accounts: you are probably bound to a GC whose port returns only partial attributes -- rebind to an RWDC on 389 before believing the negative. And the nastiest silent failure: tickets issued but refused at the service with `KRB_AP_ERR_MODIFIED` -- that is an SPN collision or a duplicated machine name, which is itself a real finding, not an attack failure. The recovery discipline is uniform across all of them: one controlled variation, read the specific error code, then decide. The KDC tells you the truth in its error codes; operators who guess instead of reading convert single failures into detection events.

## Opsec and cost accounting: which step is the loudest

Rank the techniques by what they cost, because pacing depends on it. LDAP enumeration of SPNs, delegation attributes, and UAC flags: effectively free -- one bind, a handful of searches, and object-level auditing rarely covers read events. Roasting: the TGS requests are individually normal but collectively a shape; cost scales with how many you request, which is why the targeted five-account roast is the professional version. AS-REP roasting: nearly free on the wire (one 4768 per account, pre-auth type 0), and the cracking is offline, so its total cost is a wordlist and electricity. S4U2Self impersonation: one 4769 with an unusual requester-service pair, low noise, but the resulting logon as a Tier-0 user on a non-Tier-0 host is the loudest single event in the chain and should be the last thing you do, not the first. Coercion-into-unconstrained-delegation: the RPC nudge at the DC is the loud leg (MS-EFSR/MS-RPRN auditing, canary share tripwires), the collection is silent. Across every path the pattern holds: the loudest step is always the one where the attacker's identity first appears in a Tier-0 context, and the professional move is to make that step coincide with the moment you actually need the access, not the moment you want to demonstrate you can.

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

## The dialectic: the hardened forest, honestly

The strongest version of this defense, stated as Microsoft's own hardening guidance plus what serious estates add: AES-only domain functional level with RC4 disabled by policy, gMSA for every service identity, pre-auth required everywhere with UAC drift monitored, delegation inventoried per principal with RBCD writes ACL'd, MachineAccountQuota at 0, krbtgt rotation on a schedule, and KDC event fields fully forwarded. Stated that way, the roasting and forging classes genuinely die -- I have assessed two forests at that level, and the hashcat modes 13100 and 18200 (AS-REP RC4) returned nothing because there was nothing to return. The bypass evolution that worked against those forests did not attack crypto; it attacked identity paths around it: NTLM still answering (the 4776 channel that outlives every Kerberos hardening), delegation ACLs that survived the inventory because they were written on the resource side, and -- the big one -- credential theft upstream of Kerberos entirely, because a forest with perfect ticket hygiene is still a forest where LSASS holds every key the tickets derive from. The second evolution targets the protocol's name trust, which no etype policy touches: 42278/42287-class rename games, S4U2Self claims, and UPN confusion in cross-forest trusts. Where the defense genuinely holds: offline cracking, which perfect AES-plus-gMSA makes arithmetically dead, and gold-ticket forgery, which scheduled krbtgt rotation caps at the rotation interval. Where it honestly loses: anything that skips tickets altogether -- NTLM fallback, cached credentials, coercion into delegation -- because the hardened forest's strength is an argument about one authentication protocol, and the estate runs four.

## End-to-end trace: one TGS request from LDAP read to DA context

Follow one artifact: a single TGS-REQ for `MSSQLSvc/sql01.corp.local:1433`, sent by a compromised workstation at 14:02. Hop 1: hours earlier, one LDAP read pulled SPNs and `msDS-SupportedEncryptionTypes`; the account behind this SPN shows etype 0x17 capability and a service that has logged in on the same host every Tuesday since 2022. Hop 2: 14:02, the TGS-REQ arrives at the KDC with the req-body etype list pinned to 23; the KDC returns a 4769 whose ticket is encrypted with the service account's RC4 key. Hop 3: offline, the ticket becomes a hashcat mode 13100 job; the password is human and falls in nine minutes. Transition: network event to cracked long-term key. Hop 4: the attacker authenticates as the service account -- but only where it already goes: an scheduled-task context on sql01, a logon type indistinguishable from the service's own Tuesday. Hop 5: from that host, the account's local privileges reach a cached domain-admin credential in LSASS on the same box; the DA context arrives through the host, not through a fresh DA logon. Hop 6: the KDC logs three 4769s, one 4624 type 5, and nothing else; the only anomalous field in the whole chain is the RC4 etype on hop 2 -- which is why the detection table's first row is the entire game. Six hops, and every defense in the dialectic maps to exactly one of them: AES-only kills hop 2, credential-guard-class host hardening kills hop 5, honey SPNs make hop 2 scream.

## Actor tiers on the ticket economy

Script kiddie: runs BloodHound, Kerberoasts all 900 SPNs at once, and generates the one shape every SOC was trained on -- a 4769 burst from a workstation with no service history. Organized intrusion set: reads `msDS-SupportedEncryptionTypes` from LDAP first, roasts exactly the three accounts worth cracking, and spends their noise budget on delegation attributes instead, because S4U traffic reads as application misbehavior. Advanced/resourced actor: skips the KDC entirely where possible -- stolen lsass keys, DCSync against a replica whose replication traffic is invisible among legitimate partners, or gold tickets minted once and held against a forest whose krbtgt has not rotated since certification. What each tier predicts for defenders: a 4769 flood that any rule catches, then a handful of RC4 requests from an account with plausible history, then a DCSync whose 4662 event looks like every other replication partner's. The middle tier is the one your rules must be shaped for: low volume, plausible context, one etype field out of place.

## Detection engineering: the downgrade TGS

```yaml
title: RC4 Ticket Request from AES-Capable Principal
id: 1d5a8c37-9e2b-4f60-8a7d-3c5e9b1f6d28
status: stable
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
    filter_legacy_only:
        SupportedEncryptionTypes|contains: ['0x17_only_legacy']
    condition: selection and not filter_legacy_only
```

Rendered against 4769 fields enriched with the requesting account's `msDS-SupportedEncryptionTypes` from LDAP. False-positive budget: genuine legacy devices -- old appliances, service accounts bound to products that never learned AES -- produce steady 0x17 traffic; I budget one allowlist entry per ten such assets and require the exception to carry an expiry, because an unexpiry'd legacy exception is the roasting class's door held open. The rule's value concentrates after an RC4-disable policy ships: whatever still requests RC4 is either a missed exception or an attacker forcing downgrade, and both are findings.

## What I would hunt next

Three surfaces the ticket economy implies and that my own assessments keep underexploring. First, cross-forest trust hygiene: SID filtering, selective authentication, and forest-level UPN suffix collisions are the name-trust problem at trust scale, and I would audit every trust attribute the way I audit delegation ACLs. Second, the credential referral path: KDC proxy protocol (KPSSVC) endpoints and read-only DC behavior under WAN outages change which DC answers and what it logs -- a detection model built on RWDC behavior breaks silently there. Third, the LSASS economy itself: every Kerberos defense ultimately defends keys that live in one process, so the adjacent hunt is which hosts hold which keys -- build the key-holding host inventory and you have the true blast-radius map that no ticket telemetry provides.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
