# Risk assessment: a register that never changes its mind is filing, not assessing

The register I inherited last January listed forty-one risks. Thirty-eight carried exactly the score they were given in 2022, and not one of them would have predicted the incidents the company actually had in the years between. That is when it clicked for me: a risk assessment is not a document, it is an argument -- and most registers are arguments nobody ever has to win. The mechanism of decay is structural. A risk is scored once at birth, the score becomes identity, and every update after that is a negotiation about the number rather than a fresh question about the world. If your method cannot move a High to Low because the environment genuinely changed, or force a Low into High because an attacker technique evolved, you do not have a method. You have a filing system.

Everything below is about building assessments that are allowed to be wrong and required to notice.

## Qualitative scales work until they have to communicate money

The classic 5x5 likelihood-impact matrix survives because it is honest about ignorance: it admits we cannot compute annual loss expectancy for an APT. Its failure mode is aggregation arithmetic -- multiplying two ordinal numbers and sorting the results is astrology with axis labels. A "4x4 = 16" implies a precision that does not exist, and it lets a likelihood-4-impact-4 risk rank above a likelihood-5-impact-3 one when the second is objectively worse for the business. What works is a two-layer approach: keep the qualitative scale for screening and for the risk conversation, but force every High and Critical to carry a concrete, scenario-based impact statement in business language -- this system, this downtime, this regulatory exposure, this named customer consequence. The impact statement is what survives contact with the executive audience; the matrix is only the entry ticket.

I have watched boards approve seven-figure remediations off a well-written scenario that the same matrix had rated Medium for two years, because the scenario made the consequence undeniable while the number had been ignorable. The division of labor matters more than the scale you pick: the matrix's job is triage, the scenario's job is persuasion, and confusing the two produces registers that are simultaneously useless and believed.

## Threat-informed likelihood -- anchor the number to something that moves

Where does likelihood come from in your method? If the answer is "the risk owner's intuition," you have a bias generator. The fix that has held up across my last several engagements is anchoring likelihood to observable evidence: exploit availability (is there working public code, or is exploitation still artisanal), attacker prevalence for the technique in industry reporting and MITRE ATT&CK data, your own detection coverage, and the exposure of the affected asset to the attacker populations that actually target your sector. The evidence check is mechanical, which is what keeps it honest -- one query per candidate risk, run on the trigger events, not from memory:

```
# likelihood evidence pull, per candidate risk (run on trigger events)
# 1. exploitation observed?
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
  | jq -r '.vulnerabilities[].cveID' | grep -x "CVE-2026-XXXX" && echo "KEV: level 5"
# 2. working public code?
gh search code --repo exploit-db "CVE-2026-XXXX" --limit 3
# 3. technique prevalence in ATT&CK data
curl -s https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack.json \
  | jq '[.. | objects | select(.type=="attack-pattern") | .external_references[]?.external_id] | group_by(.) | map({tech:.[0], n:length}) | sort_by(-.n)[:20]'
```

A telecom core network and a retail web farm face different adversary economics and should not share a likelihood scale unqualified. The likelihood anchors I calibrate look like this:

| Level | Operational definition | Evidence that justifies it |
|---|---|---|
| 5 -- expected | exploited in the wild against this sector this year | KEV entry, sector incident reports |
| 4 -- likely | working public exploit, no preconditions | PoC repo, EPSS high and rising |
| 3 -- possible | exploit exists, requires access/conditions | technique in ATT&CK, partial controls |
| 2 -- unlikely | theoretical, no public tooling | research only |
| 1 | requires multi-step preconditions you cannot evidence | -- |

Anchoring likelihood this way keeps the register current by construction, because the inputs -- public exploitation, ransomware behavior, weaponization -- move on their own and force the scores to move with them. A register re-scored only at annual review is blind for eleven months while the threat picture keeps moving without it.

## Bridging a finding to business impact

The daily work of risk assessment is bridging, and the bridge is where most methods collapse. A pentest finding -- say, an unauthenticated API exposing customer records -- is a fact about a system. The risk statement must be a sentence about the business: unauthorized parties can access customer personal data, triggering breach-notification obligations and contractual penalties. The bridge has three spans: technical impact (what the attacker can do), business consequence (what that does to the organization), and control context (what existing controls slow or contain it).

Methods that skip control context systematically overstate risk and burn credibility; methods that lean on controls too heavily systematically understate it, because controls fail exactly when risk materializes. My rule: credit a compensating control in the score only if I have personally seen it work, not if the architecture diagram shows it. That rule exists because I have spent years being paid to walk through controls that existed beautifully on diagrams. The honest scoring of compensating controls is a three-state problem, and the middle state is where organizations lie to themselves:

| Control state | Source | Score treatment |
|---|---|---|
| implemented and evidenced | test result, log sample | full credit |
| claimed but unverified | vendor or owner statement | no credit, gap noted |
| knowingly absent | -- | explicit in the register |

## Two states and the lie between them

A control you believed you had is more dangerous than one you knowingly lack. The knowingly-lacking one sits in the register; the unverified one is guarding your architecture diagrams. Verification is a test, not a conversation -- and the evidence request should be specific enough that failure to produce it is itself the answer:

```
# compensating control evidence checklist (any item unfilled = no credit)
[X] control exists in configuration, with device/policy ID
[ ] control tested from the path an attacker would use (test record ref)
[ ] control generates telemetry a human reads (log sample attached)
[ ] control has an owner who knew it was load-bearing
```

## Calibrate the scale against the business, not the other way round

The qualitative scale itself needs calibration against the organization's actual loss history, and this step is skipped almost everywhere. A "Major" impact for a payment processor and for a hospital mean different things, and a scale imported from a consulting template will misrank your risks from day one. The calibration work is concrete: sit with finance, legal, and operations, and pin each impact level to real thresholds -- revenue at risk, regulatory penalty exposure, outage minutes on named services, customer records affected.

The effect of calibration is political in a useful way: once impact levels carry agreed numbers, risk acceptance stops being an argument between security and the business and becomes a question of which agreed box a scenario falls into. I have watched risk acceptance meetings transform from status contests into short technical discussions purely because the scale had been anchored to figures both sides had already signed. The same discipline applies to acceptance itself: nothing is accepted until a named person with a title signs it, with an expiry date and the compensating controls listed. An acceptance register with two hundred entries is not a process, it is a landfill hiding a capacity problem.

## Cadence: triggers, not anniversaries

An annual risk workshop is a compliance ritual. What works operationally is a small set of triggers that force re-assessment: an assessment-relevant vulnerability with public exploitation; an architecture change in a critical system; a new business line or data flow; a sector incident that used a technique relevant to your register; and a completed red-team or purple-team engagement -- because a red-team report is a risk assessment executed by someone who had to prove the likelihood. Between triggers the register does not need touching, and pretending it does produces noise.

Triggers also give you a defensible answer to auditors who ask when risks are reviewed -- "on defined events, and here is the evidence each trigger fired" is a stronger control story than "annually." One pattern from my own engagements worth institutionalizing: every red-team report should end with a diff against the client's register -- which of their top risks we confirmed, which we contradicted, and what we found that was not on it. The contradiction list is the register's calibration feedback, and almost no organization collects it.

If your risk register would not surprise a real attacker -- if nothing in it has ever been exploited, changed, or argued over -- it is not managing risk, it is decorating it.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
