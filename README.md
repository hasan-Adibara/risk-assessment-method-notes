# Risk assessment: a register that never changes its mind is filing, not assessing

The register I inherited last January listed forty-one risks. Thirty-eight carried exactly the score they were given in 2022, and not one would have predicted the incidents the company actually had in the years between. That is when it clicked: a risk assessment is not a document, it is an argument -- and most registers are arguments nobody ever has to win. The mechanism of decay is structural: a risk is scored once at birth, the score becomes identity, and every update after is a negotiation about the number rather than a fresh question about the world. If your method cannot move a High to Low because the environment genuinely changed, or force a Low into High because an attacker technique evolved, you do not have a method. You have a filing system.

Everything below builds assessments allowed to be wrong and required to notice.

## Qualitative scales work until they have to communicate money

The classic 5x5 likelihood-impact matrix survives because it is honest about ignorance: it admits we cannot compute annual loss expectancy for an APT. Its failure mode is aggregation arithmetic -- multiplying two ordinal numbers and sorting the results is astrology with axis labels. Keep the multiplication out of decision papers. A "4x4 = 16" implies a precision that does not exist, and it lets a likelihood-4-impact-4 risk rank above a likelihood-5-impact-3 one when the second is objectively worse for the business. What works is two layers: keep the qualitative scale for screening and the risk conversation, but force every High and Critical to carry a concrete scenario-based impact statement in business language -- this system, this downtime, this regulatory exposure, this named customer consequence. The impact statement is what survives contact with the executive audience; the matrix is the entry ticket. I have watched boards approve seven-figure remediations off a well-written scenario the same matrix had rated Medium for two years -- the scenario made the consequence undeniable while the number had been ignorable. The division of labor matters more than the scale: the matrix's job is triage, the scenario's job is persuasion, and confusing the two produces registers that are simultaneously useless and believed.

## Score half-life: the mental model that explains why registers rot

I organize the whole decay problem around one frame I call **score half-life**: every risk score is a claim about the world, and the claim decays at a rate set by how fast its inputs move -- so the assessment method's real job is to know each score's half-life and re-derive the score before it expires. The half-lives differ by orders of magnitude, and that is the analytical content. A likelihood score anchored to "is this CVE exploited in the wild" has a half-life of weeks: KEV entries land, exploit code drops, EPSS moves daily, and a likelihood-4 claim from March is quietly wrong by May. An impact score anchored to business thresholds has a half-life of years -- the regulatory penalty for losing subscriber records does not move until the regulation does. Impact scores rot slowest and likelihood scores rot fastest; a register that re-reviews everything annually applies one clock to claims with hundred-fold different decay rates. Control claims sit in between: a control verified by a test decays at the test cadence; one verified by an architecture diagram was never alive. The model earns its keep in review design: instead of an annual workshop over the whole register, schedule re-derivation per risk by input class -- likelihoods re-checked on trigger events (KEV entries, sector incidents, test results) on a cadence of weeks to months, control claims re-verified on their test cycles, impacts re-anchored only when the business or the law moves. The register stops being a snapshot aging ever after and becomes a set of claims each stamped with its own expiry -- the first question at any review is no longer "is 16 still the right number" but "which of this score's inputs moved."

## Threat-informed likelihood -- anchor the number to something that moves

Where does likelihood come from in your method? If the answer is "the risk owner's intuition," you have a bias generator. The fix that has held up across several engagements is anchoring likelihood to observable evidence: exploit availability (working public code, or artisanal exploitation), attacker prevalence for the technique in ATT&CK data, your own detection coverage, and the exposure of the asset to the attacker populations that target your sector. The evidence check is mechanical, which is what keeps it honest -- one query per candidate risk, run on trigger events, not from memory:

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

A telecom core network and a retail web farm face different adversary economics and should not share an unqualified likelihood scale. The anchors I calibrate look like this:

| Level | Operational definition | Evidence that justifies it | Input half-life |
|---|---|---|---|
| 5 -- expected | exploited in the wild against this sector this year | KEV entry, sector incident reports | weeks |
| 4 -- likely | working public exploit, no preconditions | PoC repo, EPSS high and rising | weeks to months |
| 3 -- possible | exploit exists, requires access/conditions | technique in ATT&CK, partial controls | months |
| 2 -- unlikely | theoretical, no public tooling | research only | quarters |
| 1 | requires multi-step preconditions you cannot evidence | -- | n/a |

Anchoring likelihood keeps the register current by construction: the inputs -- public exploitation, ransomware behavior, weaponization -- move on their own and force the scores to follow. A register re-scored only at annual review is blind for eleven months.

## The operator's decision path: forks where assessments go wrong

The method's decision tree starts at scoring, and the first fork decides whether the register is honest. **Fork one: a high-scored risk has a compensating control claimed on paper.** The tempting move is to discount the score for the control -- it is documented, the vendor attests, and the discount makes the register look managed. Wrong turn, and the mechanism is worth stating: an unverified control is a claim, and scoring as if claims were facts is how a Medium rating gets attached to a path that is wide open; I have spent years paid to walk through controls that existed beautifully on diagrams. The right move is the three-state treatment below -- full credit only for tested evidence, no credit for claims, the claim itself recorded as the gap. **Fork two: the re-derivation says a beloved risk is now Low.** The tempting move is to keep it High because the register "balanced" around it. Wrong turn: a register that cannot demote cannot promote, because both require scores to answer to evidence rather than politics. The right move is to downgrade loudly, with the evidence attached -- the downgrade licenses the next upgrade. **Fork three, mid-assessment: the scenario you are writing is getting complicated.** The tempting move is to keep enriching -- more preconditions, more nuance. Wrong turn: a scenario with many preconditions argues its own likelihood down (each precondition is a gate an attacker must pass), and complexity in the write-up usually means the assessor is negotiating with the finding instead of scoring it. The right move is to state the simplest scenario that reaches material impact; if even that one requires five gates, the likelihood level already says it.

## Bridging a finding to business impact

The daily work of risk assessment is bridging, and the bridge is where methods collapse. A pentest finding -- an unauthenticated API exposing customer records -- is a fact about a system; the risk statement must be a sentence about the business: unauthorized parties can access customer personal data, triggering notification obligations and contractual penalties. The bridge has three spans: technical impact (what the attacker can do), business consequence (what that does to the organization), and control context (what existing controls slow it).

Methods that skip control context overstate risk; methods that lean on controls too heavily understate it, because controls fail when risk materializes. My rule: credit a compensating control only if I have seen it work, not if the diagram shows it.

## Two states and the lie between them

A control you believed you had is more dangerous than one you knowingly lack. The knowingly-lacking one sits in the register; the unverified one guards your diagrams. Verification is a test, not a conversation -- make the evidence request specific enough that failure to produce it is itself the answer:

```
# compensating control evidence checklist (any item unfilled = no credit)
[X] control exists in configuration, with device/policy ID
[ ] control tested from the path an attacker would use (test record ref)
[ ] control generates telemetry a human reads (log sample attached)
[ ] control has an owner who knew it was load-bearing
```

The honest scoring of compensating controls is a three-state problem, and the middle state is where organizations lie to themselves:

| Control state | Source | Score treatment | Decay clock |
|---|---|---|---|
| implemented and evidenced | test result, log sample | full credit | test cycle |
| claimed but unverified | vendor or owner statement | no credit, gap noted | expires immediately |
| knowingly absent | -- | explicit in the register | review trigger |

## Calibrate the scale against the business, not the other way round

The qualitative scale needs calibration against the organization's actual loss history, and this step is skipped almost everywhere. A "Major" impact for a payment processor and for a hospital mean different things, and a scale imported from a consulting template misranks your risks from day one. The calibration work is concrete: sit with finance, legal, and operations, and pin each impact level to real thresholds -- revenue at risk, penalty exposure, outage minutes, records affected.

Calibration has a useful political effect: once impact levels carry agreed numbers, risk acceptance stops being an argument between security and the business and becomes a question of which box a scenario falls into. I have watched acceptance meetings turn from status contests into short technical discussions purely because the scale was anchored to figures both sides had signed. The same discipline applies to acceptance: nothing is accepted until a named person with a title signs it, with an expiry date and the compensating controls listed. An acceptance register with two hundred entries is not a process, it is a landfill hiding a capacity problem.

## Cadence: triggers, not anniversaries

An annual risk workshop is a compliance ritual. What works operationally is a small trigger set: an assessment-relevant vulnerability with public exploitation; an architecture change in a critical system; a new business line or data flow; a sector incident using a technique relevant to your register; a completed red-team or purple-team engagement -- a red-team report is a risk assessment executed by someone who had to prove the likelihood. Between triggers the register does not need touching, and pretending it does produces noise.

The arithmetic makes the cadence argument better than principle does. Fifty risks reviewed annually get fifty fresh looks a year; the same register with likelihood half-lives of one to three months needs a hundred to three hundred re-derivations a year to stay honest -- each a fifteen-minute evidence pull, not a workshop, so total load is comparable while freshness is not. Trigger-based review pays the decay bill without a standing committee: the KEV feed fires, likelihoods re-derive in an afternoon, and the register moves at the speed of the threat, not the fiscal calendar.

Triggers also give a defensible answer to auditors asking when risks are reviewed -- "on defined events, and here is the evidence each fired" beats "annually." One pattern worth institutionalizing: every red-team report ends with a diff against the client's register -- confirmed, contradicted, missing. That contradiction list is the register's calibration feedback, and nobody collects it.

## Where assessments fail, and how to notice before the audit does

Failure in a register announces itself in patterns, and each has a wrong recovery that deepens it. **The scores stop moving -- nothing has changed category in a year.** You notice when the diff between annual versions is empty except dates. Wrong recovery: conclude the environment is stable. Right recovery: audit the inputs -- if no KEV entry, exploit release, or sector incident moved a single likelihood, the evidence pull has stopped and the register is coasting on 2022's threat picture. **A risk's score was argued down in a meeting without new evidence.** You notice in the minutes: the change has a vote attached, not a test. Wrong recovery: live with it, because the meeting has authority. Right recovery: revert and restate the evidence rule -- scores move on inputs; the meeting can commission a test but cannot substitute for one. **The impact scenarios have drifted from the business.** You notice when a board member reads a "Major" scenario and it describes a system they divested. Wrong recovery: rewrite scenarios annually as a project. Right recovery: re-anchor impact thresholds whenever finance and legal re-anchor their own numbers. **An accepted risk detonates.** You notice from the incident, and the register entry with a name, a date, and compensating controls is either there or it is not. Wrong recovery: hide the acceptance entry and let the postmortem find "nobody knew." Right recovery: produce the signed acceptance, treat the detonation as calibration data (the scenario understated impact, or the control failed its claim), and let the process take the hit instead of a person -- the moment acceptance becomes career-dangerous, every future deferral goes underground. The meta-signal across all four: a healthy register produces surprises, and a register that never surprises anyone has stopped listening to the world it is supposed to describe.

If your register would not surprise a real attacker -- if nothing in it has ever been exploited, changed, or argued over -- it is not managing risk, it is decorating it.

## The dialectic: the strongest risk method is quantitative loss modeling -- and its inputs are fictions with confidence intervals

Quantitative methods (loss exceedance curves, Monte Carlo over frequency and magnitude) force honesty qualitative scales hide: you cannot run the simulation without stating a number and a distribution, and the output is a range you can defend or abandon. The objection: the inputs are fictions dressed in decimal points, and a fabricated input inside a rigorous machine produces theater with error bars. The resolution is not to retreat to High/Medium/Low; it is to treat inputs as claims with owners and evidence, which is what the threat-informed likelihood anchoring does. A frequency claim tied to observed scan volume or published sector incident rates is a different kind of fiction than a gut feeling -- it can be wrong in a discoverable way. Can a board tell the difference? They can if the register shows the anchor next to the number, and the review cadence asks "did the anchor move" rather than "is the score still right." The practical edge: the method's value is not the precision of its output but the precision of its arguments -- a register that records why a number moved has more decision value than one that records that it moved.

## End-to-end trace: one finding from pentest report to board risk line

Follow the finding and watch every translation. (1) Finding -- the pentest report states an unauthenticated API exposes tenant data, with the request pair as proof; no likelihood, no score, just fact. (2) Enrichment -- the register pulls three anchors: exposed asset count from the CMDB, data classification from the DLP inventory, observed external probing of that API path from the WAF logs; the probing count moves likelihood from narrative to evidence. (3) Modeling -- magnitude is a range (regulatory exposure, notification cost, worst-case churn) with the business owner's sign-off, because the security team cannot own a business loss number alone. (4) Scoring -- the quantitative pass runs with the anchored frequency and signed magnitude range; the output is a loss distribution, summarized as a range and an expected value. (5) Treatment -- the board sees the range, the top anchor, and the treatment cost; mitigation reduces the anchor (WAF rule) or the magnitude (data minimization), and the register records which one. (6) Verification -- the next test cycle re-tests the specific control, and the register moves on evidence, not on the calendar. Seven steps and the board line inherits every one; registers lie when step 2 gets skipped and the range becomes decoration.

## Actor tiers on the same weakness

A checkbox auditor scores everything High/Medium/Low from a template, and their register drifts the moment the estate changes because nothing anchors it. A professional risk function runs the anchored model, and their argument survives audit because each number has an owner and a source. An attacker -- the tier risk methods keep forgetting -- does not read the register; they exploit whatever the register misjudged, and across breaches the misjudged entries are the ones whose anchors were stale or absent. 

## Detection artifact: the stale-input detection rule

```text
# detection_rule: risk register stale-input watch
# intent: keep every scored entry anchored to live evidence
DATA:      risk register export + anchor sources (CMDB, WAF/IPS stats,
           scan coverage, threat intel feeds) on their native cadences
MATCH:     for each register entry, age of its oldest input artifact
ALERT-A:   input artifact older than 180d -> P3, refresh before next review
ALERT-B:   entry scored without any anchor artifact at all -> P2, re-derive
ALERT-C:   anchor source changed materially (asset count +/-20%, new probing
           on the exposed path) while entry unchanged -> P3, re-score
REPORT:    staleness ratio = stale entries / total, trended per quarter
GATE:      board pack excludes entries failing ALERT-B
```

The rule turns "the register is stale" from an audit finding into a weekly count, and the trend moves the review-cadence conversation.

## What I would hunt next

Two gaps. First: anchor half-lives per source type -- scan coverage decays in weeks, CMDB counts in months, threat-intel frequency estimates in years; measuring each anchor's real half-life would let cadence triggers fire on evidence rather than anniversaries. Both gaps need the register to be data, the same prerequisite every idea here rests on.

## Proof of concept

v5-poc/risk-assessment-method-notes-poc.py is the likelihood evidence pull in stdlib: it reads the register fixture, re-derives likelihood from the three triggers (exploitation observed, public code, technique prevalence), and decays any row past its class half-life. The core:

```python
score = sum(WEIGHTS[k] for k in ("exploited", "public-code",
                                 "prevalent") if r[k])
days = (today - datetime.strptime(r["revalidated"],
        "%Y-%m-%d").date()).days
if days > half:
    print("-> STALE (re-anchor or retire the score)")
```

Expected output: `[reval ]` lines per re-scored row (the fixture lowers R-021 on thin evidence), `[decay ]` lines for R-014 and R-007, whose scores went 130 and 224 days without re-anchoring against 60- and 90-day half-lives, and a `[queue ]` summary that is the re-assessment meeting agenda. A register that never changes its mind is one where this queue prints empty while the world moved.

## The lab

v5-lab/risk-assessment-method-notes-lab.yml runs the re-valuation in a stock python container against the fixture. No network: a likelihood number is a claim about live evidence, and the stale row is a finding about the register.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
Qualitative matrices are the shared language; the senior surface is *calibration honesty* — a 5x5 heat map's numbers are ordinal opinions, and decisions priced as if they were cardinal values produce confidently wrong prioritization. The senior practice is treating likelihood/impact scoring as a forecast discipline: record predictions, score their outcomes, and calibrate the estimators, because an organization's risk scores are only as good as the demonstrated accuracy of the people producing them.

### The advanced variant
Two disciplines past the matrix: *loss-magnitude anchoring* (replace "high impact" with a range of real loss events — regulatory, operational, reputational — expressed in the client's currency; ranges, not points, because false precision is the method's cardinal sin), and *the scenario-based bridge* (connect the abstract register to concrete attack-path scenarios from the technical repos — a risk register entry that cannot name one realistic scenario that realizes it has not been assessed, it has been labeled). The advanced output is a register whose every row survives the question "what would have to be true for this to happen?"

### The hand-off
The concrete scenarios come from the technical repos (`active-directory-attack-paths`, `ssrf-exploitation-chains`, and siblings); the scoring vocabulary is `cvss-scoring-guide`; the governance consumption pairs with `nist-csf-mapping-playbook` and `iso27001-implementation-notes`.
