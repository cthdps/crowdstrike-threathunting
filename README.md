# CrowdStrike Threat Hunting Queries

This repository contains **real-world CrowdStrike Falcon threat hunting queries** curated from operational threat hunting and detection engineering work, then normalized for public sharing.

The focus is on **hypothesis‑driven hunts**, **high‑signal detections**, and **analyst‑friendly logic** rather than vendor marketing examples or toy queries.

---

## What This Repo Is

✅ A practical library of CrowdStrike Falcon Event Search / FQL queries  
✅ Organized by tactic and use case  
✅ Written for hunters, detection engineers, and senior SOC analysts  
✅ Designed to be readable, reviewable, and adaptable  

---

## What This Repo Is Not

❌ A turnkey detection product  
❌ A guarantee of coverage  
❌ Environment‑specific logic  
❌ Copy‑paste‑to‑production without validation  

All queries **must be tested and tuned** for your environment.

---

## Repository Structure

Each query is stored as a standalone Markdown file containing:
- Context and intent
- The CrowdStrike query itself
- (Where applicable) MITRE ATT&CK mapping
- Notes on expected findings and false positives

---

## Platforms & Syntax

- **CrowdStrike Falcon**
  - Event Search
  - FQL‑style syntax
- Some queries may also translate cleanly to **LogScale**

Queries are intentionally kept **close to native Falcon syntax** for clarity and copy/paste usability.

---

## Intended Audience

- Threat Hunters (CTH / Purple Team)
- Detection Engineers
- SOC L2–L4 Analysts
- Security researchers evaluating real detection logic

---

## Usage Guidance

1. Read the query context first
2. Run with scoped hosts or time ranges
3. Validate parent/child relationships
4. Pivot before alerting
5. Tune aggressively for your environment

These queries are best used as:
- Hunting starting points
- Detection engineering candidates
- Training material for junior analysts

---

## Disclosure & Safety

- No customer data
- No production hostnames
- No proprietary detections
- No sensitive IOCs unless already public

This repository is intended for **defensive security research only**.

---

## Contributing

Contributions are welcome if they meet the following bar:
- Clear intent
- Realistic adversary behavior
- Minimal noise
- Well‑explained logic

If you submit a query, assume someone else will read, challenge, and reuse it.

---

## License

MIT License

Use freely. Attribute responsibly.
