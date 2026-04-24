# Rust Security Researcher — Solodit Intelligence Skill

> Elite-level Rust smart-contract security research powered by the Cyfrin Solodit vulnerability database.  
> Surface, triage, and deeply analyse every confirmed HIGH/MEDIUM finding in Rust — no false positives, no noise.

---

## What this skill does

This skill turns Claude into a lead Rust security researcher with direct, structured access to Solodit's 50,000+ confirmed audit findings. It is scoped exclusively to Rust-based on-chain programs — primarily Solana / Anchor, but also CosmWasm, ink!, and Move-via-Rust — and enforces a strict false-positive filter so every result it surfaces is exploitable, auditor-confirmed, and backed by a named firm.

In practice it lets you:

- Pull every reported HIGH and MEDIUM Rust finding from Solodit in seconds, sorted by recency or quality
- Classify each finding against a 35-class Rust bug taxonomy (R01–R35) with precise code-level signals
- Run five targeted search phases — broad baseline, keyword sweeps, tag filters, firm deep-dives, quality-gated
- Triage results through an 8-point false-positive checklist before anything is reported
- Get structured output for every valid finding: slug, exploit path, vulnerable code pattern, impact, and remediation

---

## RSR Setup

```
git clone https://github.com/mayowaolatunji/RSR-Skill.git
cd RSR-Skill
bash setup.sh
```
setup.sh prompts for the sk_ key, validates it with a live API call, writes export CYFRIN_API_KEY=... to ~/.zshrc / ~/.bashrc, and confirms with a green tick. One-time only.
Run the skill on any file from Claude Code:
```
/rsr path/to/your/program.rs
```
