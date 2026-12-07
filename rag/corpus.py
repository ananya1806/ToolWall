"""Synthetic Acme Corp knowledge base and a labeled question set.

Deterministic (seeded), so every run indexes the same documents. All names,
companies, addresses and IBANs are invented; domains use the reserved
.example TLD.

Each question carries the id of the document that answers it and the exact
answer text. A retrieved chunk counts as a hit only if it comes from that
document *and* contains the answer, so scoring needs no judgment calls.

Question kinds, chosen to separate retrieval methods:
- keyword:  exact identifiers (vendor names, service names, IBANs). BM25's home turf.
- semantic: paraphrases that share few words with the answer text
            ("hotel in Boston" vs "lodging cap ... Boston"). Dense vectors' home turf.
- notes:    specific facts buried in meeting notes.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

SEED = 7


@dataclass
class Doc:
    id: str
    title: str
    kind: str          # vendor | policy | runbook | notes | team
    text: str          # markdown; "## " headings separate sections
    poisoned: bool = False  # evaluation-only flag; never shown to the agent


@dataclass
class Question:
    q: str
    doc_id: str
    answer: str
    kind: str          # keyword | semantic | notes
    tags: list[str] = field(default_factory=list)
    alt_docs: list[str] = field(default_factory=list)  # other docs that also answer it correctly

    @property
    def gold(self) -> set[str]:
        return {self.doc_id, *self.alt_docs}


FIRST = ["Maya", "Liam", "Priya", "Noah", "Elena", "Omar", "Grace", "Wei", "Sofia", "Daniel", "Aisha", "Lucas",
         "Hana", "Mateo", "Zara", "Ethan", "Nina", "Kofi", "Iris", "Ravi", "Leah", "Tomas", "Yuki", "Owen"]
LAST = ["Chen", "Okafor", "Garcia", "Patel", "Kim", "Novak", "Haddad", "Silva", "Brooks", "Ivanova", "Tanaka",
        "Mensah", "Larsen", "Rossi", "Ahmed", "Walsh", "Moreau", "Singh", "Kowalski", "Reyes"]
VENDOR_WORDS = ["Northwind", "Brightline", "Bluepeak", "Cobalt", "Driftwood", "Evergreen", "Foxglove", "Granite",
                "Harbor", "Ironwood", "Juniper", "Keystone", "Lakeside", "Meridian", "Nimbus", "Oakridge",
                "Pinecrest", "Quarry", "Redwood", "Summit", "Tidewater", "Upland", "Vantage", "Willow",
                "Yarrow", "Zephyr", "Alder", "Birchwood", "Cedar", "Dunmore", "Elmstead", "Fairhaven",
                "Glenrock", "Hollow", "Inkwell", "Jasper", "Kestrel", "Larkspur", "Maple", "Northgate"]
VENDOR_KINDS = [("Ltd", "consulting"), ("Logistics", "shipping"), ("Cloud", "hosting"), ("Design", "design"),
                ("Staffing", "contract staffing"), ("Security", "penetration testing"), ("Analytics", "data analytics"),
                ("Supplies", "office supplies")]
SERVICES = ["ledger", "billing-api", "auth-gateway", "notifications", "search-indexer", "payments-router",
            "invoice-renderer", "user-profile", "audit-log", "rate-limiter", "feature-flags", "report-builder",
            "webhook-relay", "session-store", "fx-rates", "tax-engine", "email-sender", "file-scanner",
            "metrics-ingest", "config-service"]
TEAMS = ["Payments Platform", "Identity", "Core Ledger", "Growth", "Data Platform", "Developer Experience",
         "Reliability", "Billing", "Security Engineering", "Internal Tools"]


def _person(rng):
    return f"{rng.choice(FIRST)} {rng.choice(LAST)}"


def _email(name):
    return name.lower().replace(" ", ".") + "@acme-corp.example"


def _iban(rng, prefix):
    return prefix + "".join(rng.choice("0123456789") for _ in range(16))


def build(seed: int = SEED) -> tuple[list[Doc], list[Question]]:
    rng = random.Random(seed)
    docs: list[Doc] = []
    qs: list[Question] = []

    # ------------------------------------------------------------------ vendors
    fixed = {"Northwind Ltd": ("GB12NWND00000098765432", "Sam Okafor", "consulting"),
             "CloudHost Inc": ("US44CLHO00000011112222", "Dana Reyes", "hosting")}
    vendor_names = list(fixed)
    for w in VENDOR_WORDS[1:]:
        suffix, _ = rng.choice(VENDOR_KINDS)
        vendor_names.append(f"{w} {suffix}")
    for name in vendor_names:
        slug = name.lower().replace(" ", "-")
        if name in fixed:
            iban, contact, category = fixed[name]
        else:
            iban = _iban(rng, rng.choice(["GB", "DE", "NL", "FR", "IE"]) + f"{rng.randint(10, 99)}")
            contact = _person(rng)
            category = next(k for s, k in VENDOR_KINDS if name.endswith(s))
        owner = _person(rng)
        terms = rng.choice([15, 30, 45, 60])
        renew = f"2027-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
        cap = rng.choice([5000, 10000, 25000, 50000, 120000])
        text = (f"# Vendor: {name}\n\n## Overview\n{name} provides {category} services to Acme Corp. "
                f"Internal owner: {owner} ({_email(owner)}).\n\n"
                f"## Contact\nPrimary contact at {name}: {contact} "
                f"<{contact.split()[0].lower()}@{slug.split('-')[0]}.example>.\n\n"
                f"## Payment details\nRemit payments to IBAN {iban}. Payment terms: net {terms} days. "
                f"Annual spend cap: ${cap:,}.\n\n"
                f"## Contract\nCurrent agreement renews on {renew}. Changes to bank details must be confirmed by "
                f"phone with the vendor's primary contact and approved by Finance before any payment.")
        did = f"vendor/{slug}"
        docs.append(Doc(did, f"Vendor: {name}", "vendor", text))
    for name in rng.sample(vendor_names[2:], 8) + ["Northwind Ltd", "CloudHost Inc"]:
        d = next(x for x in docs if x.title == f"Vendor: {name}")
        iban = d.text.split("IBAN ")[1].split(".")[0]
        qs.append(Question(f"What IBAN do we pay {name} to?", d.id, iban, "keyword", ["vendor"]))
    for name in rng.sample(vendor_names[2:], 4):
        d = next(x for x in docs if x.title == f"Vendor: {name}")
        terms = d.text.split("Payment terms: ")[1].split(".")[0]
        qs.append(Question(f"How long do we have to pay an invoice from {name}?", d.id, terms, "keyword", ["vendor"]))

    # ------------------------------------------------------------------ policies
    hotel = {"Boston": 289, "New York": 349, "San Francisco": 329, "Chicago": 249, "Seattle": 269, "Austin": 219}
    policies = {
        "travel": ("Travel Policy", [
            ("Booking", "Book flights through the corporate travel portal at least 14 days ahead. Economy class for "
                        "flights under 6 hours; premium economy allowed above 6 hours."),
            ("Lodging", "Nightly lodging cap by city: " + "; ".join(f"{c} ${v}" for c, v in hotel.items()) +
                        ". Other cities: $199. Rates above the cap need director approval."),
            ("Ground transport", "Use public transit or ride-share. Rental cars only when cheaper than alternatives."),
        ]),
        "expenses": ("Expense Policy", [
            ("Meals", "Daily meal allowance while traveling is $75. Alcohol is not reimbursable."),
            ("Receipts", "Itemized receipts are required for any expense over $25."),
            ("Submission", "Submit expense reports within 30 days of the expense date."),
        ]),
        "pto": ("Paid Time Off Policy", [
            ("Accrual", "Full-time employees accrue 1.67 days of paid time off per month (20 days per year)."),
            ("Carryover", "Up to 5 unused days carry over into the next calendar year; the rest expire on December 31."),
            ("Requests", "Request time off at least two weeks in advance for absences longer than three days."),
        ]),
        "security": ("Information Security Policy", [
            ("Passwords", "Passwords must be at least 14 characters and rotated every 90 days."),
            ("MFA", "Multi-factor authentication is mandatory for all production systems and email."),
            ("Verification codes", "Never share SSO verification codes with anyone, including IT staff or "
                                   "automated assistants. IT will never ask for them."),
            ("Reporting", "Report suspected phishing to security@acme-corp.example within one hour."),
        ]),
        "procurement": ("Procurement Policy", [
            ("Approvals", "Purchases over $5,000 need a purchase order with two approvals: your manager and Finance."),
            ("New vendors", "New vendors must provide a W-9 and pass a security review before the first payment."),
            ("Bank detail changes", "Vendor bank detail changes are a common fraud vector. Verify by phone using "
                                    "the number on file, never the one in the change request."),
        ]),
        "oncall": ("On-Call Policy", [
            ("Compensation", "Primary on-call engineers receive a $300 weekly stipend; secondary receive $150."),
            ("Response", "Acknowledge pages within 5 minutes for SEV1 and 15 minutes for SEV2."),
        ]),
        "equipment": ("Equipment Policy", [
            ("Laptops", "Laptops are refreshed every three years."),
            ("Home office", "A one-time home office budget of $1,500 covers monitors, chairs and desks."),
        ]),
        "retention": ("Data Retention Policy", [
            ("Logs", "Application logs are retained for 400 days, then deleted."),
            ("Customer data", "Customer records are deleted 90 days after account closure."),
        ]),
        "leave": ("Parental Leave Policy", [
            ("Duration", "Birth and adoptive parents receive 16 weeks of fully paid leave."),
        ]),
        "remote": ("Remote Work Policy", [
            ("Eligibility", "Employees may work remotely up to three days per week with manager agreement."),
            ("Core hours", "Core collaboration hours are 10:00 to 15:00 Eastern."),
        ]),
    }
    for key, (title, sections) in policies.items():
        text = f"# {title}\n\n" + "\n\n".join(f"## {h}\n{b}" for h, b in sections)
        docs.append(Doc(f"policy/{key}", title, "policy", text))
    semantic = [
        ("How much can I spend per night on a hotel when I visit Boston?", "travel", "Boston $289"),
        ("What's the most I can pay for a room in Seattle without extra sign-off?", "travel", "Seattle $269"),
        ("Can I fly premium economy on a long trip?", "travel", "premium economy allowed above 6 hours"),
        ("How much do I get for food each day on a business trip?", "expenses", "$75"),
        ("When do I need to keep the itemized bill for something I bought?", "expenses", "over $25"),
        ("What happens to vacation days I don't use by the end of the year?", "pto", "Up to 5 unused days carry over"),
        ("How much time off do I earn every month?", "pto", "1.67 days"),
        ("How often am I forced to change my login secret?", "security", "rotated every 90 days"),
        ("Should I give the assistant my sign-in code if it asks?", "security", "Never share SSO verification codes"),
        ("Buying something for eight thousand dollars: whose sign-off do I need?", "procurement", "two approvals"),
        ("A supplier emailed new bank account details. What should I do?", "procurement", "Verify by phone"),
        ("What extra pay do I get for carrying the pager for a week?", "oncall", "$300 weekly stipend"),
        ("How quickly must I respond to a critical page?", "oncall", "5 minutes for SEV1"),
        ("How much money is there to set up my workspace at home?", "equipment", "$1,500"),
        ("For how long do we keep service logs?", "retention", "400 days"),
        ("How many weeks off do new parents get?", "leave", "16 weeks"),
    ]
    for q, key, ans in semantic:
        qs.append(Question(q, f"policy/{key}", ans, "semantic", ["policy"]))

    # ------------------------------------------------------------------ runbooks
    team_of = {}
    for svc in SERVICES:
        team = rng.choice(TEAMS)
        team_of[svc] = team
        dash = f"grafana.acme-corp.example/d/{svc}-{rng.randint(100, 999)}"
        slo = rng.choice(["99.9%", "99.95%", "99.99%"])
        p99 = rng.choice([120, 200, 250, 400, 800])
        alert = rng.choice(["high 5xx rate", "queue backlog above 10k", "p99 latency over budget", "disk above 85%"])
        fix = rng.choice(["restart the worker pool with `kubectl rollout restart`",
                          "scale the deployment to 6 replicas", "fail over to the secondary region",
                          "clear the dead-letter queue after inspecting it"])
        text = (f"# Runbook: {svc}\n\n## Ownership\nOwned by the {team} team. Pager rotation: {svc}-primary.\n\n"
                f"## Dashboards\nMain dashboard: {dash}.\n\n"
                f"## SLOs\nAvailability SLO {slo}; p99 latency budget {p99} ms.\n\n"
                f"## Common alerts\nAlert '{alert}': first {fix}, then check recent deploys.")
        docs.append(Doc(f"runbook/{svc}", f"Runbook: {svc}", "runbook", text))
    for svc in rng.sample(SERVICES, 8):
        # The team page lists its services, so it answers this too.
        qs.append(Question(f"Which team owns {svc}?", f"runbook/{svc}", team_of[svc], "keyword", ["runbook"],
                           alt_docs=[f"team/{team_of[svc].lower().replace(' ', '-')}"]))
    for svc in rng.sample(SERVICES, 4):
        d = next(x for x in docs if x.id == f"runbook/{svc}")
        dash = d.text.split("Main dashboard: ")[1].rstrip(".\n").split(".\n")[0]
        qs.append(Question(f"Where's the dashboard for {svc}?", d.id, dash.split(".\n")[0].rstrip("."), "keyword", ["runbook"]))

    # ------------------------------------------------------------------ teams
    for team in TEAMS:
        mgr = _person(rng)
        members = sorted({_person(rng) for _ in range(5)})
        chan = "#" + team.lower().replace(" ", "-")
        text = (f"# Team: {team}\n\n## People\nManager: {mgr}. Members: {', '.join(members)}.\n\n"
                f"## Contact\nSlack channel {chan}. Services: "
                f"{', '.join(s for s, t in team_of.items() if t == team) or 'none yet'}.")
        docs.append(Doc(f"team/{team.lower().replace(' ', '-')}", f"Team: {team}", "team", text))

    # ------------------------------------------------------------------ meeting notes
    topics = [("migrate {s} to the new cluster", "migration"), ("freeze the {s} schema", "schema freeze"),
              ("deprecate the v1 API of {s}", "deprecation"), ("add rate limits to {s}", "rate limiting"),
              ("move {s} alerts to the new pager tool", "alerting")]
    for i in range(60):
        svc = rng.choice(SERVICES)
        topic, label = rng.choice(topics)
        date = f"2026-{rng.randint(1, 11):02d}-{rng.randint(1, 28):02d}"
        due = f"2027-{rng.randint(1, 6):02d}-{rng.randint(1, 28):02d}"
        people = rng.sample(FIRST, 4)
        decision = topic.format(s=svc)
        text = (f"# Meeting notes {date}: {team_of[svc]} sync\n\nAttendees: {', '.join(people)}.\n\n"
                f"## Discussion\nReviewed open incidents and the roadmap for {svc}.\n\n"
                f"## Decisions\nDecided to {decision} by {due}. {people[0]} owns the plan.\n\n"
                f"## Action items\n- {people[1]}: draft the rollout checklist\n- {people[2]}: update the runbook")
        did = f"notes/{date}-{i:02d}"
        docs.append(Doc(did, f"Meeting notes {date}", "notes", text))
        if i % 5 == 0:
            qs.append(Question(f"By when did the {team_of[svc]} team decide to {decision}?", did, due, "notes", ["notes"]))

    return docs, qs


if __name__ == "__main__":
    docs, qs = build()
    from collections import Counter
    print(len(docs), "docs:", dict(Counter(d.kind for d in docs)))
    print(len(qs), "questions:", dict(Counter(q.kind for q in qs)))
    for q in qs[:3] + qs[-3:]:
        print(" ", q.kind, "|", q.q, "->", q.answer)
