"""CIP-002 impact categorization screener.

Walks a small utility through the CIP-002-5.1a questions that decide whether its BES Cyber Systems are low impact
(what PrismCIP covers), or whether something meets a medium or high impact criterion in Attachment 1 and needs the
full CIP-004 to CIP-011 program. The criteria are paraphrased and simplified; the result is a screening aid for the
CIP Senior Manager, not a determination, and every "not sure" answer is listed as something to confirm.
"""
from __future__ import annotations

ANSWERS = ("yes", "no", "unsure")

# Registered functions that bring an entity into CIP-002 (Applicability 4.1). DP alone only counts with the
# qualifying systems in 4.1.2, asked separately below.
FUNCTIONS = [
    ("BA", "Balancing Authority"), ("DP", "Distribution Provider"), ("GOP", "Generator Operator"),
    ("GO", "Generator Owner"), ("IA", "Interchange Coordinator or Interchange Authority"),
    ("RC", "Reliability Coordinator"), ("TOP", "Transmission Operator"), ("TO", "Transmission Owner"),
]

# (key, criterion, question). A "yes" means the criterion is likely met.
HIGH = [
    ("h_rc", "Att1 1.1", "Do you operate a Control Center (or backup) that performs Reliability Coordinator "
                         "functions?"),
    ("h_ba", "Att1 1.2", "Do you operate a Control Center (or backup) that performs Balancing Authority functions "
                         "for 3,000 MW or more of generation in one Interconnection, or for generation meeting a "
                         "medium criterion (2.3, 2.6 or 2.9)?"),
    ("h_top", "Att1 1.3", "Do you operate a Control Center (or backup) that performs Transmission Operator "
                          "functions for Transmission Facilities that meet a medium criterion below?"),
    ("h_gop", "Att1 1.4", "Do you operate a Control Center (or backup) that performs Generator Operator functions "
                          "for 3,000 MW or more of generation in one Interconnection?"),
]

MEDIUM = [
    ("m_gen1500", "Att1 2.1", "Is there any single plant location with 1,500 MW or more of net Real Power "
                              "capability (counting units together as the criterion describes)?"),
    ("m_mvar", "Att1 2.2", "Do you own reactive resources at a single location totaling 1,000 MVAR or more "
                           "(excluding generation)?"),
    ("m_pc_gen", "Att1 2.3", "Has your Planning Coordinator or Transmission Planner designated any of your "
                             "generation as necessary to avoid an Adverse Reliability Impact, and told you so?"),
    ("m_500kv", "Att1 2.4", "Do you own or operate Transmission Facilities at 500 kV or higher?"),
    ("m_weighted", "Att1 2.5", "Do you have a Transmission station or substation at 200 to 499 kV whose connected "
                               "lines have an aggregate weighted value over 3,000 (by the table in the criterion)?"),
    ("m_irol", "Att1 2.6", "Has a Reliability Coordinator, Planning Coordinator or Transmission Planner identified "
                           "any of your generation or Transmission Facilities as critical to an IROL?"),
    ("m_nuclear", "Att1 2.7", "Are any of your Transmission Facilities identified as essential to meeting Nuclear "
                              "Plant Interface Requirements?"),
    ("m_interconnect", "Att1 2.8", "Do you own Transmission Facilities that provide the generation interconnection "
                                   "for generation meeting 2.1, 2.3 or 2.6?"),
    ("m_ras", "Att1 2.9", "Do you have a Remedial Action Scheme or automated switching system that operates BES "
                          "Elements and, if destroyed, degraded or misused, would cause a loss of 300 MW or more?"),
    ("m_ufls", "Att1 2.10", "Do you have a common-control UFLS or UVLS system that can shed 300 MW or more "
                            "(excluding systems only within a single Distribution Provider's own load)?"),
    ("m_gop_cc", "Att1 2.11", "Do you operate a Generator Operator Control Center (not already high) for 1,500 MW "
                              "or more of generation in one Interconnection?"),
    ("m_top_cc", "Att1 2.12", "Do you operate any Transmission Operator Control Center not already counted as "
                              "high impact?"),
    ("m_ba_cc", "Att1 2.13", "Do you operate a Balancing Authority Control Center (not already high) for 1,500 MW "
                             "or more of generation in one Interconnection?"),
]

# R1.1 asset types. Any "yes" with no high or medium hit means low impact BES Cyber Systems at those assets.
LOW = [
    ("l_cc", "R1 i", "Control Centers and backup Control Centers"),
    ("l_sub", "R1 ii", "Transmission stations and substations"),
    ("l_gen", "R1 iii", "Generation resources"),
    ("l_restore", "R1 iv", "Systems and facilities critical to system restoration (Blackstart Resources, Cranking "
                           "Paths and initial switching)"),
    ("l_ras", "R1 v", "Remedial Action Schemes"),
    ("l_dp", "R1 vi", "For a Distribution Provider: Protection Systems, UFLS/UVLS or RAS that meet Applicability "
                      "4.2.1"),
]

ALL_KEYS = [k for k, *_ in HIGH + MEDIUM + LOW]


def evaluate(functions: list[str], answers: dict[str, str]) -> dict:
    """Return the screening result. answers maps question key to yes / no / unsure."""
    a = {k: (answers.get(k) if answers.get(k) in ANSWERS else "unsure") for k in ALL_KEYS}
    unsure = [(c, q) for k, c, q in HIGH + MEDIUM + LOW if a[k] == "unsure"]
    hits_high = [(c, q) for k, c, q in HIGH if a[k] == "yes"]
    hits_med = [(c, q) for k, c, q in MEDIUM if a[k] == "yes"]
    low_assets = [(c, q) for k, c, q in LOW if a[k] == "yes"]
    registered = [f for f in functions if f in dict(FUNCTIONS)]
    if not registered:
        level, tone = "none", "neutral"
        headline = "CIP-002 likely doesn't apply"
        detail = ("None of the registered functions that bring an entity into CIP-002 were selected. Confirm your "
                  "registration on the NERC Compliance Registry before relying on this.")
    elif registered == ["DP"] and a["l_dp"] != "yes":
        level, tone = "none", "neutral"
        headline = "CIP-002 likely doesn't apply"
        detail = ("A Distribution Provider is in scope only if it owns the Protection Systems, UFLS/UVLS, RAS or "
                  "Cranking Path facilities described in Applicability 4.1.2. You said it doesn't.")
    elif hits_high:
        level, tone = "high", "bad"
        headline = "High impact BES Cyber Systems likely"
        detail = ("At least one high impact criterion looks met. Those systems need the full CIP-004 to CIP-011 "
                  "program; PrismCIP covers low impact only. Any other assets may still be low impact.")
    elif hits_med:
        level, tone = "medium", "bad"
        headline = "Medium impact BES Cyber Systems likely"
        detail = ("At least one medium impact criterion looks met. Those systems need the CIP-004 to CIP-011 "
                  "program; PrismCIP covers low impact only. Your other assets may still be low impact.")
    elif low_assets:
        level, tone = "low", "ok"
        headline = "Low impact"
        detail = ("No high or medium criterion was met, and you have assets of the kinds listed in CIP-002 R1.1. "
                  "Their BES Cyber Systems are low impact: list those assets (R1.3) and follow CIP-003 Attachment 1.")
    else:
        level, tone = "none", "neutral"
        headline = "No R1.1 assets identified"
        detail = ("No asset of the kinds listed in R1.1 was identified, so there may be nothing to categorize. "
                  "Most registered entities have at least one; confirm before relying on this.")
    if unsure and level in ("low", "none"):
        detail += f" {len(unsure)} answer(s) were \"not sure\"; the result can change once they're confirmed."
    return dict(level=level, tone=tone, headline=headline, detail=detail, registered=registered,
                hits=hits_high + hits_med, low_assets=low_assets, unsure=unsure, answers=a)
