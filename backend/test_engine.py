"""
test_engine.py  —  Run this to verify everything works before starting the server.

    python test_engine.py

Expected output: each test case prints its detected entities and sanitised text.
"""

from nlp_engine import PIIEngine, risk_level

TEST_CASES = [
    {
        "label": "Indian PII",
        "text": (
            "Hi, my name is Lokesh Kumar. "
            "Email me at lokesh.kumar@gmail.com "
            "or call +91 98765 43210. "
            "My Aadhaar is 2345 6789 0123 and PAN is ABCDE1234F."
        ),
    },
    {
        "label": "Financial PII",
        "text": (
            "Please charge my card 4111 1111 1111 1111, "
            "expiry 12/26, CVV 123. "
            "My IBAN is GB29 NWBK 6016 1331 9268 19."
        ),
    },
    {
        "label": "Context-aware name detection",
        "text": (
            "The park is beautiful. "            # 'park' should NOT be a PERSON
            "Mr. Park visited yesterday. "        # 'Park' SHOULD be a PERSON
            "My colleague Sarah joined last week."
        ),
    },
    {
        "label": "Mixed / low PII",
        "text": "The conference is in Chennai on 15th March 2026.",
    },
    {
        "label": "Clean text",
        "text": "How do I reverse a linked list in Python?",
    },
]


def main():
    print("Loading PII engine …\n")
    engine = PIIEngine()

    for case in TEST_CASES:
        print(f"{'─'*60}")
        print(f"TEST: {case['label']}")
        print(f"IN : {case['text']}")

        results = engine.analyse(case["text"])
        sanitised, tag_map = engine.anonymise(case["text"], results)

        if results:
            print(f"OUT: {sanitised}")
            print("Entities found:")
            for r in sorted(results, key=lambda x: x.start):
                raw = case["text"][r.start:r.end]
                print(
                    f"  [{r.entity_type}]  \"{raw}\"  "
                    f"confidence={r.score:.2f}  risk={risk_level(r.entity_type)}"
                )
        else:
            print("OUT: (no PII detected — text unchanged)")
        print()


if __name__ == "__main__":
    main()
