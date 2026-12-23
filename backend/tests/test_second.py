"""The second look and the one rewriting of a faulty answer, without a server."""

import json

from relictra.grounding import Given, check
from relictra.second import look_again

GIVEN = {
    label: Given(label, label, f"[2026-01-05 {clock}:00 +00:00] Used to reach {address}")
    for label, clock, address in (
        ("E1", "10:00", "192.0.2.10"), ("E2", "10:05", "192.0.2.10"), ("E3", "11:00", "192.0.2.20"),
    )
}
RAW = {
    "answerable": "yes",
    "answer": {"text": "It reached 192.0.2.10.", "records": ["E1", "E2"]},
    "observations": [
        {"text": "Remote Desktop was used to reach 192.0.2.10.", "records": ["E1", "E2"]},
        {"text": "Remote Desktop was used to reach 192.0.2.20.", "records": ["E3"]},
    ],
}


def run(raw, question, new, verdict="all"):
    asked = []

    def checked(raw):
        return check(raw, GIVEN, [], {}, question=question)

    def ask(system, text, schema):
        if "verdict" in schema["properties"]:
            old = raw["answer"]["text"] in text
            return json.dumps({"why": "So it is.", "verdict": verdict if old else "all"})
        asked.append(text)
        return json.dumps(new)

    outcome = checked(raw)
    looked = look_again(outcome, question, GIVEN, "UTC", None, ask,
                        lambda answer: checked({**raw, "answer": answer}))
    return outcome.claims[0], looked, asked


def test_a_rewritten_answer_gets_the_record_of_what_was_added():
    """A model names the many records of one address and forgets the one of the other."""
    both = "It reached 192.0.2.10 and 192.0.2.20."
    answer, _, asked = run(RAW, "Which addresses?", {"records": ["E1", "E2"], "text": both})
    assert len(asked) == 1
    assert (answer.text, answer.supports, answer.notes) == (both, ["E1", "E2", "E3"], [])


def test_an_answer_that_is_only_partly_confirmed_is_not_rewritten():
    """What the second look does not find in the named records, such as a changed clock, may still
    be true. It is noted, not removed."""
    raw = {**RAW, "observations": RAW["observations"][:1]}
    answer, looked, asked = run(raw, "Which addresses?", {"records": ["E1"], "text": "x"}, "part")
    assert (answer.text, asked) == ("It reached 192.0.2.10.", [])
    assert answer.notes == ["A second look at its records confirmed only a part of it: So it is."]
    assert not any("instead_of" in one for one in looked)


def test_an_answer_to_when_needs_a_time():
    raw = {**RAW, "observations": RAW["observations"][:1]}
    new = {"records": ["E1"], "text": "It reached 192.0.2.10 on 2026-01-05 at 10:00:00."}
    for question in ("When was it reached?", "Adrese ne zaman bağlanıldı?"):
        answer, looked, asked = run(raw, question, new)
        assert "The question asks when. The answer names no date or time." in asked[0]
        assert "plan or a purpose" not in asked[0]
        assert (answer.text, answer.notes) == (new["text"], [])
        assert looked[-1]["instead_of"] == "It reached 192.0.2.10."
    assert not run({**raw, "answer": new}, "When was it reached?", new)[2]
    assert not run({**raw, "answerable": "no"}, "When was it reached?", new)[2]


def test_only_an_answer_with_a_plan_in_it_is_told_about_plans():
    raw = {**RAW, "answer": {"text": "It was planned to reach 192.0.2.10.", "records": ["E1"]},
           "observations": []}
    _, _, asked = run(raw, "What was planned?", {"records": ["E1"], "text": "It was reached."})
    assert "Records show actions, never a plan or a purpose." in asked[0]
