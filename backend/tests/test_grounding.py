"""What code lets through of a model's answer. All records and answers are SYNTHETIC."""

import pytest

from relictra.grounding import Given, check

ALICE = Given("E1", "k1", "E1 [2026-01-05 12:12:07 +03:00] EV-001 | logon.success | code 4624 | "
              "PC1 | CORP\\alice | Logon recorded for CORP\\alice from 10.0.0.5")
BOB = Given("E2", "k2", "E2 [2026-01-05 12:20:00 +03:00] EV-001 | file.access_attempt | code 4663 "
            "| PC1 | CORP\\bob | Access attempt recorded: C:\\Users\\bob\\plan.docx")
GIVEN = {g.label: g for g in (ALICE, BOB)}
NAMES = {"alice", "bob", "PC1", "plan.docx"}


ANSWERED = {"answerable": "yes", "answer": {"text": "alice logged on.", "records": ["E1"]}}


def run(doubts=None, **raw):
    return check(raw, GIVEN, NAMES, doubts or {}, accounts={"alice", "bob"})


def observation(text, *records):
    return run(observations=[{"text": text, "records": list(records)}])


def hypothesis(**changes):
    return run(**ANSWERED, hypotheses=[{
        "title": "Routine work", "text": "Bob opened the file as part of the job.",
        "supports": ["E1", "E2"], "against": [], "confidence": "high", **changes,
    }])


def test_a_claim_with_real_records_is_kept_with_its_citations():
    result = observation("alice logged on from 10.0.0.5 at 12:12.", "E1")
    (claim,) = result.claims
    assert (claim.kind, claim.supports, claim.notes) == ("observation", ["E1"], [])
    assert result.refused == []


@pytest.mark.parametrize("records", [["E9"], ["E1", "E9"], ["EV-001"], []])
def test_a_claim_is_refused_when_any_record_was_not_given_or_none_is_named(records):
    result = observation("alice logged on.", *records)
    assert result.claims == []
    assert len(result.refused) == 1


def test_a_record_that_was_not_given_is_also_refused_inside_the_text():
    assert observation("alice logged on (E1), then left (E7).", "E1").claims == []


@pytest.mark.parametrize("text", [
    "alice logged on from 10.0.0.99.",
    "alice logged on at 14:55.",
    "alice opened secret.xlsx.",
    "alice logged on on 2026-02-01.",
    "Event 4625 was recorded.",
    'The record names "domain admin".',
    "alice and bob logged on.",
    "S-1-5-21-1-2-3-500 logged on.",
])
def test_a_detail_the_cited_record_lacks_is_no_observed_fact(text):
    (claim,) = observation(text, "E1").claims
    assert claim.kind == "unverified"
    assert "do not contain" in claim.notes[0]


def test_local_time_called_utc_is_wrong_and_real_utc_is_right():
    (claim,) = observation("alice logged on at 12:12 UTC.", "E1").claims
    assert claim.kind == "unverified"
    assert claim.notes == ["The cited records do not contain 12:12 UTC."]
    for right in ("09:12 UTC", "9:12:07 UTC", "12:12", "12:12 UTC+3"):
        assert observation(f"alice logged on at {right}.", "E1").claims[0].notes == []
    missing = run(missing=[{"text": "Other logs around 12:12 UTC", "why": "They may say more."}])
    assert missing.claims[0].notes == ["The records give 12:12 as local time, not as UTC."]


COPY = Given("E3", "k3", "E3 [2026-01-05 12:31:00 +03:00] EV-001 | file.created | PC1 | "
             "File created, says a shortcut to it: E:\\plan.docx on a removable drive")
STATED = Given("E4", "k4", "E4 [2026-01-05 12:32:00 +03:00] EV-001 | imported.record | PC1 | "
               "copied plan.docx to E:")


@pytest.mark.parametrize("text", [
    "plan.docx was copied to E:\\.", "plan.docx dosyası E:\\ sürücüsüne kopyalandı.",
    "plan.docx wurde nach E:\\ kopiert.",
])
def test_copying_is_a_conclusion_unless_a_record_says_so(text):
    def judged(record, **raw):
        return check(raw, {record.label: record}, {"PC1", "plan.docx"}, {})

    answer = {"answerable": "yes", "answer": {"text": text, "records": ["E3"]}}
    result = judged(COPY, **answer, observations=[{"text": text, "records": ["E3"]}])
    answered, observed = result.claims
    assert (answered.kind, observed.kind, result.answerable) == ("answer", "unverified", "partly")
    assert "conclusion" in answered.notes[0]
    plain = text.replace("E:\\.", "E:.").replace("E:\\ ", "E: ")
    said = judged(STATED, answerable="yes", answer={"text": plain, "records": ["E4"]})
    assert (said.claims[0].notes, said.answerable) == ([], "yes")
    denied = judged(COPY, answerable="partly", answer={
        "text": "No record states that plan.docx was copied.", "records": ["E3"]})
    assert denied.claims[0].notes == []
    half = judged(COPY, answerable="partly", answer={
        "text": "plan.docx was copied, but no record shows an e-mail.", "records": ["E3"]})
    assert "conclusion" in half.claims[0].notes[0]


def test_a_file_in_somebodys_folder_does_not_show_who_deleted_it():
    gone = Given("E5", "k5", "E5 [2026-01-05 12:40:00 +03:00] EV-001 | file.deleted | PC1 | "
                 "File deleted: C:\\Users\\alice\\Documents\\plan.docx")
    ran = Given("E6", "k6", "E6 [2026-01-05 12:39:00 +03:00] EV-001 | program.run | PC1 | alice | "
                "Program ran: C:\\Users\\alice\\Downloads\\sdelete64.exe")
    given = {"E5": gone, "E6": ran}

    def judged(text, *records):
        return check({
            "answerable": "yes", "answer": {"text": text, "records": list(records)},
            "observations": [{"text": text, "records": list(records)}],
            "hypotheses": [{"title": "", "text": text, "supports": list(records), "against": [],
                            "confidence": "high"}],
        }, given, {"alice", "PC1"}, {}, accounts={"alice"})

    result = judged("alice deleted plan.docx with sdelete64.exe.", "E5", "E6")
    answer, observed, explained = result.claims
    note = "E5 names no account, so it does not show whose action it was."
    assert note in answer.notes and note in observed.notes and note in explained.notes
    assert (observed.kind, explained.confidence, result.answerable) == (
        "unverified", "medium", "partly"
    )
    folder = judged("The files in C:\\Users\\alice were deleted by alice.", "E5")
    assert folder.claims[0].notes == [note]
    plain = judged("C:\\Users\\alice\\Documents\\plan.docx was deleted.", "E5")
    assert (plain.claims[0].notes, plain.claims[1].kind) == ([], "observation")
    assert judged("alice ran sdelete64.exe.", "E6").claims[0].notes == []


def test_an_answer_may_name_a_detail_that_another_given_record_holds():
    def answered(text):
        return run(answerable="yes", answer={"text": text, "records": ["E1"]})

    result = answered("PC1 was used between 12:12 and 12:20.")
    assert (result.claims[0].kind, result.answerable) == ("answer", "partly")
    assert result.claims[0].notes == ["The cited records do not contain 12:20. E2 does."]
    assert answered("PC1 was used between 12:12 and 13:40.").claims[0].kind == "unverified"
    assert answered("alice and bob used PC1.").claims[0].kind == "unverified"
    assert observation("PC1 was used at 12:20.", "E1").claims[0].kind == "unverified"


def test_an_answer_may_name_a_program_or_device_that_another_given_record_holds():
    given = {n: Given(n, n, f"{n} [2026-01-05 12:00:00 +00:00] EV-001 | {text}") for n, text in (
        ("E1", "device.connected | Alpha Stick, serial 111"),
        ("E2", "device.connected | Beta Disk, serial 222"),
    )}
    raw = {"answerable": "yes",
           "answer": {"text": "An Alpha Stick and a Beta Disk were connected.", "records": ["E1"]}}
    result = check(raw, given, {"Alpha Stick", "Beta Disk"}, {})
    assert (result.claims[0].kind, result.answerable) == ("answer", "partly")
    assert result.claims[0].notes == ["The cited records do not contain Beta Disk. E2 does."]


def test_an_ordinary_word_is_not_taken_for_a_folder_of_that_name():
    def seen(text, names, accounts=()):
        raw = {"observations": [{"text": text, "records": ["E1"]}]}
        return check(raw, GIVEN, names, {}, accounts).claims[0].kind

    assert seen("It is one of the recent documents.", {"Documents"}) == "observation"
    assert seen("It is in Documents.", {"Documents"}) == "unverified"
    assert seen("carol was there.", {"Carol"}, {"Carol"}) == "unverified"


def test_no_record_shows_intent():
    claim = hypothesis(title="bob opened it intentionally").claims[-1]
    assert claim.confidence == "low"
    assert any("intent" in n for n in claim.notes)
    assert hypothesis(title="bob opened it, not deliberately").claims[-1].confidence == "high"
    (seen,) = observation("alice kasıtlı olarak logged on.", "E1").claims
    assert seen.kind == "unverified"


def test_a_record_of_another_account_does_not_state_something_about_this_one():
    (claim,) = observation("alice used PC1.", "E1", "E2").claims
    assert claim.kind == "unverified"
    assert claim.notes == ["E2 names another account and none that the statement names."]
    assert observation("alice and bob used PC1.", "E1", "E2").claims[0].kind == "observation"
    assert observation("PC1 was used.", "E1", "E2").claims[0].kind == "observation"


def test_a_path_at_the_end_of_a_sentence_is_found_in_its_record():
    (claim,) = observation("bob opened C:\\Users\\bob\\plan.docx.", "E2").claims
    assert (claim.kind, claim.notes) == ("observation", [])
    (claim,) = observation("The path is bob\\plan.docx.", "E2").claims
    assert (claim.kind, claim.notes) == ("observation", [])
    assert observation("bob opened bob\\other.", "E2").claims[0].kind == "unverified"


def test_a_record_without_an_account_does_not_show_whose_action_it_was():
    usb = Given("E3", "k3", "E3 [2026-01-05 12:10:00 +03:00] EV-001 | usb | PC1 | USB connected")
    def of(**raw):
        return check(raw, {**GIVEN, "E3": usb}, NAMES, {}, accounts={"alice", "bob"}).claims[-1]

    note = "E3 names no account, so it does not show whose action it was."
    made = {"text": "alice connected the USB drive.", "supports": ["E1", "E3"], "against": [],
            "confidence": "high"}
    claim = of(**ANSWERED, interpretations=[made])
    assert (claim.confidence, claim.notes) == ("medium", [note])
    claim = of(**ANSWERED, interpretations=[{**made, "text": "A USB drive was connected."}])
    assert (claim.confidence, claim.notes) == ("high", [])
    said = {"text": "alice connected the USB drive.", "records": ["E1", "E3"]}
    claim = of(observations=[said])
    assert (claim.kind, claim.notes) == ("unverified", [note])
    claim = of(answerable="yes", answer=said)  # an answer sums up; it is shown with the note
    assert (claim.kind, claim.notes) == ("answer", [note])
    claim = of(observations=[{**said, "text": "A USB drive was connected."}])
    assert (claim.kind, claim.notes) == ("observation", [])


def test_a_record_named_only_in_the_text_is_cited_and_checked_too():
    assert observation("alice (E1) and bob (E2) used PC1.", "E1").claims[0].supports == ["E1", "E2"]
    assert observation("alice used PC1 (E1, E2).", "E1").claims[0].kind == "unverified"


@pytest.mark.parametrize("text", [
    "CORP\\alice'in oturumu 2026-01-05 12:12:07 zamanında açılmış.",
    "ALICE logged on to PC1 (event 4624).",
    "The logon came from 10.0.0.5.",
])
def test_details_the_record_holds_pass_in_any_language(text):
    (claim,) = observation(text, "E1").claims
    assert claim.kind == "observation"


def test_confidence_is_lowered_when_records_speak_against_or_only_one_supports():
    (_, claim) = hypothesis().claims
    assert (claim.confidence, claim.notes) == ("high", [])
    (_, claim) = hypothesis(supports=["E2"], against=["E1"]).claims
    assert (claim.stated_confidence, claim.confidence) == ("high", "medium")
    assert len(claim.notes) == 2
    (_, claim) = hypothesis(supports=["E2"], confidence="low").claims
    assert claim.confidence == "low"


def test_disputed_records_and_unsupported_names_make_confidence_low():
    result = run({"E1": ["Record 7 differs between EV-001 and EV-002"]}, **ANSWERED,
                 interpretations=[
        {"text": "alice was present.", "supports": ["E1", "E2"], "against": [],
         "confidence": "high"},
    ])
    assert result.claims[1].confidence == "low"
    assert "Record 7 differs" in result.claims[1].notes[0]
    (_, claim) = hypothesis(text="mallory.exe ran for bob.").claims
    assert (claim.kind, claim.confidence) == ("hypothesis", "low")


def test_explanations_are_weak_when_the_question_was_not_answered():
    claims = [{"title": "", "text": "Nobody else was there.", "supports": ["E1", "E2"],
               "against": [], "confidence": "high"}]
    (claim,) = run(answerable="no", hypotheses=claims).claims
    assert claim.confidence == "low"
    assert claim.notes == ["The records do not answer the question."]


def test_a_hypothesis_needs_support():
    assert [c.kind for c in hypothesis(supports=[]).claims] == ["answer"]


def test_no_grounded_answer_means_not_answered():
    good = {"text": "alice logged on.", "records": ["E1"]}
    assert run(answerable="yes", answer=good).answerable == "yes"
    assert run(answerable="yes", answer={"text": "It was Carol.", "records": []}).answerable == "no"
    assert run(answerable="yes", answer={**good, "text": "bob logged on."}).answerable == "no"
    assert run(answerable="maybe", answer=good).answerable == "partly"
    assert run().answerable == "no"


def test_suggestions_without_records_keep_their_own_kinds():
    result = run(unverified=["Someone else knew the password."],
                 missing=[{"text": "The firewall log", "why": "It would show the address."}],
                 follow_up=["Who else logged on?", ""])
    assert [(c.kind, c.text) for c in result.claims] == [
        ("unverified", "Someone else knew the password."),
        ("missing", "The firewall log. It would show the address."),
        ("follow_up", "Who else logged on?"),
    ]


@pytest.mark.parametrize("raw", [
    {"observations": "text"}, {"observations": [None, 3, {}]}, {"answer": []},
    {"hypotheses": [{"text": 4, "supports": "E1"}]},
    {"observations": [{"text": "alice", "records": [{"E1": 1}]}]},
])
def test_a_wrong_shape_never_becomes_a_claim(raw):
    assert check(raw, GIVEN, NAMES, {}).claims == []


def test_the_same_citation_and_the_same_claim_count_once():
    item = {"text": "alice logged on.", "records": ["E1", "E1", "[E1]"]}
    result = run(observations=[item, item])
    assert [c.supports for c in result.claims] == [["E1"]]


def test_a_drive_letter_must_stand_in_a_cited_record():
    (claim,) = observation("PC1 gave it the drive letter D.", "E1").claims
    assert (claim.kind, claim.notes) == ("unverified", ["The cited records do not contain D:."])
    (claim,) = observation("plan.docx was on drive C.", "E2").claims
    assert claim.kind == "observation"


@pytest.mark.parametrize("text", [
    "alice logged on. No other account is recorded.", "The only record is a logon of alice.",
    "alice logged on. Başka hiçbir kayıt yok.",
    "alice logged on. Başka bir ağa bağlanma kaydı yok.",
])
def test_silence_of_a_part_of_the_records_is_not_silence_of_all(text):
    raw = {"answerable": "yes", "answer": {"text": text, "records": ["E1"]},
           "observations": [{"text": text + " ", "records": ["E1"]}]}
    part = check(raw, GIVEN, NAMES, {}, accounts={"alice", "bob"}, total=74_582)
    note = "The model read 2 of 74,582 records. It cannot know what the others hold."
    assert part.answerable == "partly"
    assert [(c.kind, c.notes) for c in part.claims] == [
        ("answer", [note]), ("unverified", [note])]
    whole = check(raw, GIVEN, NAMES, {}, accounts={"alice", "bob"}, total=2)
    assert [c.notes for c in whole.claims] == [[], []]


def test_an_answer_says_what_only_the_observations_name():
    given = {
        label: Given(label, label, f"[2026-01-05 10:00:00 +00:00] Used to reach {address}")
        for label, address in (("E1", "192.0.2.10"), ("E2", "192.0.2.20"), ("E3", "192.0.2.30"))
    }
    raw = {"answerable": "yes",
           "answer": {"text": "It reached 192.0.2.10.", "records": ["E1"]},
           "observations": [
               {"text": "Remote Desktop was used to reach 192.0.2.10.", "records": ["E1"]},
               {"text": "Remote Desktop was used to reach 192.0.2.20.", "records": ["E2"]},
               {"text": "Remote Desktop was used to reach 192.0.2.30.", "records": ["E1"]},
           ]}
    found = check(raw, given, [], {})
    assert found.claims[0].notes == [
        "The observations also name 192.0.2.20. The answer leaves it out."
    ]
    raw["answer"]["text"] = "It reached 192.0.2.10 and 192.0.2.20."
    raw["answer"]["records"] = ["E1", "E2"]
    assert check(raw, given, [], {}).claims[0].notes == []
    raw["answer"]["text"] = "Remote Desktop was used."  # names none, so it leaves none out
    assert check(raw, given, [], {}).claims[0].notes == []


def test_the_record_that_names_the_account_is_added_to_an_answer():
    reached = "remote.connected | PC1 | {}Remote Desktop used to reach 10.0.0.7"
    nameless = Given("E1", "k1", "E1 " + reached.format(""))
    naming = Given("E2", "k2", "E2 " + reached.format("alice | "))
    raw = {"answerable": "yes",
           "answer": {"text": "alice reached 10.0.0.7.", "records": ["E1"]}}
    found = check(raw, {"E1": nameless, "E2": naming}, NAMES, {}, accounts={"alice", "bob"})
    (claim,) = found.claims
    assert (found.answerable, claim.kind, claim.supports) == ("partly", "answer", ["E1", "E2"])
    assert "E2 was added, because it names alice." in claim.notes
    alone = check(raw, {"E1": nameless}, NAMES, {}, accounts={"alice", "bob"})
    assert alone.answerable == "no"
