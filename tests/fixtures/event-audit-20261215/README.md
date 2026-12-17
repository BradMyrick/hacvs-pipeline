# The event audit of one real run

`EVENT_EMISSION_AUDIT.json` is what `tools/event-audit/event_audit.py` wrote on 2026-12-15 for the
engagement `e2e-work` (run `20261215T145408Z-s04-846f15`), over a synthetic client: a Counter, a
Probe and its test handlers. It is kept whole, 1989 bytes.

What it shows: 31 contracts loaded, 278 functions checked, 2 critical writes, and one finding:

    missing_events[0] = {"contract": "Counter", "source": "src/Counter.sol",
                         "function": "constructor", "writes": ["owner"], "categories": ["ownership"]}

`tests/test_stage_04.py` stands `lib/hacvsp/handoff.py` on it: the record the runner writes names
that one finding as `missing-event:src/Counter.sol::constructor`. No real audit on this host holds an
indexing warning; the shape of one is taken from the tool's source, and the test says so.
