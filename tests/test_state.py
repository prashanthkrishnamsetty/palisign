from pathlib import Path

from palisign.evidence import EvidenceLog, verify_chain
from palisign.state import NonceCache, RateLimiter, SpendLedger


def test_nonce_cache_detects_replay():
    cache = NonceCache()
    assert cache.is_replay("abc") is False
    assert cache.is_replay("abc") is True
    assert cache.is_replay("def") is False


def test_rate_limiter_window():
    limiter = RateLimiter()
    results = [limiter.check("bot", 3)[0] for _ in range(5)]
    assert results == [True, True, True, False, False]
    # independent keys don't interfere
    assert limiter.check("other", 3)[0] is True


def test_spend_ledger_accumulates():
    ledger = SpendLedger()
    assert ledger.spent_today("bot") == 0
    ledger.record("bot", 100)
    ledger.record("bot", 50.5)
    assert ledger.spent_today("bot") == 150.5
    ledger.record("", 999)  # no agent id: ignored
    ledger.record("bot", -5)  # negative: ignored
    assert ledger.spent_today("bot") == 150.5


def test_evidence_chain(tmp_path: Path):
    log_path = tmp_path / "evidence.log"
    log = EvidenceLog(log_path)
    log.append({"decision": "allow"})
    log.append({"decision": "deny"})
    ok, count, _ = verify_chain(log_path)
    assert ok and count == 2

    lines = log_path.read_text().splitlines()
    lines[0] = lines[0].replace("allow", "deny!")
    log_path.write_text("\n".join(lines) + "\n")
    ok, _, _ = verify_chain(log_path)
    assert not ok
