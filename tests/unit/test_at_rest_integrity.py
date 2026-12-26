"""Strict mode of at_rest: security files cannot be deleted, replaced, moved or rolled back outside Iceberg without
the engine refusing them (Integrity), and only the owner, with the password, accepts.

These test the module on its own. The Starknet build has no PC account login, which was what unlocked it, so the
engine itself does not unlock at_rest today (wallet files are stored as plain JSON)."""

# TUNABLE PARAMETERS
PASSWORD = "alice-secret-pw"
OTHER = "bob-secret-pw-1"
ALICE = "0x00" + "a1" * 31
BOB = "0x00" + "b2" * 31
CAROL = "0x00" + "c3" * 31

import json

import pytest

import at_rest


@pytest.fixture(autouse=True)
def root(monkeypatch, tmp_path):
    from policy_wallet import config
    monkeypatch.setattr(at_rest, "KDF_N", 2 ** 10)
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path / "pw"))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    config.root().mkdir(parents=True)
    yield config.root()
    at_rest.lock()


def _strict(address=ALICE, password=PASSWORD):
    key, _ = at_rest.new_wrapped_key(address, password, strict=True)
    at_rest.init_record(address, key)
    at_rest.unlock(address, key, strict=True)
    return key


def _wallet_dir(root, name="w1"):
    d = root / "profiles" / name
    d.mkdir(parents=True)
    return d


def _write(path, data):
    from policy_wallet import profiles
    profiles._write_json(path, data)


def _read(path):
    return json.loads(at_rest.read_text(path))


def test_versions_grow_and_an_older_copy_is_refused(root):
    _strict()
    w = _wallet_dir(root) / "wallet.json"
    _write(w, {"address": BOB})
    old = w.read_text(encoding="utf-8")
    _write(w, {"address": CAROL})
    assert json.loads(old[len(at_rest.MAGIC):])["v"] == 1
    assert json.loads(w.read_text(encoding="utf-8")[len(at_rest.MAGIC):])["v"] == 2
    w.write_text(old, encoding="utf-8")                      # someone put the older copy back
    with pytest.raises(at_rest.Integrity, match="older copy"):
        at_rest.read_text(w)
    with pytest.raises(at_rest.Integrity):                   # and it is not overwritten blindly either
        _write(w, {"address": BOB})


def test_deleted_plain_or_foreign_replacement_is_refused_not_defaulted(root):
    from agent import wallet_stub
    from signing import ledger, store
    key_a = _strict()
    folder = root / "admin" / ALICE.lower()
    folder.mkdir(parents=True)
    wallet_stub.add_contact(folder, "robert", BOB)
    book = folder / wallet_stub.WALLET_BOOK_FILE
    rules = folder / "rules.json"
    store.write_json(rules, {"format": 4, "version": 0, "rules": [], "sha256": store._digest(0, [])})
    sent = folder / "sent_log.json"
    ledger.init(sent)

    book.unlink()
    with pytest.raises(at_rest.Integrity, match="deleted"):
        wallet_stub.book_path(folder)                         # not the shared demo book
    rules.unlink()
    with pytest.raises(at_rest.Integrity, match="deleted"):
        store.load(rules, must_exist=False)                   # not "no rules"
    sent.unlink()
    with pytest.raises(at_rest.Integrity, match="deleted"):
        ledger.Ledger(sent)                                   # not an empty 24h ledger

    book.write_text(json.dumps({"contacts": {"robert": CAROL}}), encoding="utf-8")
    with pytest.raises(at_rest.Integrity, match="unencrypted"):
        wallet_stub.load_address_book(book)

    key_b = at_rest.new_wrapped_key(BOB, OTHER)[0]
    at_rest.unlock(BOB, key_b)
    foreign = at_rest.seal(json.dumps({"contacts": {}}))
    at_rest.unlock(ALICE, key_a, strict=True)
    book.write_text(foreign, encoding="utf-8")
    with pytest.raises(at_rest.Integrity, match="another PC account"):
        wallet_stub.load_address_book(book)


def test_a_copy_of_another_file_of_the_same_account_is_refused(root):
    _strict()
    a, b = _wallet_dir(root, "a") / "wallet.json", _wallet_dir(root, "b") / "wallet.json"
    _write(a, {"address": BOB})
    _write(b, {"address": CAROL})
    b.write_text(a.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(at_rest.Integrity, match="copy of another file"):
        at_rest.read_text(b)
    assert _read(a) == {"address": BOB}


def test_altered_file_of_this_account_is_integrity_not_locked(root):
    _strict()
    w = _wallet_dir(root) / "wallet.json"
    _write(w, {"address": BOB})
    env = json.loads(w.read_text(encoding="utf-8")[len(at_rest.MAGIC):])
    env["c"] = env["c"][:-4] + ("AAAA" if not env["c"].endswith("AAAA") else "BBBB")
    w.write_text(at_rest.MAGIC + json.dumps(env), encoding="utf-8")
    with pytest.raises(at_rest.Integrity, match="changed or damaged"):
        at_rest.read_text(w)


def test_legacy_files_are_adopted_at_login_and_then_protected(root):
    key, _ = at_rest.new_wrapped_key(ALICE, PASSWORD)
    d = _wallet_dir(root)
    plain, v1 = d / "signer_policy.json", d / "wallet.json"
    plain.write_text(json.dumps({"chainId": 11155111}), encoding="utf-8")
    at_rest.unlock(ALICE, key)                               # sealed before strict mode existed: a v1 envelope
    v1.write_text(at_rest.seal(json.dumps({"address": BOB})), encoding="utf-8")
    at_rest.lock()

    at_rest.unlock(ALICE, key, strict=True, fresh=True)       # first strict login: the record starts now
    assert _read(plain) == {"chainId": 11155111}             # an unlisted plain file is still read
    assert _read(v1) == {"address": BOB}
    v1.write_text(json.dumps({"address": CAROL}), encoding="utf-8")
    with pytest.raises(at_rest.Integrity, match="unencrypted"):
        at_rest.read_text(v1)
    v1.unlink()
    with pytest.raises(at_rest.Integrity, match="deleted"):
        at_rest.read_text(v1)


def test_missing_or_damaged_record_refuses_until_the_owner_accepts(root):
    key = _strict()
    w = _wallet_dir(root) / "wallet.json"
    _write(w, {"address": BOB})
    record = root / at_rest.INTEGRITY_DIR / f"{at_rest._tag(ALICE)}.json"
    record.unlink()
    at_rest.lock()
    at_rest.unlock(ALICE, key, strict=True)                  # not fresh: a missing record is not a new account
    with pytest.raises(at_rest.Integrity, match="record is missing"):
        at_rest.read_text(w)
    assert at_rest.report()["record"] == "this account's integrity record is missing"
    changes = at_rest.rebaseline()
    assert changes[0]["action"] == "integrity record started again"
    assert _read(w) == {"address": BOB}

    record.write_text(record.read_text(encoding="utf-8").replace('"c":"', '"c":"AA'), encoding="utf-8")
    at_rest.lock()
    at_rest.unlock(ALICE, key, strict=True)
    with pytest.raises(at_rest.Integrity, match="record was changed"):
        at_rest.read_text(w)


def test_rebaseline_accepts_older_and_deleted_and_sets_aside_copies(root):
    _strict()
    a, b = _wallet_dir(root, "a") / "wallet.json", _wallet_dir(root, "b") / "wallet.json"
    c = _wallet_dir(root, "c") / "spend.json"
    _write(a, {"address": BOB})
    old = a.read_text(encoding="utf-8")
    _write(a, {"address": CAROL})
    a.write_text(old, encoding="utf-8")
    _write(b, {"address": CAROL})
    b.write_text(a.read_text(encoding="utf-8"), encoding="utf-8")
    _write(c, {"date": "2026-01-01", "spentWei": "5"})
    c.unlink()
    assert {p["path"]: p["problem"] for p in at_rest.report()["problems"]} == {
        "profiles/a/wallet.json": "it was put back to an older copy",
        "profiles/b/wallet.json": "it was replaced by a copy of another file",
        "profiles/c/spend.json": "it was deleted",
    }
    actions = {ch["path"]: ch["action"] for ch in at_rest.rebaseline()}
    assert actions["profiles/a/wallet.json"] == "older copy accepted"
    assert actions["profiles/b/wallet.json"].startswith("set aside as wallet.json.rejected-")
    assert actions["profiles/c/spend.json"] == "deletion accepted"
    assert at_rest.report()["problems"] == []
    assert _read(a) == {"address": BOB}
    assert not b.exists()
    with pytest.raises(FileNotFoundError):
        at_rest.read_text(c)


def test_deleted_wallet_name_can_be_used_again(root):
    from policy_wallet import profiles
    _strict()
    d = _wallet_dir(root, "w1")
    _write(d / "wallet.json", {"address": BOB})
    profiles.delete("w1")
    assert not any(k.startswith("profiles/w1/") for k in at_rest._MANIFEST)
    d = _wallet_dir(root, "w1")
    at_rest.forget(d)
    _write(d / "wallet.json", {"address": CAROL})
    assert _read(d / "wallet.json") == {"address": CAROL}


def test_whole_wallet_folder_removed_while_logged_out_is_forgotten_at_login(root):
    import shutil
    key = _strict()
    d = _wallet_dir(root, "w1")
    _write(d / "wallet.json", {"address": BOB})
    at_rest.lock()
    shutil.rmtree(d)
    at_rest.unlock(ALICE, key, strict=True)
    assert at_rest.report()["problems"] == []


def test_a_file_of_another_account_is_not_overwritten(root):
    _strict(BOB, OTHER)
    w = _wallet_dir(root) / "wallet.json"
    _write(w, {"address": BOB})
    at_rest.lock()
    with pytest.raises(at_rest.Integrity, match="not logged in"):
        _write(w, {"address": CAROL})                         # an admin without a PC account
    _strict()
    with pytest.raises(at_rest.Locked):
        at_rest.read_text(w)                                  # Bob's wallet: absent for Alice, as before
    with pytest.raises(at_rest.Integrity, match="not logged in"):
        _write(w, {"address": CAROL})


def test_non_strict_unlock_keeps_the_old_behaviour(root):
    key, _ = at_rest.new_wrapped_key(ALICE, PASSWORD)
    at_rest.unlock(ALICE, key)
    w = _wallet_dir(root) / "wallet.json"
    _write(w, {"address": BOB})
    w.unlink()
    with pytest.raises(FileNotFoundError):
        at_rest.read_text(w)
    assert at_rest.report() == {"strict": False, "record": None, "problems": []}


def test_strict_flag_is_bound_into_the_wrapped_key():
    key, wrapped = at_rest.new_wrapped_key(ALICE, PASSWORD, strict=True)
    assert at_rest.unwrap_key_mode(ALICE, PASSWORD, wrapped) == (key, True)
    key2, wrapped2 = at_rest.new_wrapped_key(ALICE, PASSWORD)
    assert at_rest.unwrap_key_mode(ALICE, PASSWORD, wrapped2) == (key2, False)
    with pytest.raises(ValueError):
        at_rest.unwrap_key_mode(BOB, PASSWORD, wrapped)
