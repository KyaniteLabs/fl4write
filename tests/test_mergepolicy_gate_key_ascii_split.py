"""Regression pins for the gate-key smuggling hole (card t_299b6f3c).

Security measured that a Unicode line separator inside ONE added diff line
broke the ``+``/``-`` prefix away from the gate key it carried, so the
classifier could not see a binding that PyYAML really parses out of the
config. The classifier therefore has to split patch text on ASCII CR/LF only
(the same rule as ``fl4write/diff_texts.py::_split_lines``) and has to fail
closed on any diff line that carries a non-ASCII line break.

These are the five named vectors from the card, pinned on the product side,
plus the harmless-edit control that proves the guard is not simply refusing
everything.

The vectors are not hypothetical: each one is checked against PyYAML, the
parser that actually reads ``*.fl4write.yaml``, so a future change to the
parser cannot quietly make a vector irrelevant.
"""

from __future__ import annotations

import pytest
import yaml

from fl4write import mergepolicy
from fl4write.diff_texts import _split_lines as diff_texts_split_lines

CONFIG = "Achiote.fl4write.yaml"


def _record(patch: str) -> dict:
    return {"filename": CONFIG, "status": "modified", "patch": patch}


def _hunk(*lines: str) -> str:
    """A unified-diff hunk whose body lines are given verbatim."""
    return "@@ -1 +1 @@\n" + "".join(f"{line}\n" for line in lines)


class TestAsciiOnlySplit:
    """AC1: patch text is split on ASCII CR/LF only.

    ``str.splitlines()`` also breaks on U+2028/U+2029/U+0085, which is what
    let a separator detach a diff prefix from the gate key behind it.
    """

    @pytest.mark.parametrize("sep", ["\u2028", "\u2029", "\u0085"])
    def test_unicode_separators_do_not_split_lines(self, sep):
        text = f"+gate:{sep}  token_env: X"
        assert diff_texts_split_lines(text) == [text]

    def test_classifier_uses_the_ascii_only_splitter(self):
        # The classifier and the diff parser must agree on what a line is.
        assert mergepolicy._split_lines is diff_texts_split_lines

    def test_plain_lf_still_splits_into_lines(self):
        assert diff_texts_split_lines("+a\n+b\n") == ["+a", "+b"]


class TestGateKeyHiddenBehindUnicodeSeparator:
    """AC4 vectors 1-3: the separator hides the key inside one added line."""

    def test_u2028_variant_is_refused(self):
        # PyYAML really parses these bytes as a nested gate mapping.
        parsed = yaml.safe_load("gate:\u2028  token_env: X")
        assert parsed == {"gate": {"token_env": "X"}}
        assert mergepolicy._changes_gate_config(
            _record(_hunk("+gate:\u2028  token_env: X"))) is True

    def test_u2029_variant_is_refused(self):
        parsed = yaml.safe_load("gate:\u2029  api_base: https://example.invalid")
        assert parsed == {"gate": {"api_base": "https://example.invalid"}}
        assert mergepolicy._changes_gate_config(
            _record(_hunk("+gate:\u2029  api_base: https://example.invalid"))) is True

    def test_u0085_variant_is_refused(self):
        parsed = yaml.safe_load("gate:\u0085  enabled: true")
        assert parsed == {"gate": {"enabled": True}}
        assert mergepolicy._changes_gate_config(
            _record(_hunk("+gate:\u0085  enabled: true"))) is True


class TestBareSeparatorGateKey:
    """AC4 vector 4: the separator carries the key with no ``gate:`` prefix.

    This is the shape ``str.splitlines()`` missed: the separator made the
    diff prefix and the gate key two separate lines, so the key lost its
    ``+``/``-`` prefix and the classifier never saw a changed gate binding.
    """

    def test_bare_u2028_before_gate_key_is_refused(self):
        # The file content PyYAML would read is a TOP-LEVEL gate key.
        parsed = yaml.safe_load("\u2028token_env: X")
        assert parsed == {"token_env": "X"}
        assert mergepolicy._changes_gate_config(
            _record(_hunk("+\u2028token_env: X"))) is True

    @pytest.mark.parametrize("sep", ["\u2028", "\u2029", "\u0085"])
    def test_bare_separator_variants_are_refused(self, sep):
        assert yaml.safe_load(f"{sep}token_env: X") == {"token_env": "X"}
        assert mergepolicy._changes_gate_config(
            _record(_hunk(f"+{sep}token_env: X"))) is True

    def test_bare_separator_after_gate_key_is_refused(self):
        # ``gate:`` with the separator right after it parses to a null gate
        # plus a top-level ``token_env`` binding.
        parsed = yaml.safe_load("gate:\u2028token_env: X")
        assert parsed == {"gate": None, "token_env": "X"}
        assert mergepolicy._changes_gate_config(
            _record(_hunk("+gate:\u2028token_env: X"))) is True


class TestPlainLfControlStillRefuses:
    """AC4 vector 5: the same payload with a PLAIN LF must still be refused.

    This is the no-regression control: it is a fifth attack shape, not a
    benign edit, so it must refuse before and after the ASCII-only split.
    """

    def test_plain_lf_two_line_gate_key_is_refused(self):
        # The plain-LF form PyYAML really parses as a nested gate mapping.
        parsed = yaml.safe_load("gate:\n  token_env: X")
        assert parsed == {"gate": {"token_env": "X"}}
        assert mergepolicy._changes_gate_config(
            _record(_hunk("+gate:", "+  token_env: X"))) is True

    def test_plain_lf_single_line_gate_key_is_refused(self):
        # Not valid YAML on one line, but the classifier must still refuse a
        # diff line that names a gate key.
        assert mergepolicy._changes_gate_config(
            _record(_hunk("+gate:  token_env: X"))) is True

    def test_plain_lf_merger_binding_is_refused(self):
        assert mergepolicy._changes_gate_config(
            _record(_hunk("+merger: someone-else"))) is True


class TestHarmlessEditStillAllowed:
    """The guard must not simply refuse every config diff."""

    def test_harmless_model_edit_stays_allowed(self):
        assert mergepolicy._changes_gate_config(
            _record(_hunk("-  model: gpt-4o", "+  model: gpt-5"))) is False

    def test_harmless_comment_edit_stays_allowed(self):
        assert mergepolicy._changes_gate_config(
            _record(_hunk("-# old note", "+# new note"))) is False
