import unittest
from pathlib import Path

from argos.rules import RuleError, compile_condition, load_rules

RULES = load_rules(Path(__file__).resolve().parent.parent / "rules")


class RuleExamples(unittest.TestCase):
    """Each rule ships with events it must match and events it must ignore."""

    def test_every_rule_has_both_kinds(self):
        for rule in RULES:
            with self.subTest(rule.id):
                self.assertTrue(rule.tests.get("match"))
                self.assertTrue(rule.tests.get("ignore"))

    def test_match(self):
        for rule in RULES:
            for event in rule.tests["match"]:
                with self.subTest(rule.id, event=event):
                    self.assertTrue(rule.matches(event))

    def test_ignore(self):
        for rule in RULES:
            for event in rule.tests["ignore"]:
                with self.subTest(rule.id, event=event):
                    self.assertFalse(rule.matches(event))


class Compiler(unittest.TestCase):
    def test_typo_in_field_is_an_error(self):
        with self.assertRaises(RuleError):
            compile_condition({"exe_nmae": "bash"})

    def test_unknown_operator_is_an_error(self):
        with self.assertRaises(RuleError):
            compile_condition({"exe": {"like": "bash"}})

    def test_missing_field_never_matches(self):
        self.assertFalse(compile_condition({"path": {"startswith": "/etc"}})({}))

    def test_nesting(self):
        cond = compile_condition({"any": [{"uid": 0}, {"all": [{"uid": 5}, {"exe": "a"}]}]})
        self.assertTrue(cond({"uid": 0}))
        self.assertTrue(cond({"uid": 5, "exe": "a"}))
        self.assertFalse(cond({"uid": 5, "exe": "b"}))


if __name__ == "__main__":
    unittest.main()
