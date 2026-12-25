"""Terminal output."""

import time

COLORS = {"low": "36", "medium": "33", "high": "91", "critical": "97;41"}


def clean(text):
    """Drop control characters: alerts quote attacker-controlled strings."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def render(alert, color=True):
    def paint(code, text):
        return f"\033[{code}m{text}\033[0m" if color else text

    clock = time.strftime("%H:%M:%S", time.localtime(alert.ts))
    head = (f"{paint('2', clock)} {paint(COLORS[alert.severity], f' {alert.severity.upper()} ')} "
            f"{paint('1', clean(alert.title))} {paint('2', f'{alert.rule} · {alert.technique}')}")
    if alert.action:
        head += " " + paint("30;42", f" {alert.action.upper()} ")
    chain = " ─ ".join(f"{clean(name)}({pid})" for pid, name in alert.lineage[-6:])
    lines = [head, f"         {paint('36', chain)}", f"         $ {clean(alert.args)[:160]}"]
    if alert.detail:
        lines.append(f"         {paint('33', clean(alert.detail))}")
    return "\n".join(lines)
