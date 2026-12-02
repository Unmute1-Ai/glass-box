"""Accessible consent — the U1si-q sliver.

A consent request that isn't rendered accessibly CANNOT be granted. Consent is
explicit, per-action, per-scope, captured with the rendering actually used, and
revocable. Interpretation confidence never substitutes for consent.
"""
import secrets
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

RENDERINGS: Dict[str, str] = {
    "plain_text":       'Allow "{action}" ({scope})? Reply YES or NO.',
    "simple_language":  'The app wants to: {action}. Is that okay? Yes / No.',
    "asl_gloss":        '[ASL RENDER] ALLOW "{action}" — glossed for signing user; video window opens.',
    "high_contrast":    'ALLOW {action}?  [ YES ]  [ NO ]  (large text, high contrast)',
}

MODALITY_ALIASES = {
    "asl": "asl_gloss", "aslgloss": "asl_gloss", "signing": "asl_gloss",
    "text": "plain_text", "plaintext": "plain_text",
    "simple": "simple_language", "easy read": "simple_language", "easyread": "simple_language",
}


def render_consent(action_type: str, scope: str, modalities: Tuple[str, ...]) -> Dict[str, str]:
    """Render the SAME question in every requested modality. One question, many forms.

    Modality names are normalized (a user profile says "ASL", the render key is
    "asl_gloss"); unrecognized modalities simply produce no rendering.
    """
    out: Dict[str, str] = {}
    for m in modalities:
        key = str(m).strip().lower()
        key = MODALITY_ALIASES.get(key, key)
        tpl = RENDERINGS.get(key)
        if tpl:
            out[key] = tpl.format(action=action_type, scope=scope)
    return out


@dataclass(frozen=True)
class ConsentRequest:
    action_type: str
    scope: str
    user_accessibilities: Tuple[str, ...]

    def render(self) -> Dict[str, str]:
        return render_consent(self.action_type, self.scope, self.user_accessibilities)


@dataclass(frozen=True)
class ConsentRecord:
    consent_id: str
    action_type: str
    scope: str
    granted: bool
    rendered_as: Tuple[str, ...]   # modalities the question was actually shown in
    responded_via: str             # modality the user answered in


class ConsentStore:
    """Only granted, accessibly-rendered consent is storeable. A request that was
    never rendered cannot produce a record — so the gate fails closed on it."""

    def __init__(self):
        self._records: Dict[str, ConsentRecord] = {}

    def offer(self, request: ConsentRequest) -> Dict[str, str]:
        renderings = request.render()
        if not renderings:
            raise ValueError("no accessible rendering available for this user's modalities: "
                             f"{request.user_accessibilities}")
        return renderings

    def grant(self, request: ConsentRequest, granted: bool, responded_via: str) -> ConsentRecord:
        renderings = request.render()
        if granted and not renderings:
            # The core accessibility-consent rule: no accessible rendering, no consent.
            raise PermissionError("consent refused: request was never rendered accessibly")
        rec = ConsentRecord(
            consent_id=f"cns_{secrets.token_hex(6)}",
            action_type=request.action_type, scope=request.scope,
            granted=granted, rendered_as=tuple(renderings.keys()), responded_via=responded_via)
        if granted:
            self._records[rec.consent_id] = rec
        return rec

    def revoke(self, consent_id: str) -> None:
        self._records.pop(consent_id, None)

    def covers(self, consent_id: Optional[str], action_type: str, scope: str) -> bool:
        if consent_id is None:
            return False
        rec = self._records.get(consent_id)
        return bool(rec and rec.granted
                    and rec.action_type == action_type and rec.scope == scope)
