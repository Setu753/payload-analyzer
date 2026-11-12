import base64
import html
import re
from urllib.parse import unquote


def printable_score(text):
    if not text:
        return 0

    good = sum(
        c.isprintable() or c in "\r\n\t"
        for c in text
    )

    return good / len(text)


def url_decode(value):
    result = unquote(value)

    if result != value:
        return result

    return None


def base64_decode(value):
    try:
        value = value.strip()

        if len(value) < 8:
            return None

        padding = len(value) % 4

        if padding:
            value += "=" * (4 - padding)

        raw = base64.b64decode(
            value,
            altchars=b"-_",
            validate=True,
        )

        text = raw.decode("utf-8")

        if printable_score(text) < 0.75:
            return None

        return text

    except Exception:
        return None


def hex_decode(value):
    try:
        value = value.strip()

        if value.startswith(("0x", "0X")):
            value = value[2:]

        if len(value) < 8:
            return None

        if len(value) % 2:
            return None

        if not re.fullmatch(r"[0-9a-fA-F]+", value):
            return None

        text = bytes.fromhex(value).decode("utf-8")

        if printable_score(text) < 0.75:
            return None

        return text

    except Exception:
        return None


def unicode_decode(value):
    changed = False

    def replace_unicode(match):
        nonlocal changed
        changed = True
        return chr(int(match.group(1), 16))

    result = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        replace_unicode,
        value,
    )

    result = re.sub(
        r"\\x([0-9a-fA-F]{2})",
        replace_unicode,
        result,
    )

    if not changed:
        return None

    return result


def html_decode(value):
    result = html.unescape(value)

    if result == value:
        return None

    return result


DECODERS = [
    ("URL Decode", url_decode),
    ("Base64", base64_decode),
    ("Hex", hex_decode),
    ("Unicode", unicode_decode),
    ("HTML Entity", html_decode),
]


def decode_payload(payload, max_layers=10):
    layers = [
        {
            "layer": 0,
            "operation": "Original",
            "value": payload,
        }
    ]

    current = payload

    for _ in range(max_layers):

        candidates = []

        for name, decoder in DECODERS:

            try:
                result = decoder(current)

                if not result or result == current:
                    continue

                score = printable_score(result)

                candidates.append(
                    (score, name, result)
                )

            except Exception:
                pass

        if not candidates:
            break

        candidates.sort(
            key=lambda x: x[0],
            reverse=True,
        )

        score, operation, decoded = candidates[0]

        layers.append({
            "layer": len(layers),
            "operation": operation,
            "value": decoded,
            "score": round(score, 3),
        })

        current = decoded

    return layers


def extract_candidates(text):
    candidates = set()

    for word in text.split():

        word = word.strip(
            "\"'()[]{}<>,;?"
        )

        if len(word) >= 12:
            candidates.add(word)

        for segment in word.split("/"):
            segment = segment.strip()

            if len(segment) >= 12:
                candidates.add(segment)

    return list(candidates)
