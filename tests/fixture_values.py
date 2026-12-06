import base64
import re
from pathlib import Path
from re import Match

CORPUS = Path(__file__).with_name("corpus")
VALUES = {
    "PEM": "\n".join(("-----BEGIN PRIVATE KEY-----", "EXAMPLE" * 5, "-----END PRIVATE KEY-----")),
    "CLOUD_ACCESS": "".join(("AK", "IA", "EXAMPLE", "01234", "EXAM")),
    "CLOUD_SECRET": "".join(("EXAMPLE", "01/") * 4),
    "GITHUB": "".join(("gh", "p_", "EXAMPLE" * 5, "0")),
    "SLACK": "-".join(("".join(("xo", "xb")), "0123456789", "0123456789", "EXAMPLEEXAMPLE")),
    "API_KEY": "".join(("sk", "-", "EXAMPLE" * 2, "0123_-")),
    "API_PROJECT": "".join(("sk", "-proj-", "EXAMPLE" * 2, "0123_-")),
    "GITLAB": "".join(("gl", "pat-", "EXAMPLE" * 2, "0123_-")),
    "STRIPE_SECRET": "".join(("sk_", "live_", "EXAMPLE" * 3, "012")),
    "STRIPE_RESTRICTED": "".join(("rk_", "live_", "EXAMPLE" * 3, "012")),
    "NPM": "".join(("np", "m_", "EXAMPLE" * 5, "0")),
    "JWT": ".".join(("".join(("ey", "JEXAMPLE")), "EXAMPLE0123456789", "EXAMPLEEXAMPLE")),
    "BASIC": base64.b64encode(b"example:EXAMPLE0123456789").decode("ascii"),
}
LITERALS = (
    "reader@example.com",
    "EXAMPLE0123456789EXAMPLE",
    "EXAMPLEbearer0123456789",
    "EXAMPLEpassword",
    "EXAMPLE_PWD",
    "EXAMPLE;ODBC",
)
CORPUS_SECRETS = (*VALUES.values(), *LITERALS)


def materialize(path: Path) -> bytes:
    def replace(match: Match[str]) -> str:
        return VALUES[match[1]].replace("\n", r"\n")

    return re.sub(r"\{\{([A-Z_]+)}}", replace, path.read_text(encoding="utf-8")).encode("utf-8")
