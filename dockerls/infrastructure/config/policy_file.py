"""Ler `.dockerls-policy.yaml` -- e recusar o que não se entende.

Aqui mora a única diferença de comportamento importante entre este arquivo e
o `.dockerls-ignore.yaml`: **um arquivo de política malformado é erro, não
ausência de política**.

O motivo é a direção da falha. Uma regra de ignore que não carrega deixa de
esconder uma CVE -- o resultado é mais alarme, e alarme a mais é seguro. Uma
regra de política que não carrega deixa de exigir alguma coisa, e o build
passa parecendo ter sido conferido. Uma chave digitada errado (`require_non_root`
em vez de `require_nonroot`) viraria um portão aberto com cara de fechado, e
ninguém descobre isso olhando a saída verde.

Por isso: chave desconhecida é erro, tipo errado é erro, YAML quebrado é erro,
severidade inexistente é erro. Só a ausência do arquivo é silêncio -- e é
silêncio explícito, porque aí ninguém declarou nada.

O YAML passa pelo `safe_load_yaml`, que já recusa documentos grandes demais,
profundos demais ou expandidos demais antes de construir qualquer coisa: um
arquivo de política pode perfeitamente vir de um repositório que não é seu.
"""

from __future__ import annotations

import os
import stat
from typing import TYPE_CHECKING, Any

from dockerls.domain.value_objects.build_policy import (
    SEVERITY_ORDER,
    BuildPolicy,
)
from dockerls.domain.value_objects.gate import GateSet, InvalidGateError
from dockerls.utils.safe_yaml import MAX_DOCUMENT_BYTES, UnsafeYAMLError, safe_load_yaml

if TYPE_CHECKING:
    from pathlib import Path

DEFAULT_POLICY_FILENAME = ".dockerls-policy.yaml"

#: As chaves aceitas. Qualquer outra é erro -- ver o docstring do módulo.
_KNOWN_KEYS = frozenset(
    {
        "fail_on",
        "max_vulnerabilities",
        "require_scan",
        "require_pinned_bases",
        "require_nonroot",
        "required_labels",
        "allowed_base_registries",
        "require_provenance",
    }
)


class PolicyFileError(ValueError):
    """O arquivo existe e não pôde ser entendido. Nunca vira política vazia."""


def find_policy_file(context: Path) -> Path | None:
    """O arquivo de política do contexto de build, se houver um."""
    candidate = context / DEFAULT_POLICY_FILENAME
    try:
        candidate.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        # Preserve discovery failure for load_policy to report as a failed gate.
        pass
    return candidate


def load_policy(path: Path) -> BuildPolicy:
    """Carrega a política declarada, ou levanta explicando o que está errado."""
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise PolicyFileError(f"{path}: expected a regular policy file")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            current = os.fstat(handle.fileno())
            if not stat.S_ISREG(current.st_mode) or not os.path.samestat(before, current):
                raise PolicyFileError(f"{path}: policy file changed during open")
            payload = handle.read(MAX_DOCUMENT_BYTES + 1)
        if len(payload) > MAX_DOCUMENT_BYTES:
            raise PolicyFileError(f"{path}: policy exceeds {MAX_DOCUMENT_BYTES} bytes")
        raw = payload.decode("utf-8")
    except (OSError, UnicodeError) as e:
        raise PolicyFileError(f"could not read {path}: {e}") from e

    try:
        data = safe_load_yaml(raw, origin=str(path), include_source=False)
    except UnsafeYAMLError as e:
        raise PolicyFileError(f"{path}: {e}") from e

    if data is None:
        raise PolicyFileError(
            f"{path} is empty. An empty policy file is almost always a mistake; "
            "remove it if the intent is to have no policy."
        )
    if not isinstance(data, dict):
        raise PolicyFileError(f"{path}: the document must be a map of rules")

    if not all(isinstance(key, str) for key in data):
        raise PolicyFileError(f"{path}: rule names must be strings")
    desconhecidas = sorted(set(data) - _KNOWN_KEYS)
    if desconhecidas:
        raise PolicyFileError(
            f"{path}: unknown rule(s): {', '.join(desconhecidas)}. "
            f"Accepted rules are: {', '.join(sorted(_KNOWN_KEYS))}. "
            "A mistyped key would be an open gate that looks closed."
        )

    policy = BuildPolicy(
        fail_on=_severity(data, "fail_on", path),
        max_vulnerabilities=_ceilings(data, path),
        require_scan=_flag(data, "require_scan", path),
        require_pinned_bases=_flag(data, "require_pinned_bases", path),
        require_nonroot=_flag(data, "require_nonroot", path),
        required_labels=_strings(data, "required_labels", path),
        allowed_base_registries=_strings(data, "allowed_base_registries", path),
        require_provenance=_flag(data, "require_provenance", path),
    )
    if policy.is_empty:
        raise PolicyFileError(
            f"{path}: no rule was declared. A file that is present but demands "
            "nothing is indistinguishable from a gate that is switched off."
        )
    return policy


def _flag(data: dict[str, Any], key: str, path: Path) -> bool:
    value = data.get(key, False)
    if not isinstance(value, bool):
        raise PolicyFileError(f"{path}: {key} must be true or false, not {value!r}")
    return value


def _severity(data: dict[str, Any], key: str, path: Path) -> str:
    value = data.get(key, "")
    if not value:
        return ""
    # Recusar aqui é o que evita um build que morre com erro técnico no meio
    # do caminho por causa de uma linha de YAML. `unknown` é severidade
    # válida numa contagem e não é portão válido; `kev` e `epss>=N` são, e
    # quem decide isso é `GateSet.parse`, para que o arquivo e a linha de
    # comando não possam discordar sobre o que existe.
    if not isinstance(value, str):
        raise PolicyFileError(f"{path}: {key} must be a string, not {value!r}")
    try:
        GateSet.parse(value)
    except InvalidGateError as e:
        raise PolicyFileError(f"{path}: {key} is not a valid gate -- {e}") from e
    return value.strip().lower()


def _ceilings(data: dict[str, Any], path: Path) -> dict[str, int]:
    value = data.get("max_vulnerabilities", {})
    if not value:
        return {}
    if not isinstance(value, dict):
        raise PolicyFileError(f"{path}: max_vulnerabilities must be a map of severity to number")
    ceilings: dict[str, int] = {}
    for severity, limit in value.items():
        chave = str(severity).strip().lower()
        if chave not in SEVERITY_ORDER:
            raise PolicyFileError(f"{path}: unknown severity in max_vulnerabilities: {severity!r}")
        # `bool` é subclasse de `int` em Python: `high: true` passaria como
        # teto de 1, que não é o que ninguém quis dizer.
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise PolicyFileError(
                f"{path}: the {chave} ceiling must be an integer >= 0, not {limit!r}"
            )
        ceilings[chave] = limit
    return ceilings


def _strings(data: dict[str, Any], key: str, path: Path) -> tuple[str, ...]:
    value = data.get(key, [])
    if not value:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyFileError(f"{path}: {key} must be a list of strings")
    itens = tuple(v.strip() for v in value if v.strip())
    if not itens:
        raise PolicyFileError(f"{path}: {key} was declared with no usable value")
    return itens
