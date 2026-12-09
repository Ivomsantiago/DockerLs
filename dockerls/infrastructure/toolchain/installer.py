"""Baixar, verificar e instalar um scanner, sem executar nada de terceiro.

Isto é uma ferramenta de segurança instalando outra, então o padrão usual --
`curl ... | sh` -- está fora de questão: não há como verificar a integridade
de um script antes de executá-lo, e nem o Trivy nem o Grype publicam checksum
do próprio `install.sh` (o que eles publicam é o checksum dos binários).

O caminho aqui faz o que aquele script faria, verificando:

1. resolve a versão publicada mais recente pela API de releases do projeto;
2. baixa o arquivo compactado **e** o `checksums.txt` do mesmo release;
3. confere o SHA-256 do arquivo contra a linha correspondente;
4. confere a **assinatura cosign do `checksums.txt`**, quando o projeto
   publica uma e o cosign está instalado. A cadeia é curta de propósito: a
   assinatura prova que o `checksums.txt` é o que o projeto publicou, e o
   passo 3 prova que o arquivo é o que aquele `checksums.txt` descreve.
   Não há assinatura por artefato para conferir diretamente.

   A ordem é assinatura **antes** do SHA-256: conferir o digest primeiro
   compararia o arquivo com uma lista que ainda não se sabe de quem é, e
   uma lista adulterada aprova um arquivo adulterado.

   A identidade é restrita ao repositório do projeto e o emissor ao OIDC do
   GitHub Actions -- sem isso, o cosign responderia "alguém assinou", que é
   uma pergunta diferente da que importa.

   Releases com assinatura exigem confirmação do Cosign antes da instalação;
5. extrai **apenas** o binário, para um diretório do usuário.

Nada baixado é executado. A extração é feita pelo `tarfile`/`zipfile` do
Python, sem shell, e cada membro do arquivo é validado antes de ser escrito:
um `.tar.gz` pode conter caminhos como `../../.ssh/authorized_keys`, e é
assim que uma extração ingênua vira escrita arbitrária no sistema de
arquivos.

Tudo acontece num diretório temporário que é removido ao fim, com sucesso ou
sem: um download interrompido não pode deixar meio binário ocupando espaço,
nem meio binário no PATH.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import struct
import tarfile
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import httpx

from dockerls.domain.value_objects.tool_release import INSTALLABLE
from dockerls.infrastructure.network.guarded_client import (
    bounded_stream,
    guarded_async_client,
    read_bounded,
)
from dockerls.infrastructure.network.host_guard import host_of_url

if TYPE_CHECKING:
    from dockerls.domain.value_objects.tool_release import ReleaseAsset, ToolSpec
    from dockerls.infrastructure.network.host_guard import HostGuard

#: Teto do arquivo compactado. Um scanner tem dezenas de MB; o limite existe
#: para que uma resposta inesperada não decida quanto este processo escreve
#: em disco.
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024

#: O `checksums.txt` tem alguns KB. Qualquer coisa maior não é ele.
MAX_CHECKSUMS_BYTES = 1024 * 1024

#: Permissão do binário instalado: executável pelo dono, legível pelos
#: demais. Nada de bit de escrita para grupo/outros -- um binário que
#: qualquer processo pode reescrever é um binário que qualquer processo
#: pode trocar.
BINARY_MODE = 0o755


MAX_ARCHIVE_MEMBERS = 4096
MAX_EXPANDED_BYTES = 1024 * 1024 * 1024
MAX_BINARY_BYTES = 512 * 1024 * 1024
EXTRACT_TIMEOUT = 60
_RELEASE_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
        "github-releases.githubusercontent.com",
    }
)


class InstallError(RuntimeError):
    """Uma falha que impede a instalação, com mensagem para o usuário."""


@dataclass(frozen=True)
class InstallPlan:
    """O que será baixado, de onde, e o que isso exige do usuário.

    Existe para ser **impresso antes de qualquer download**: o consentimento
    só é informado se a pessoa vê a URL exata antes de dar o sim.
    """

    tool: str
    version: str
    asset: ReleaseAsset
    destination: Path
    #: True quando o destino exige privilégio que o usuário não tem. Aparece
    #: na confirmação, nunca surge no meio da execução.
    needs_privilege: bool

    @property
    def sources(self) -> tuple[str, ...]:
        """Tudo que este plano baixa, para o consentimento e para a política.

        O par de assinatura entra aqui: uma URL que a confirmação não
        mostrou é uma URL que o usuário não consentiu, e a política de rede
        precisa julgar todas antes de qualquer download começar.
        """
        urls = [self.asset.archive_url, self.asset.checksums_url]
        if self.asset.checksums_signature_url:
            urls.append(self.asset.checksums_signature_url)
        if self.asset.checksums_certificate_url:
            urls.append(self.asset.checksums_certificate_url)
        return tuple(urls)


@dataclass(frozen=True)
class InstallOutcome:
    tool: str
    installed: bool
    detail: str
    path: Path | None = None
    #: Se a assinatura foi conferida além do checksum. `None` quando o
    #: cosign não estava disponível -- ausência de verificação, que é
    #: diferente de assinatura inválida (essa aborta).
    signature_verified: bool | None = None


class ToolInstaller:
    """Instala um scanner a partir do release oficial do projeto."""

    def __init__(
        self,
        timeout: int = 120,
        guard: HostGuard | None = None,
        client_factory: object | None = None,
    ):
        self._timeout = timeout
        self._guard = guard
        # Injetável para que o teste nunca toque a rede.
        self._client_factory = client_factory

    def _client(self) -> httpx.AsyncClient:
        if self._client_factory is not None:
            return self._client_factory()  # type: ignore[operator,no-any-return]
        return guarded_async_client(self._guard, https_only=True, timeout=self._timeout)

    async def latest_version(self, spec: ToolSpec) -> str:
        """A última versão publicada, pela API de releases do projeto."""
        url = f"https://api.github.com/repos/{spec.owner}/{spec.repo}/releases/latest"
        self._check_policy(url)
        try:
            async with self._client() as client:
                request = client.build_request(
                    "GET", url, headers={"Accept": "application/vnd.github+json"}
                )
                async with bounded_stream(
                    client, request, redirect_allowed=_release_redirect, total_timeout=self._timeout
                ) as resp:
                    resp.raise_for_status()
                    raw = json.loads(await read_bounded(resp, MAX_CHECKSUMS_BYTES))
                tag = raw.get("tag_name", "") if isinstance(raw, dict) else ""
                tag = tag.lstrip("v") if isinstance(tag, str) else ""
        except (
            httpx.HTTPError,
            TimeoutError,
            ValueError,
            KeyError,
            TypeError,
            RecursionError,
        ) as e:
            raise InstallError(f"could not resolve the latest {spec.name} version: {e}") from e
        if not tag:
            raise InstallError(f"the {spec.name} release feed returned no version")
        return tag

    def _check_policy(self, url: str) -> None:
        # O guard decide sobre `host[:porta]`, nunca sobre a URL inteira:
        # `hostname_of` cortaria no dois-pontos do esquema e perguntaria ao
        # DNS por `https`, recusando todo download como se fosse política.
        if self._guard is not None and not self._guard.allows(host_of_url(url)):
            raise InstallError(f"the network policy refuses {url}")

    async def install(self, plan: InstallPlan, *, cosign: object | None = None) -> InstallOutcome:
        """Executa um plano já consentido.

        Todo o trabalho acontece num diretório temporário; o binário só
        chega ao destino depois de o checksum bater.
        """
        with tempfile.TemporaryDirectory(prefix="dockerls-install-") as tmp:
            workdir = Path(tmp)
            archive = workdir / plan.asset.archive_name
            try:
                # Dentro do `try` junto com o resto: este método devolve um
                # resultado, nunca levanta. Uma ferramenta recusada pela
                # política não pode abortar a tentativa de instalar a outra.
                for url in plan.sources:
                    self._check_policy(url)

                # O `checksums.txt` vai para o disco, e não só para a
                # memória: é ele o blob que a assinatura cobre, e o cosign
                # verifica arquivo.
                checksums_path = workdir / "checksums.txt"
                checksums_bytes = await self._fetch_bytes(
                    plan.asset.checksums_url, MAX_CHECKSUMS_BYTES
                )
                checksums_path.write_bytes(checksums_bytes)
                checksums = checksums_bytes.decode("utf-8")

                # A ordem importa: a assinatura é conferida **antes** do
                # SHA-256. Conferir o digest primeiro compararia o arquivo
                # com uma lista que ainda não se sabe de quem é -- e uma
                # lista adulterada aprova um arquivo adulterado.
                signature_verified = await self._verify_checksums(
                    cosign, checksums_path, plan, workdir
                )

                expected = self._expected_digest(checksums, plan.asset.archive_name)
                await self._download(plan.asset.archive_url, archive, MAX_ARCHIVE_BYTES)
                actual = _sha256(archive)
                if actual != expected:
                    # Nada é extraído, nada é escrito no destino, e o
                    # temporário some com o `with`.
                    raise InstallError(
                        f"checksum mismatch for {plan.asset.archive_name}: "
                        f"expected {expected}, got {actual}"
                    )

                binary = self._extract(archive, workdir, plan.asset.binary_name)
                destination = self._place(binary, plan.destination, plan.asset.binary_name)
            except InstallError as e:
                return InstallOutcome(plan.tool, installed=False, detail=str(e))
            except (OSError, httpx.HTTPError, ValueError) as e:
                return InstallOutcome(plan.tool, installed=False, detail=str(e))
            except (tarfile.TarError, zipfile.BadZipFile, EOFError, RecursionError) as e:
                # Um arquivo que o checksum aprovou mas que não abre como o
                # formato que o nome promete. Raro, e ainda assim um
                # resultado: sem isto a exceção escapava de um método cuja
                # única promessa é não levantar, e `doctor --install`
                # terminava em traceback em vez de "FAILED".
                return InstallOutcome(
                    plan.tool,
                    installed=False,
                    detail=f"{plan.asset.archive_name} could not be opened: {e}",
                )

        return InstallOutcome(
            plan.tool,
            installed=True,
            detail=(
                (
                    "verified cosign signature and sha256, installed to "
                    if signature_verified
                    else "verified sha256 and installed to "
                )
                + str(destination)
            ),
            path=destination,
            signature_verified=signature_verified,
        )

    async def _verify_checksums(
        self,
        cosign: object | None,
        checksums_path: Path,
        plan: InstallPlan,
        workdir: Path,
    ) -> bool | None:
        """Require a positive pinned-identity verification for signed releases."""
        asset = plan.asset
        signed_tool = any(spec.name == plan.tool and spec.signs_checksums for spec in INSTALLABLE)
        if not signed_tool and not (
            asset.checksums_signature_url or asset.checksums_certificate_url
        ):
            return None
        if not (
            asset.checksums_signature_url
            and asset.checksums_certificate_url
            and asset.signer_identity_pattern
            and asset.signer_oidc_issuer
        ):
            raise InstallError(f"missing signature material for {plan.tool}")
        verify = getattr(cosign, "verify_blob", None)
        if not callable(verify):
            raise InstallError(f"Cosign is required to install {plan.tool}")

        signature = workdir / "checksums.txt.sig"
        certificate = workdir / "checksums.txt.pem"
        try:
            for url in (asset.checksums_signature_url, asset.checksums_certificate_url):
                self._check_policy(url)
            await self._download(asset.checksums_signature_url, signature, MAX_CHECKSUMS_BYTES)
            await self._download(asset.checksums_certificate_url, certificate, MAX_CHECKSUMS_BYTES)
        except (OSError, httpx.HTTPError) as e:
            raise InstallError(f"signature material unavailable for {plan.tool}") from e

        try:
            ok = await verify(
                str(checksums_path),
                signature=str(signature),
                certificate=str(certificate),
                certificate_identity_regexp=asset.signer_identity_pattern,
                certificate_oidc_issuer=asset.signer_oidc_issuer,
            )
        except Exception as e:
            raise InstallError(f"Cosign could not verify the {plan.tool} checksum signature") from e
        if ok is not True:
            raise InstallError(
                f"Cosign did not verify the signature for {plan.tool}; refusing to install"
            )
        return True

    async def _download(self, url: str, target: Path, limit: int) -> None:
        async with (
            self._client() as client,
            bounded_stream(
                client,
                client.build_request("GET", url),
                redirect_allowed=_release_redirect,
                total_timeout=self._timeout,
            ) as response,
        ):
            response.raise_for_status()
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise InstallError("unexpected content encoding for release asset")
            total = 0
            with target.open("xb") as handle:
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > limit:
                        raise InstallError(f"release asset exceeded {limit} bytes")
                    handle.write(chunk)

    async def _fetch_bytes(self, url: str, limit: int) -> bytes:
        async with (
            self._client() as client,
            bounded_stream(
                client,
                client.build_request("GET", url),
                redirect_allowed=_release_redirect,
                total_timeout=self._timeout,
            ) as response,
        ):
            response.raise_for_status()
            return await read_bounded(response, limit)

    @staticmethod
    def _expected_digest(checksums: str, archive_name: str) -> str:
        """A linha do `checksums.txt` que cobre este arquivo.

        Formato do goreleaser: `<sha256>  <filename>`. O arquivo é casado
        pelo nome exato -- um `endswith` casaria
        `trivy_0.58.1_Linux-64bit.tar.gz` com uma linha de
        `outro_Linux-64bit.tar.gz`.
        """
        for line in checksums.splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            digest, name = parts
            if name.lstrip("*") == archive_name:
                if len(digest) != 64 or not all(c in "0123456789abcdef" for c in digest.lower()):
                    raise InstallError(f"malformed sha256 for {archive_name} in the checksum file")
                return digest.lower()
        raise InstallError(f"{archive_name} is not listed in the published checksum file")

    @staticmethod
    def _extract(archive: Path, workdir: Path, binary_name: str) -> Path:
        """Extract the named regular executable within the expansion budget."""
        out = workdir / "extracted"
        out.mkdir(exist_ok=True)
        target = out / binary_name
        deadline = time.monotonic() + EXTRACT_TIMEOUT
        compressed = archive.stat().st_size
        expansion = min(MAX_EXPANDED_BYTES, max(1024 * 1024, 250 * compressed))

        if archive.name.endswith(".zip"):
            _check_zip_directory(archive)
            with zipfile.ZipFile(archive) as zf:
                matches = [item for item in zf.infolist() if item.filename == binary_name]
                if len(matches) == 1:
                    info = matches[0]
                    mode = info.external_attr >> 16
                    if info.is_dir() or stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                        raise InstallError(f"{binary_name} is not a regular file")
                    with zf.open(info) as src:
                        _copy_binary(src, target, info.file_size, expansion, deadline)
                    return target
        else:
            with (
                gzip.open(archive, "rb") as unpacked,
                tarfile.open(
                    fileobj=_LimitedArchive(unpacked, expansion, deadline),
                    mode="r|",
                    tarinfo=_BudgetTarInfo,
                ) as tf,
            ):
                for count, member in enumerate(tf, start=1):
                    if count > MAX_ARCHIVE_MEMBERS or member.size > expansion:
                        raise InstallError("archive exceeds its member or size budget")
                    if member.name != binary_name:
                        continue
                    if not member.isfile() or member.issparse() or target.exists():
                        raise InstallError(f"{binary_name} is not a unique regular file")
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        raise InstallError(f"could not read {binary_name}")
                    with extracted:
                        _copy_binary(extracted, target, member.size, expansion, deadline)
                if target.is_file():
                    return target

        raise InstallError(
            f"{archive.name} does not contain {binary_name} as a unique regular file at its root"
        )

    @staticmethod
    def _place(binary: Path, destination: Path, name: str) -> Path:
        """Stage a verified executable exclusively and install it atomically."""
        destination = Path(os.path.abspath(destination))
        for directory in (*reversed(destination.parents), destination):
            try:
                directory.mkdir(mode=0o755, exist_ok=True)
                info = directory.lstat()
            except OSError as e:
                raise InstallError(f"unsafe install directory: {directory}") from e
            if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise InstallError(f"unsafe install directory: {directory}")
            if os.name == "posix":
                trusted = info.st_uid in (0, os.getuid())
                sticky_parent = directory != destination and bool(info.st_mode & stat.S_ISVTX)
                if not trusted or (info.st_mode & 0o022 and not sticky_parent):
                    raise InstallError(f"unsafe install directory permissions: {directory}")
        original = destination.lstat()
        fd, name_on_disk = tempfile.mkstemp(prefix=f".{name}.", dir=destination)
        staging = Path(name_on_disk)
        final = destination / name
        try:
            with os.fdopen(fd, "wb") as target, binary.open("rb") as source:
                shutil.copyfileobj(source, target)
                target.flush()
                if hasattr(os, "fchmod"):
                    os.fchmod(target.fileno(), BINARY_MODE)
                os.fsync(target.fileno())
            if (
                not os.path.samestat(original, destination.lstat())
                or destination != destination.resolve()
            ):
                raise InstallError("install directory changed before replacement")
            os.replace(staging, final)
        finally:
            staging.unlink(missing_ok=True)
        return final


def _release_redirect(url: httpx.URL) -> bool:
    return url.host in _RELEASE_HOSTS and url.port is None


def _check_zip_directory(archive: Path) -> None:
    # Inspect the end record before ZipFile allocates objects for the directory.
    with archive.open("rb") as handle:
        size = archive.stat().st_size
        handle.seek(max(0, size - 65_557))
        tail = handle.read(65_557)
    start = tail.rfind(b"PK\x05\x06")
    if start < 0 or len(tail) - start < 22:
        raise InstallError("invalid ZIP end record")
    _, disk, directory_disk, count_disk, count, directory_bytes, directory_offset, comment = (
        struct.unpack_from("<4s4H2IH", tail, start)
    )
    if (
        len(tail) - start != 22 + comment
        or disk
        or directory_disk
        or count_disk != count
        or count > MAX_ARCHIVE_MEMBERS
        or directory_bytes > 4 * 1024 * 1024
        or directory_offset + directory_bytes > size - (len(tail) - start)
    ):
        raise InstallError("ZIP directory exceeds archive limits")
    # Bound actual records even if the count in the end record was forged.
    with archive.open("rb") as handle:
        handle.seek(directory_offset)
        directory = handle.read(directory_bytes)
    offset = 0
    for _ in range(count):
        if directory[offset : offset + 4] != b"PK\x01\x02" or offset + 46 > len(directory):
            raise InstallError("invalid ZIP directory")
        fields = struct.unpack_from("<3H", directory, offset + 28)
        offset += 46 + sum(fields)
    if offset != len(directory):
        raise InstallError("invalid ZIP directory size")


class _BudgetTarInfo(tarfile.TarInfo):
    """Cap metadata headers before tarfile allocates or recurses through them."""

    @classmethod
    def frombuf(cls, buf: bytes | bytearray, encoding: str, errors: str) -> _BudgetTarInfo:
        info = super().frombuf(buf, encoding, errors)
        metadata_types = (
            tarfile.XHDTYPE,
            tarfile.XGLTYPE,
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
        )
        if info.type in metadata_types and info.size > 64 * 1024:
            raise InstallError("archive metadata exceeds its size limit")
        return info


class _Readable(Protocol):
    def read(self, length: int, /) -> bytes: ...


class _LimitedArchive(io.RawIOBase):
    def __init__(self, source: _Readable, limit: int, deadline: float):
        super().__init__()
        self.source = source
        self.remaining = limit
        self.deadline = deadline

    def read(self, length: int = -1, /) -> bytes:
        if time.monotonic() > self.deadline:
            raise InstallError("archive extraction timed out")
        count = self.remaining + 1
        data = self.source.read(count if length < 0 else min(length, count))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise InstallError("archive exceeds its expansion budget")
        return data


def _copy_binary(source: _Readable, target: Path, size: int, budget: int, deadline: float) -> None:
    if not 0 < size <= min(budget, MAX_BINARY_BYTES):
        raise InstallError("binary exceeds its expansion budget or is empty")
    if shutil.disk_usage(target.parent).free < size:
        raise InstallError("insufficient disk space for release binary")
    reader = _LimitedArchive(source, size, deadline)
    with target.open("xb") as handle:
        while block := reader.read(256 * 1024):
            handle.write(block)
    if reader.remaining != 0:
        raise InstallError("archive binary size does not match its metadata")


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()
