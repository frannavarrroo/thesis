"""Harness-managed Docker Compose lifecycle for reviewed live labs."""

import asyncio
from hashlib import sha256
from pathlib import Path

from ctf_harness.contracts.labs import DockerLabConfiguration


class DockerLabError(RuntimeError):
    """A sanitized Docker lab lifecycle failure."""


class DockerLabManager:
    def __init__(
        self,
        *,
        configuration: DockerLabConfiguration,
        compose_file: Path,
        run_id: str,
    ) -> None:
        self.configuration = configuration
        self.compose_file = compose_file.resolve()
        self.project = f"{configuration.project_prefix}-{sha256(run_id.encode()).hexdigest()[:16]}"

    def _base_command(self) -> list[str]:
        return [
            "docker",
            "compose",
            "--file",
            str(self.compose_file),
            "--project-name",
            self.project,
        ]

    async def _run(self, arguments: list[str], *, timeout: float) -> None:
        try:
            process = await asyncio.create_subprocess_exec(
                *self._base_command(),
                *arguments,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except OSError:
            raise DockerLabError("docker_unavailable") from None
        try:
            await asyncio.wait_for(process.wait(), timeout=timeout)
        except TimeoutError:
            if process.returncode is None:
                process.kill()
            await process.wait()
            raise DockerLabError("docker_timeout") from None
        if process.returncode != 0:
            raise DockerLabError("docker_command_failed")

    async def reset(self) -> None:
        timeout = self.configuration.startup_seconds
        await self.cleanup()
        try:
            await self._run(
                ["up", "--detach", "--build", "--wait"],
                timeout=timeout,
            )
        except Exception:
            await self.cleanup()
            raise

    async def cleanup(self) -> None:
        await self._run(
            ["down", "--volumes", "--remove-orphans"],
            timeout=max(10.0, self.configuration.startup_seconds),
        )
