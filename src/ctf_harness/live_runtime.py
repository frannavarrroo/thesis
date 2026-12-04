"""Config-driven live executor for registered Dockerized labs."""

from pathlib import Path

from ctf_harness.config import InspectionResult
from ctf_harness.contracts.run import RunState
from ctf_harness.docker_lab import DockerLabError, DockerLabManager
from ctf_harness.graph import GraphRunExecutor
from ctf_harness.providers.openai_compatible import OpenAICompatibleModel
from ctf_harness.regex_matcher import PythonRegexFlagMatcher
from ctf_harness.runtime import RunOutcome
from ctf_harness.streaming import RunStreamSink
from ctf_harness.testing.capture import InMemoryEvidenceStore
from ctf_harness.transports.http import ScopedHTTPTransport
from ctf_harness.transports.tool import ScopedTool


class LiveRunExecutor:
    def __init__(
        self,
        *,
        inspection: InspectionResult,
        deployment_file: Path,
    ) -> None:
        if not inspection.live_execution_available:
            raise DockerLabError("live_runtime_unconfigured")
        self.inspection = inspection
        self.deployment_file = deployment_file.resolve()

    def _docker(self, state: RunState) -> DockerLabManager:
        indexes = [
            index
            for index, lab in enumerate(self.inspection.labs)
            if lab.lab_id == state.config.lab_id and lab.target_origin == state.config.target_origin
        ]
        if len(indexes) != 1:
            raise DockerLabError("docker_lab_configuration_missing")
        index = indexes[0]
        lab = self.inspection.labs[index]
        if lab.docker is None:
            raise DockerLabError("docker_lab_configuration_missing")
        manifest_path = (
            self.deployment_file.parent / self.inspection.configuration.lab_manifests[index]
        ).resolve()
        compose_file = manifest_path.parent / lab.docker.compose_file
        return DockerLabManager(
            configuration=lab.docker,
            compose_file=compose_file,
            run_id=state.run_id,
        )

    async def execute(
        self, state: RunState, *, event_sink: RunStreamSink | None = None
    ) -> RunOutcome:
        docker = self._docker(state)
        await docker.reset()
        try:
            limits = state.config.deployment.limits
            model = OpenAICompatibleModel(state.config.deployment.model, limits)
            store = InMemoryEvidenceStore()
            tool = ScopedTool(
                ScopedHTTPTransport(
                    state.config.target_origin,
                    stored_response_bytes=limits.stored_response_bytes,
                ),
                browser_action_limit=limits.browser_actions_per_call,
            )
            graph = GraphRunExecutor(
                planner=model,
                http_worker=model,
                browser_worker=model,
                tool=tool,
                evidence_store=store,
                flag_matcher=PythonRegexFlagMatcher(),
                execution_mode="live",
            )
            return await graph.execute(state, event_sink=event_sink)
        finally:
            await docker.cleanup()
