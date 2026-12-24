"""Offline regression checks for orchestrator, settings and storage fixes."""
import asyncio
import importlib.util
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

RUNTIME_DEPS = ("pydantic_settings", "yaml", "grpc", "google.protobuf", "ollama", "rich")


def runtime_available():
    try:
        return all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)
    except (ImportError, ValueError):
        return False


@unittest.skipUnless(runtime_available(), "full agent dependencies are unavailable")
class AgentRuntimeRegressions(unittest.TestCase):
    def test_format_tech_stack(self):
        from llm.prompt_engine import PromptEngine
        from models.target import AuthType, TechStack

        engine = PromptEngine()
        self.assertEqual(engine._format_tech_stack(TechStack()), "Not detected")
        rendered = engine._format_tech_stack(TechStack(
            language="Python",
            framework="Flask",
            database="PostgreSQL",
            web_server="nginx",
            auth_mechanism=AuthType.JWT,
            template_engine="Jinja2",
            other=["redis"],
        ))
        for expected in ("language=Python", "framework=Flask", "database=PostgreSQL",
                         "web_server=nginx", "auth=jwt", "template_engine=Jinja2",
                         "other=redis"):
            self.assertIn(expected, rendered)

    def test_settings_defaults_and_dynamic_home(self):
        from config.settings import WraithSettings

        with tempfile.TemporaryDirectory() as first:
            first_home = Path(first).resolve()
            with patch.dict(os.environ, {}, clear=True), patch.object(
                Path, "home", return_value=first_home
            ):
                settings = WraithSettings(_env_file=None)
                self.assertEqual(settings.ollama_timeout, 600)
                self.assertFalse(settings.ollama_think)
                self.assertEqual(settings.model, "qwen3.5:4b")
                self.assertEqual(Path(settings.db_path), first_home / ".wraith" / "wraith.db")
                self.assertEqual(settings.report_full_path, first_home / ".wraith" / "reports")
                self.assertEqual(settings.chroma_full_path, first_home / ".wraith" / "chroma")
                self.assertEqual(settings.skills_full_path, first_home / ".wraith" / "skills")

            with tempfile.TemporaryDirectory() as second, patch.object(
                Path, "home", return_value=Path(second).resolve()
            ):
                second_home = Path(second).resolve()
                self.assertEqual(settings.db_full_path, second_home / ".wraith" / "wraith.db")
                self.assertEqual(settings.report_full_path, second_home / ".wraith" / "reports")

        with tempfile.TemporaryDirectory() as explicit:
            custom_db = Path(explicit).resolve() / "custom.db"
            configured = WraithSettings(_env_file=None, db_path=str(custom_db))
            with tempfile.TemporaryDirectory() as other, patch.object(
                Path, "home", return_value=Path(other).resolve()
            ):
                self.assertEqual(configured.db_full_path, custom_db.resolve())

    def test_memory_records_baseline_body(self):
        from core.memory import ScanMemory
        from models.scan import ScanConfig
        from models.target import Endpoint

        memory = ScanMemory(scan_id="baseline", config=ScanConfig(target_url="http://example.invalid"))
        memory.add_endpoint(Endpoint(path="/login", method="GET"))
        memory.mark_endpoint_baseline(
            method="GET", path="/login", status_code=200,
            content_length=11, response_time_ms=2.5, response_body="hello world",
        )
        entry = memory.get_endpoint("GET", "/login")
        self.assertTrue(entry.is_baseline_captured)
        self.assertEqual(entry.baseline_body, "hello world")

    def test_baseline_capture_uses_request_timeout_and_body(self):
        from config import settings
        from core.orchestrator import Orchestrator
        from models.target import Endpoint

        orch = Orchestrator.__new__(Orchestrator)
        orch._config = SimpleNamespace(target_url="http://example.invalid")
        orch._aborted = False
        orch._task_tree = Mock()
        orch._memory = Mock()
        entry = SimpleNamespace(
            endpoint=Endpoint(path="/login", method="GET"),
            is_baseline_captured=False,
        )
        orch._memory.get_untested_endpoints.return_value = [entry]
        orch._scanner = Mock()
        orch._scanner.send_baseline = AsyncMock(return_value={
            "error": None, "status_code": 200, "content_length": 5,
            "response_time_ms": 1.0, "body": "hello",
        })

        with patch.object(settings, "request_timeout", 9):
            asyncio.run(orch._analysis_capture_baselines("analysis"))

        self.assertEqual(orch._scanner.send_baseline.await_args.kwargs["timeout_seconds"], 9)
        kwargs = orch._memory.mark_endpoint_baseline.call_args.kwargs
        self.assertEqual(kwargs["response_body"], "hello")

    def test_attack_and_mutation_use_request_timeout_and_baseline_body(self):
        from config import settings
        from core.orchestrator import Orchestrator, ScanCallbacks
        from databases.db import DatabaseManager
        from models.attack_result import AttackRequest, AttackResult, AttackStatus, PayloadResult
        from models.scan import ScanConfig
        from models.target import Endpoint, Parameter
        from payload_engine.mutator import PayloadMutator

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        endpoint = Endpoint(
            path="/login", method="POST",
            parameters=[Parameter(name="username", location="body")],
        )
        entry = SimpleNamespace(
            endpoint=endpoint, key="POST /login",
            is_baseline_captured=True, baseline_body="<html>login page</html>",
        )

        def make_orchestrator():
            orch = Orchestrator.__new__(Orchestrator)
            orch._config = ScanConfig(target_url="http://example.invalid")
            orch._scan_id = "scan-test"
            orch._aborted = False
            orch._callbacks = ScanCallbacks()
            orch._task_tree = Mock()
            orch._task_tree.add_task.return_value = "task-1"
            orch._prompt_engine = Mock()
            orch._prompt_engine.build_payload_prompt.return_value = "prompt"
            orch._llm = Mock()
            orch._llm.generate = AsyncMock(return_value=SimpleNamespace(content="1. ' OR 1=1--"))
            orch._db = DatabaseManager(str(Path(tmp.name) / "runtime.db"))
            orch._memory = Mock()
            orch._memory.build_attack_planning_context.return_value = ""
            orch._memory.target = SimpleNamespace()
            orch._scanner = Mock()
            return orch

        initial = make_orchestrator()
        initial._scanner.execute_attack = AsyncMock(return_value=AttackResult(
            attack_id="atk", attack_type="sqli", status=AttackStatus.SUCCESS,
        ))
        with patch.object(settings, "request_timeout", 7):
            asyncio.run(initial._execute_single_attack("exploitation", entry, "sqli"))
        request = initial._scanner.execute_attack.await_args.args[0]
        self.assertIsInstance(request, AttackRequest)
        self.assertEqual(request.timeout_seconds, 7)
        self.assertEqual(request.baseline_response, "<html>login page</html>")
        self.assertEqual(initial._llm.generate.await_args.kwargs["max_tokens"], 320)

        mutation = make_orchestrator()
        blocked = AttackResult(
            attack_id="atk", attack_type="sqli", status=AttackStatus.SUCCESS,
            payload_results=[PayloadResult(
                payload="'", status_code=403, response_body="blocked",
                response_time_ms=1.0, content_length=7,
            )],
        )
        mutation._scanner.execute_attack = AsyncMock(return_value=AttackResult(
            attack_id="mut", attack_type="sqli", status=AttackStatus.FAILED,
        ))
        suggestions = [[{"payload": "' OR 1=1--", "strategy": "comment"}], []]
        with patch.object(settings, "request_timeout", 11), patch.object(
            PayloadMutator, "suggest_mutations", side_effect=suggestions
        ):
            asyncio.run(mutation._try_mutations(entry, "sqli", ["'"], blocked, "exploitation"))
        mutation_request = mutation._scanner.execute_attack.await_args.args[0]
        self.assertEqual(mutation_request.timeout_seconds, 11)

    def test_payload_prompt_is_concise_and_parseable(self):
        from core.orchestrator import Orchestrator
        from llm.prompt_engine import PromptEngine
        from models.target import Endpoint, Parameter, Target

        prompt = PromptEngine().build_payload_prompt(
            "xss", Target(url="http://example.invalid"),
            Endpoint(path="/search", method="GET", parameters=[
                Parameter(name="q", location="query"),
            ]), "q",
        )
        self.assertIn("authorized security test", prompt)
        self.assertIn("ONLY a numbered list", prompt)

        response = "```text\n1. `<script>alert(1)</script>`\n2. `' OR '1'='1`\n```"
        payloads = Orchestrator._parse_payloads(None, response)
        self.assertEqual(payloads, [
            "<script>alert(1)</script>", "' OR '1'='1",
        ])

    def test_attack_plan_formats_endpoint_entries(self):
        from core.orchestrator import Orchestrator, ScanCallbacks
        from llm.prompt_engine import PromptEngine
        from models.scan import ScanConfig
        from models.target import Endpoint, TechStack

        orch = Orchestrator.__new__(Orchestrator)
        orch._config = ScanConfig(target_url="http://example.invalid")
        orch._callbacks = ScanCallbacks()
        orch._task_tree = Mock()
        orch._task_tree.add_task.return_value = "task-1"
        orch._prompt_engine = PromptEngine()
        orch._memory = Mock()
        orch._memory.target = SimpleNamespace(url="http://example.invalid")
        orch._memory.tech_stack = TechStack()
        orch._memory.endpoint_count = 1
        orch._memory.working = SimpleNamespace(
            build_skill_context=lambda: "", episodic_context="",
        )
        orch._memory.get_untested_endpoints.return_value = [
            SimpleNamespace(endpoint=Endpoint(path="/login", method="POST")),
        ]

        async def stream():
            yield "plan"

        orch._llm = Mock()
        orch._llm.generate_stream.return_value = stream()

        asyncio.run(orch._analysis_plan_attacks("analysis"))

        prompt = orch._llm.generate_stream.call_args.kwargs["prompt"]
        self.assertIn("- `POST /login`", prompt)
        orch._task_tree.complete_task.assert_called()

    def test_empty_longterm_search_skips_query(self):
        from memory.longterm import LongTermMemory

        ltm = LongTermMemory.__new__(LongTermMemory)
        ltm._initialized = True
        ltm._client = Mock()
        ltm._collection = Mock()
        ltm._collection.count.return_value = 0

        self.assertEqual(ltm.search("sqli"), [])
        ltm._collection.query.assert_not_called()

    def test_generate_stream_yields_thinking_and_native_thinking(self):
        from config import settings
        from llm.client import LLMClient

        async def chunks():
            yield {"thinking": "reasoning", "response": ""}
            yield {"thinking": "", "response": "answer"}

        client = LLMClient(host="http://example.invalid", timeout=5)
        client._client = Mock()
        client._client.show = AsyncMock(
            return_value={"capabilities": ["completion", "thinking"]}
        )
        client._client._request_stream = AsyncMock(return_value=chunks())

        async def collect():
            return [chunk async for chunk in client.generate_stream("reasoning", "hi")]

        with patch.object(settings, "llm_provider", "ollama"), patch.object(
            settings, "ollama_think", False
        ):
            self.assertEqual(asyncio.run(collect()), ["reasoning", "answer"])

        request = client._client._request_stream.await_args
        self.assertEqual(request.args, ("POST", "/api/generate"))
        self.assertIs(request.kwargs["json"]["think"], False)
        self.assertEqual(request.kwargs["json"]["model"], settings.model)
        self.assertTrue(request.kwargs["stream"])

        parsed = client._parse_generate_response(
            {"response": "done", "thinking": "why", "model": "m"}, "reasoning", 1.0
        )
        self.assertEqual(parsed.content, "done")
        self.assertEqual(parsed.thinking, "why")

    def test_model_env_override_applies_to_roles(self):
        from config import get_model_config, settings

        with patch.object(settings, "model", "custom:1b"):
            self.assertEqual(get_model_config("reasoning")["model_name"], "custom:1b")
            self.assertEqual(get_model_config("coding")["model_name"], "custom:1b")

    def test_roles_share_context_to_avoid_model_reload(self):
        from config import get_model_config

        reasoning = get_model_config("reasoning")["ollama_options"]
        coding = get_model_config("coding")["ollama_options"]
        self.assertEqual(reasoning["num_ctx"], coding["num_ctx"])
        self.assertLessEqual(reasoning["num_predict"], 1024)
        self.assertLessEqual(coding["num_predict"], 1024)

    def test_non_thinking_model_omits_think(self):
        from config import settings
        from llm.client import LLMClient

        client = LLMClient(host="http://example.invalid", timeout=5)
        client._client = Mock()
        client._client.show = AsyncMock(return_value={"capabilities": ["completion"]})
        client._client.generate = AsyncMock(return_value={"response": "done", "model": "m"})

        with patch.object(settings, "llm_provider", "ollama"), patch.object(
            settings, "ollama_think", False
        ):
            result = asyncio.run(client.generate("reasoning", "hi"))

        self.assertEqual(result.content, "done")
        self.assertNotIn("think", client._client.generate.await_args.kwargs)

    def test_memory_logger_and_skills_close_connections(self):
        from databases.db import DatabaseManager
        from memory.episodic import EpisodicMemory
        from payload_engine.logger import PayloadLogger, PayloadResult
        from skills.reader import SkillReader

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = DatabaseManager(str(Path(tmp.name) / "close.db"))
        opened = []
        original = db._get_conn

        def tracking_conn():
            conn = original()
            opened.append(conn)
            return conn

        db._get_conn = tracking_conn
        EpisodicMemory(db).save_episode(target_host="example.com", scan_id="s1")
        PayloadLogger(db).log_result(PayloadResult(
            payload_raw="'", target_url="http://example.invalid", scan_id="s1",
            attack_class="sqli", response_code=403,
        ))
        reader = SkillReader(longterm_memory=Mock(), db_manager=db, skills_dir=tmp.name)
        self.assertEqual(reader.count(), 0)
        self.assertEqual(reader.search_by_tags(["sqli"]), [])
        self.assertTrue(opened)
        for conn in opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")


if __name__ == "__main__":
    unittest.main()
