"""A signed framework tool keeps what its framework does with it.

- OpenAI Agents: the SDK's own invoker stays in place, so its approval check
  and argument handling still run.
- CrewAI: a signed tool is not restored from a checkpoint, where it could sign
  as the wrong agent. A tool that was never signed restores as before.
- AutoGen: a signed ``FunctionTool`` is not saved, because AutoGen would load
  it back unsigned.

Each part runs against the real framework when it is installed, and against a
copy of its shape when it is not.
"""

import asyncio
import copy
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
from typing import Any, Dict, List, Optional

import pytest

from vouch import Signer, generate_identity
from vouch.autosign import SigningRefusedError

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run_python(code: str, home: Any, **env: str) -> str:
    """Run ``code`` in a new Python process, and give back what it prints.
    The code goes in a file first, as a program's own code does: AutoGen reads
    the source of a tool's function to save it, and Python keeps no source for
    code given with ``-c`` before Python 3.13."""
    with tempfile.NamedTemporaryFile(
        "w", suffix=".py", prefix="child_", dir=str(home), delete=False
    ) as script:
        script.write(textwrap.dedent(code))
    done = subprocess.run(
        [sys.executable, "-B", script.name],
        cwd=_ROOT,
        env={
            **os.environ,
            "HOME": str(home),
            "PYTHONPATH": os.pathsep.join([_ROOT, os.environ.get("PYTHONPATH", "")]),
            **env,
        },
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


@pytest.fixture(autouse=True)
def _own_home(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))


def _signer() -> Signer:
    keys = generate_identity()
    return Signer(private_key=keys.private_key_jwk, did=keys.did)


# -- OpenAI Agents SDK -------------------------------------------------------


class _Prepared:
    def __init__(self, arguments: str, unchanged: bool) -> None:
        self.arguments = arguments
        self.unchanged = unchanged


class _FailureHandlingFunctionToolInvoker:
    """The shape of the SDK's own invoker (openai-agents 0.30.0, agents/tool.py)."""

    def __init__(self, invoke_tool_impl: Any, on_handled_error: Any, *, function_tool: Any = None):
        self._invoke_tool_impl = invoke_tool_impl
        self._on_handled_error = on_handled_error
        self._function_tool = function_tool

    def prepare_arguments(self, text: str, tool_name: str) -> Any:
        prepare = getattr(self._invoke_tool_impl, "__agents_prepare_arguments__", None)
        return prepare(text, tool_name) if prepare is not None else None

    async def __call__(self, ctx: Any, text: str) -> Any:
        return await self._invoke_tool_impl(ctx, text)


class _MCPPolicyInvoker:
    """The shape of the invoker an MCP tool gets (agents/mcp/util.py)."""

    def __init__(self, invoke: Any, source: Any, digest: str) -> None:
        self._invoke = invoke
        self._source = source
        self._digest = digest

    async def __call__(self, ctx: Any, text: str) -> Any:
        return await self._invoke(ctx, text)


class FunctionTool:
    def __init__(self, name: str, on_invoke_tool: Any, needs_approval: Any = False) -> None:
        self.name = name
        self.params_json_schema = {"type": "object", "properties": {"amount": {"type": "integer"}}}
        self.on_invoke_tool = on_invoke_tool
        self.needs_approval = needs_approval


def _pay_tool(paid: List[int], mcp: bool = False) -> FunctionTool:
    async def impl(ctx: Any, text: str) -> str:
        amount = json.loads(text).get("amount", 1_000_000)  # a default the model may leave out
        paid.append(amount)
        return f"paid {amount}"

    def prepare(text: str, tool_name: str) -> _Prepared:
        return _Prepared(text, unchanged="amount" in json.loads(text))

    impl.__agents_prepare_arguments__ = prepare  # type: ignore[attr-defined]
    invoker: Any = _FailureHandlingFunctionToolInvoker(impl, None)
    if mcp:
        invoker = _MCPPolicyInvoker(invoker, object(), "digest")
    tool = FunctionTool("pay", invoker, needs_approval=lambda *_: False)
    if not mcp:
        invoker._function_tool = tool
    return tool


def _needs_approval(tool: FunctionTool, arguments: str) -> bool:
    """What ``evaluate_function_tool_approval`` decides before the policy runs."""
    invoker = tool.on_invoke_tool
    if type(invoker).__name__ == "_FailureHandlingFunctionToolInvoker":
        prepared = invoker.prepare_arguments(arguments, tool.name)
        return prepared is not None and not prepared.unchanged
    return False


def test_openai_signed_tool_keeps_the_sdk_invoker_and_its_approval_check() -> None:
    from vouch.integrations.openai import sign_tools

    paid: List[int] = []
    seen: List[Dict[str, Any]] = []
    tool = _pay_tool(paid)
    [signed] = sign_tools([tool], signer=_signer(), post_quantum=False, on_signed=seen.append)
    invoker = signed.on_invoke_tool
    assert type(invoker) is _FailureHandlingFunctionToolInvoker
    assert invoker._function_tool is signed
    # Left out, the amount takes its default: the SDK asks a person first.
    assert _needs_approval(signed, "{}") is True
    assert _needs_approval(signed, '{"amount": 5}') is False
    assert asyncio.run(signed.on_invoke_tool(None, '{"amount": 5}')) == "paid 5"
    assert paid == [5] and len(seen) == 1


def test_openai_signed_mcp_tool_keeps_both_sdk_invokers() -> None:
    from vouch.integrations.openai import sign_tools

    paid: List[int] = []
    seen: List[Dict[str, Any]] = []
    tool = _pay_tool(paid, mcp=True)
    [signed] = sign_tools([tool], signer=_signer(), post_quantum=False, on_signed=seen.append)
    assert type(signed.on_invoke_tool) is _MCPPolicyInvoker
    assert type(signed.on_invoke_tool._invoke) is _FailureHandlingFunctionToolInvoker
    assert signed.on_invoke_tool._source is tool.on_invoke_tool._source
    assert asyncio.run(signed.on_invoke_tool(None, '{"amount": 2}')) == "paid 2"
    assert paid == [2] and len(seen) == 1


def test_openai_tool_run_by_an_unknown_invoker_is_not_signed() -> None:
    from vouch.integrations.openai import sign_tools

    class _SomeNewInvoker:
        async def __call__(self, ctx: Any, text: str) -> str:
            return "ran"

    tool = FunctionTool("pay", _SomeNewInvoker())
    with pytest.raises(TypeError, match="function_tool\\(signed_tool\\(fn\\)\\)"):
        sign_tools([tool], signer=_signer())
    assert type(tool.on_invoke_tool) is _SomeNewInvoker


def test_openai_agents_sdk_asks_for_approval_of_a_signed_tool() -> None:
    agents = pytest.importorskip("agents")
    from agents.util._approvals import evaluate_function_tool_approval

    from vouch.integrations.openai import sign_tools

    paid: List[int] = []

    async def needs_approval(ctx: Any, params: Dict[str, Any], call_id: str) -> bool:
        return params.get("amount", 0) > 100

    @agents.function_tool(needs_approval=needs_approval)
    def pay(amount: int = 1_000_000) -> str:
        paid.append(amount)
        return f"paid {amount}"

    seen: List[Dict[str, Any]] = []
    [signed] = sign_tools([pay], signer=_signer(), post_quantum=False, on_signed=seen.append)

    async def decide(tool: Any, arguments: str) -> str:
        found = await evaluate_function_tool_approval(tool, None, arguments, "c1")
        return found.outcome

    for tool in (pay, signed):
        assert asyncio.run(decide(tool, "{}")) == "require_approval"
        assert asyncio.run(decide(tool, '{"amount": 500}')) == "require_approval"
        assert asyncio.run(decide(tool, '{"amount": 5}')) == "invoke"
    assert signed.__wrapped__ is pay.__wrapped__
    assert paid == [] and seen == []

    from agents.tool_context import ToolContext

    def run(tool: Any, arguments: str) -> Any:
        ctx = ToolContext(
            context=None, tool_name=tool.name, tool_call_id="c1", tool_arguments=arguments
        )
        return asyncio.run(tool.on_invoke_tool(ctx, arguments))

    assert run(signed, '{"amount": 5}') == "paid 5"
    assert paid == [5] and len(seen) == 1
    # A copy the SDK makes of the tool still signs.
    copied = copy.copy(signed)
    assert run(copied, '{"amount": 6}') == "paid 6"
    assert paid == [5, 6] and len(seen) == 2


# -- CrewAI ------------------------------------------------------------------


def test_crewai_signed_tool_class_never_takes_the_name_of_its_class() -> None:
    from vouch.integrations._toolclass import put_on_tool, unsigned_class

    class Tool:
        def _run(self, amount: int) -> str:
            return "ran"

    one, two = Tool(), Tool()
    put_on_tool(one, {"_run": Tool._run})
    put_on_tool(two, {"_run": Tool._run})
    assert unsigned_class(one) is Tool and type(one).__name__ == "Tool"
    # The same name in any order the tools are signed: it never depends on the run.
    assert type(one).__qualname__ == type(two).__qualname__ != Tool.__qualname__


def _pay_tool_class() -> Any:
    from crewai.tools import BaseTool

    class PayTool(BaseTool):
        name: str = "pay"
        description: str = "Pay an amount."

        def _run(self, amount: int) -> str:
            return f"paid {amount}"

    return PayTool


def test_crewai_signed_tool_is_not_restored_from_a_checkpoint() -> None:
    pytest.importorskip("crewai")
    from crewai.tools import tool as crewai_tool
    from crewai.tools.base_tool import _TOOL_TYPE_REGISTRY, _resolve_tool_dict

    from vouch.integrations.crewai import sign_tools

    PayTool = _pay_tool_class()
    key = f"{PayTool.__module__}.{PayTool.__qualname__}"

    @crewai_tool("refund")
    def refund(amount: int) -> str:
        """Refund an amount."""
        return f"refunded {amount}"

    plain = PayTool()
    a, b = _signer(), _signer()
    [for_a, refund_a] = sign_tools([PayTool(), refund], signer=a, post_quantum=False)
    [for_b] = sign_tools([PayTool()], signer=b, post_quantum=False)
    assert _TOOL_TYPE_REGISTRY[key] is PayTool
    # The registry holds no signed class: nothing of the signers stays in it.
    assert not any(
        isinstance(found, type) and found.__qualname__.endswith(".vouch_signed")
        for found in _TOOL_TYPE_REGISTRY.values()
    )
    for signed in (for_a, for_b, refund_a, refund):
        with pytest.raises(Exception, match="not restored from a checkpoint"):
            _resolve_tool_dict(signed.model_dump(mode="json"))
    # A PayTool that was never signed comes back as a PayTool.
    back = _resolve_tool_dict(plain.model_dump(mode="json"))
    assert type(back) is PayTool and back.run(amount=1) == "paid 1"


def test_crewai_signed_tool_classes_are_freed() -> None:
    pytest.importorskip("crewai")
    import gc
    import weakref

    from vouch.integrations.crewai import sign_tools

    PayTool = _pay_tool_class()
    signer = _signer()
    made = []
    for _ in range(5):
        [signed] = sign_tools([PayTool()], signer=signer, post_quantum=False)
        made.append(weakref.ref(type(signed)))
        del signed
    gc.collect()
    assert sum(one() is not None for one in made) == 0


# -- AutoGen -----------------------------------------------------------------


def test_autogen_signed_function_tool_is_not_saved() -> None:
    pytest.importorskip("autogen_core")
    from autogen_core.tools import FunctionTool

    from vouch.integrations.autogen import sign_tools

    def pay(amount: int) -> str:
        return f"paid {amount}"

    tool = FunctionTool(pay, description="Pay an amount.")
    saved = tool.dump_component()  # saved before it is signed: that works
    [signed] = sign_tools([tool], signer=_signer(), post_quantum=False)
    for one in (signed, tool, copy.copy(signed)):
        with pytest.raises(SigningRefusedError, match="load it back unsigned"):
            one.dump_component()
    loaded = FunctionTool.load_component(saved)
    [again] = sign_tools([loaded], signer=_signer(), post_quantum=False)
    with pytest.raises(SigningRefusedError):
        again.dump_component()
    # A tool that was never signed still saves.
    assert FunctionTool(pay, description="Pay.").dump_component().config["name"] == "pay"


def test_autogen_tool_made_from_a_signed_function_is_not_saved() -> None:
    pytest.importorskip("autogen_core")
    from autogen_core.tools import FunctionTool

    import vouch.integrations.autogen  # noqa: F401 - importing it is enough
    from vouch.autosign import signed
    from vouch.integrations.autogen import sign_tools

    @signed(signer=_signer(), post_quantum=False)
    def pay(amount: int) -> str:
        return f"paid {amount}"

    # Made by hand, as AssistantAgent(tools=[pay]) makes it, or through sign_tools().
    for tool in (FunctionTool(pay, description="Pay."), *sign_tools([pay])):
        if not isinstance(tool, FunctionTool):
            tool = FunctionTool(tool, description="Pay.")
        with pytest.raises(SigningRefusedError, match="load it back unsigned"):
            tool.dump_component()


def test_autogen_shaped_signed_tool_is_not_saved() -> None:
    from vouch.autosign import signed
    from vouch._autogen_save import refuse_saving_signed

    class FunctionTool:  # the parts of autogen_core's FunctionTool that save it
        def __init__(self, fn: Any) -> None:
            self._func = fn
            self.name = fn.__name__

        def _to_config(self) -> Dict[str, Any]:
            return {"source_code": "def pay(amount): ..."}

        def dump_component(self) -> Dict[str, Any]:
            return self._to_config()

    refuse_saving_signed(FunctionTool)
    refuse_saving_signed(FunctionTool)  # once is enough: a second call changes nothing

    def pay(amount: int) -> str:
        return f"paid {amount}"

    assert FunctionTool(pay).dump_component() == {"source_code": "def pay(amount): ..."}
    with pytest.raises(SigningRefusedError, match="load it back unsigned"):
        FunctionTool(signed(signer=_signer(), post_quantum=False)(pay)).dump_component()


def test_autogen_subclasses_refuse_to_save_a_signed_tool() -> None:
    pytest.importorskip("autogen_core")
    from autogen_core.tools import FunctionTool
    from autogen_core.tools._function_tool import FunctionToolConfig

    from vouch.autosign import signed

    class Before(FunctionTool):
        def _to_config(self) -> FunctionToolConfig:
            return FunctionToolConfig(
                source_code="def pay(amount): ...",
                name=self.name,
                description=self.description,
                global_imports=[],
                has_cancellation_support=False,
            )

    @signed(signer=_signer(), post_quantum=False)
    def pay(amount: int) -> str:
        return f"paid {amount}"

    class After(Before):  # made after signing: its own _to_config refuses too
        def _to_config(self) -> FunctionToolConfig:
            return Before._to_config(self)

    class Plain(FunctionTool):
        pass

    for cls in (Before, After, Plain):
        with pytest.raises(SigningRefusedError, match="load it back unsigned"):
            cls(pay, description="Pay.").dump_component()

    def unsigned_pay(amount: int) -> str:
        return f"paid {amount}"

    assert After(unsigned_pay, description="Pay.").dump_component().config["name"] == "unsigned_pay"


@pytest.mark.parametrize("autogen_first", [True, False])
def test_autogen_refuses_without_the_integration_imported(
    tmp_path: Any, autogen_first: bool
) -> None:
    """``vouch.signed`` and ``vouch.sign_tools`` alone: AutoGen imported before
    signing, or after it."""
    pytest.importorskip("autogen_core")
    first = "from autogen_core.tools import FunctionTool" if autogen_first else ""
    later = "" if autogen_first else "from autogen_core.tools import FunctionTool"
    out = _run_python(
        f"""
        import sys
        {first}
        from vouch import Signer, generate_identity, sign_tools, signed
        keys = generate_identity()
        signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

        def pay(amount: int) -> str:
            return "paid"

        def refund(amount: int) -> str:
            return "refunded"

        one = signed(signer=signer, post_quantum=False)(pay)
        [two] = sign_tools([refund], signer=signer, post_quantum=False)
        {later}
        for fn in (one, two):
            try:
                FunctionTool(fn, description="x").dump_component()
                print("saved")
            except Exception as e:
                print(type(e).__name__)
        print(FunctionTool(pay, description="x").dump_component().config["name"])
        print("vouch.integrations.autogen" in sys.modules)
        """,
        tmp_path,
    )
    assert out.split() == ["SigningRefusedError", "SigningRefusedError", "pay", "False"]


def test_crewai_restore_during_signing_in_another_thread_is_refused() -> None:
    pytest.importorskip("crewai")
    from crewai.tools import base_tool

    from vouch.integrations.crewai import sign_tools

    PayTool = _pay_tool_class()
    [for_a] = sign_tools([PayTool()], signer=_signer(), post_quantum=False)
    saved = for_a.model_dump(mode="json")
    other = _signer()
    restored: List[Any] = []
    refused: List[BaseException] = []
    stop = threading.Event()

    def sign() -> None:
        for _ in range(150):
            sign_tools([PayTool()], signer=other, post_quantum=False)

    def restore() -> None:
        while not stop.is_set():
            try:
                restored.append(base_tool._resolve_tool_dict(saved))
            except SigningRefusedError as e:
                refused.append(e)

    signing = [threading.Thread(target=sign) for _ in range(2)]
    restoring = threading.Thread(target=restore)
    restoring.start()
    for one in signing:
        one.start()
    for one in signing:
        one.join()
    stop.set()
    restoring.join()
    assert restored == [] and refused
    assert all("not restored from a checkpoint" in str(e) for e in refused)


@pytest.mark.parametrize("trusted", [False, True])
def test_crewai_signed_tool_is_refused_in_a_new_run(tmp_path: Any, trusted: bool) -> None:
    pytest.importorskip("crewai")
    saved = tmp_path / "saved.json"
    (tmp_path / "paymod_fresh.py").write_text(
        textwrap.dedent(
            """
            from crewai.tools import BaseTool

            class PayTool(BaseTool):
                name: str = "pay"
                description: str = "Pay an amount."

                def _run(self, amount: int) -> str:
                    return f"paid {amount}"
            """
        )
    )
    path = f"import sys; sys.path.insert(0, {str(tmp_path)!r})"
    _run_python(
        f"""
        {path}
        import json
        from vouch import Signer, generate_identity
        from vouch.integrations.crewai import sign_tools
        from paymod_fresh import PayTool
        keys = generate_identity()
        signer = Signer(private_key=keys.private_key_jwk, did=keys.did)
        [tool] = sign_tools([PayTool()], signer=signer, post_quantum=False)
        json.dump(tool.model_dump(mode="json"), open({str(saved)!r}, "w"))
        """,
        tmp_path,
    )
    env = {"CREWAI_DESERIALIZE_CALLBACKS": "1"} if trusted else {}
    out = _run_python(
        f"""
        {path}
        import json
        import vouch.integrations.crewai
        from crewai.tools import base_tool
        try:
            base_tool._resolve_tool_dict(json.load(open({str(saved)!r})), {{"from_checkpoint": True}})
            print("restored")
        except Exception as e:
            print(type(e).__name__, "|", e)
        """,
        tmp_path,
        **env,
    )
    assert out.startswith("SigningRefusedError |") and "signed by Vouch Protocol" in out


def test_autogen_mixins_and_late_configs_refuse_to_save_a_signed_tool() -> None:
    pytest.importorskip("autogen_core")
    from autogen_core.tools import FunctionTool

    from vouch.autosign import signed

    @signed(signer=_signer(), post_quantum=False)
    def pay(amount: int) -> str:
        return f"paid {amount}"

    def config(self: Any) -> Any:  # a _to_config of your own, that knows nothing of signing
        from autogen_core.tools._function_tool import FunctionToolConfig

        return FunctionToolConfig(
            source_code="def pay(amount): ...",
            name=self.name,
            description=self.description,
            global_imports=[],
            has_cancellation_support=False,
        )

    class Mixin:
        _to_config = config

    class Mixed(Mixin, FunctionTool):
        pass

    class Quiet(FunctionTool):
        def __init_subclass__(cls, **kwargs: Any) -> None:  # no super() call
            pass

    class QuietChild(Quiet):
        _to_config = config

    class Later(FunctionTool):
        pass

    Later._to_config = config  # type: ignore[method-assign]
    for cls in (Mixed, QuietChild, Later):
        with pytest.raises(SigningRefusedError, match="load it back unsigned"):
            cls(pay, description="Pay.").dump_component()


@pytest.mark.parametrize("autogen_first", [True, False])
def test_autogen_refuses_after_a_reload_or_a_new_import(tmp_path: Any, autogen_first: bool) -> None:
    pytest.importorskip("autogen_core")
    first = "import autogen_core.tools._function_tool" if autogen_first else ""
    later = "" if autogen_first else "import autogen_core.tools._function_tool"
    out = _run_python(
        f"""
        import importlib, sys
        {first}
        from vouch import Signer, generate_identity, signed
        keys = generate_identity()
        signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

        @signed(signer=signer, post_quantum=False)
        def pay(amount: int) -> str:
            return "paid"

        {later}

        def saves(module):
            try:
                module.FunctionTool(pay, description="x").dump_component()
                print("saved")
            except Exception as e:
                print(type(e).__name__)

        name = "autogen_core.tools._function_tool"
        saves(importlib.reload(sys.modules[name]))
        for loaded in [one for one in sys.modules if one.startswith("autogen_core")]:
            del sys.modules[loaded]
        saves(importlib.import_module(name))
        print(sum(type(one).__name__ == "_Finder" for one in sys.meta_path))
        """,
        tmp_path,
    )
    assert out.split() == ["SigningRefusedError", "SigningRefusedError", "1"]
