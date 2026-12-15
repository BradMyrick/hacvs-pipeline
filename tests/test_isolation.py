"""What the stage containers are given: a network in two stages, the fork RPC in one.

The plan's section 5.9 (pull request 2): "Network only where a stage needs it: Stage 1
(trivy database, npm audit) and Stage 7 (fork RPC). Every other stage runs with
network_mode: none", and ".env holds HACVSP_FORK_RPC only, and only Stage 7 receives it".
Built on 2026-12-15.

The capture of that day also showed why the second sentence had been false in practice.
The fork RPC was declared in `environment` as a pass-through with no value and read from
the engagement's `.env` at the same time, and Compose lets the pass-through win: a real
container of the Stage 7 service saw the variable empty unless the shell had exported it.
So the file is the one source, and the variable is declared nowhere else.

A third stage keeps a network, as an exception that is written down: Stage 12. Its
forge (1.5.1, from the Kontrol image) finds no compiler in the image and fetches the
release list and the compiler at run time. Captured 2026-12-15: with no network,
`forge build` fails on the list; with one, every earlier run compiled. The exception
ends when the image carries the pinned compiler, and the test that names it fails
the moment the network is taken away, so that is a deliberate act.

These tests read the compose file as text. Docker's own reading of it was captured the
same day: `docker compose config` and a container of each service in question.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker" / "compose.yaml"
TOP_KEY = re.compile(r"^([A-Za-z0-9_-]+):")
SERVICE_KEY = re.compile(r"^  ([A-Za-z0-9_-]+):")
STAGE = re.compile(r"^stage-\d\d$")
MERGE = re.compile(r"<<: \*(stage-[a-z]+)")


def blocks(text: str) -> tuple[dict[str, str], dict[str, str]]:
    """The top-level blocks of the compose file by name, and the service blocks by name."""
    top: dict[str, list[str]] = {}
    services: dict[str, list[str]] = {}
    current = None
    service = None
    for line in text.splitlines():
        if line.lstrip().startswith("#"):  # a comment belongs to no block
            continue
        found = TOP_KEY.match(line)
        if found:
            current, service = found.group(1), None
            top.setdefault(current, []).append(line)
            continue
        if current == "services":
            found = SERVICE_KEY.match(line)
            if found:
                service = found.group(1)
                services.setdefault(service, [])
            if service is not None:
                services[service].append(line)
            continue
        if current is not None:
            top[current].append(line)
    return ({k: "\n".join(v) for k, v in top.items()},
            {k: "\n".join(v) for k, v in services.items()})


class TheNetworkOfTheStages(unittest.TestCase):
    def setUp(self):
        self.top, self.services = blocks(COMPOSE.read_text())
        self.stages = {name: body for name, body in self.services.items() if STAGE.match(name)}

    def test_fourteen_stage_services_take_one_of_two_blocks(self):
        self.assertEqual(set(self.stages), {f"stage-{n:02d}" for n in range(1, 15)})
        taken = {name: MERGE.findall(body) for name, body in self.stages.items()}
        for name, anchors in taken.items():
            with self.subTest(service=name):
                self.assertEqual(len(anchors), 1, anchors)
        online = {name for name, anchors in taken.items() if anchors == ["stage-online"]}
        self.assertEqual(online, {"stage-01", "stage-07", "stage-12"})
        self.assertEqual({name for name, a in taken.items() if a == ["stage-offline"]},
                         set(self.stages) - online)

    def test_the_offline_block_has_no_network_and_the_online_one_the_resolver(self):
        self.assertIn("<<: *stage-common", self.top["x-stage-offline"])
        self.assertIn("<<: *stage-common", self.top["x-stage-online"])
        self.assertIn("network_mode: none", self.top["x-stage-offline"])
        for name in ("x-stage-online", "x-stage-common"):
            with self.subTest(block=name):
                self.assertNotIn("network_mode", self.top[name])
        self.assertIn("dns:", self.top["x-stage-online"])
        self.assertNotIn("dns:", self.top["x-stage-common"])
        self.assertNotIn("dns:", self.top["x-stage-offline"])

    def test_no_service_says_anything_else_about_the_network(self):
        for name, body in self.services.items():
            with self.subTest(service=name):
                self.assertNotIn("network_mode", body)
                self.assertNotIn("dns:", body)
                self.assertNotIn("networks:", body)

    def test_stage_12_keeps_a_network_as_an_exception_that_is_written_down(self):
        """Captured 2026-12-15: the Kontrol image holds no compiler for its forge, which
        fetches the release list and the compiler at run time. When the image carries
        the pinned compiler, the network leaves this service and this test with it."""
        self.assertIn("<<: *stage-online", self.services["stage-12"])
        self.assertIn("Stage 12 keeps a network until its image carries the pinned compiler",
                      COMPOSE.read_text())

    def test_every_service_names_a_block_that_is_defined(self):
        defined = {name[2:] for name in self.top if name.startswith("x-stage-")}
        for name, body in self.services.items():
            for anchor in MERGE.findall(body):
                with self.subTest(service=name, anchor=anchor):
                    self.assertIn(anchor, defined)


class TheForkRpc(unittest.TestCase):
    def setUp(self):
        self.top, self.services = blocks(COMPOSE.read_text())

    def test_the_engagements_env_reaches_stage_7_alone(self):
        readers = {name for name, body in self.services.items() if "env_file:" in body}
        self.assertEqual(readers, {"stage-07"})
        for name, body in self.top.items():
            with self.subTest(block=name):
                self.assertNotIn("env_file:", body)
        self.assertIn("path: ${ENGAGEMENT_DIR:-./engagements/_template}/.env", self.services["stage-07"])

    def test_the_variable_is_declared_nowhere_else(self):
        """A pass-through with no value makes Compose ignore the file's value: captured
        2026-12-15, a container of the Stage 7 service saw the variable empty."""
        self.assertNotIn("HACVSP_FORK_RPC", COMPOSE.read_text())


if __name__ == "__main__":
    unittest.main()
