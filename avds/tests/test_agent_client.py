import unittest

from avds.agent.client import AgentClient, AgentConfig
from avds.controller.server import ControllerServer
from avds.controller.service import ControllerService
from avds.controller.store import PolicyStore
from avds.errors import ControllerError, ValidationError
from tests.test_http import TOKEN


class AgentClientTests(unittest.TestCase):
    def setUp(self):
        self.service = ControllerService(store=PolicyStore(), heartbeat_interval_s=0.0)
        self.server = ControllerServer(self.service, host="127.0.0.1", port=0)
        self.server.start()
        self.config = AgentConfig(
            controller_url=self.server.url,
            agent_id="lab-net-01",
            agent_type="network",
            heartbeat_interval_s=0.0,
            request_timeout_s=5.0,
        )

    def tearDown(self):
        self.server.stop()

    def test_register_then_heartbeat(self):
        client = AgentClient(self.config)
        registration = client.register()
        self.assertEqual(registration["agent_id"], "lab-net-01")

        ack = client.heartbeat()
        self.assertEqual(ack["status"], "online")
        self.assertFalse(ack["duplicate"])
        self.assertEqual(self.service.agents()[0]["last_seq"], 0)

        second = client.heartbeat()
        self.assertEqual(self.service.agents()[0]["last_seq"], 1)
        self.assertEqual(second["current_policy_version"], "empty")

    def test_fetch_policies_is_empty_without_active_policies(self):
        client = AgentClient(self.config)
        client.register()
        self.assertEqual(client.fetch_policies(), [])
        self.assertEqual(client.policy_version, "empty")

    def test_run_loop(self):
        client = AgentClient(self.config)
        stats = client.run(max_cycles=3, interval=0)
        self.assertEqual(stats.beats, 3)
        self.assertEqual(stats.errors, 0)
        self.assertIsNone(stats.last_error)
        self.assertEqual(self.service.agents()[0]["heartbeats"], 3)

    def test_config_rejects_bad_agent_type(self):
        with self.assertRaises(ValidationError):
            AgentConfig(controller_url="http://127.0.0.1:1", agent_id="x", agent_type="rootkit")

    def test_config_rejects_bad_url(self):
        with self.assertRaises(ValidationError):
            AgentConfig(controller_url="127.0.0.1:8081", agent_id="lab", agent_type="network")

    def test_unreachable_controller_is_reported_not_hidden(self):
        config = AgentConfig(
            controller_url="http://127.0.0.1:1",
            agent_id="lab-net-01",
            agent_type="network",
            request_timeout_s=2.0,
        )
        client = AgentClient(config)
        with self.assertRaises(ControllerError) as caught:
            client.register()
        self.assertEqual(caught.exception.code, "transport_error")

        stats = client.run(max_cycles=1, interval=0)
        self.assertEqual(stats.beats, 0)
        self.assertEqual(stats.errors, 1)
        self.assertIn("transport_error", stats.last_error or "")

    def test_auth_failure_is_surfaced(self):
        server = ControllerServer(
            ControllerService(store=PolicyStore()), host="127.0.0.1", port=0, auth_token=TOKEN
        )
        server.start()
        try:
            config = AgentConfig(
                controller_url=server.url,
                agent_id="lab-net-01",
                agent_type="network",
                request_timeout_s=5.0,
            )
            client = AgentClient(config)
            with self.assertRaises(ControllerError) as caught:
                client.register()
            self.assertEqual(caught.exception.status, 401)
            self.assertEqual(caught.exception.code, "unauthorized")
        finally:
            server.stop()

    def test_authenticated_agent_works(self):
        server = ControllerServer(
            ControllerService(store=PolicyStore()), host="127.0.0.1", port=0, auth_token=TOKEN
        )
        server.start()
        try:
            config = AgentConfig(
                controller_url=server.url,
                agent_id="lab-ep-01",
                agent_type="endpoint",
                auth_token=TOKEN,
                request_timeout_s=5.0,
            )
            client = AgentClient(config)
            self.assertTrue(client.register()["registered"])
            self.assertEqual(client.heartbeat()["status"], "online")
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
